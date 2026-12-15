"""One supervised Windows loopback cell per invocation. No builds, no remote hosts."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from scripts.performance.authority import write_loopback_authority
from scripts.performance.p2c_profile import RUNNABLE, matrix, summarize, validate_cell
from scripts.performance.windows_job import spawn_owned
from scripts.run_p2b_profile import ROOT, TRANSPORT, measured_resources, parse_output
from scripts.run_performance_validation import measured_client, wait_ready


def save(path, data):
    with path.open("x", encoding="utf8") as file:
        json.dump(data, file, indent=2, allow_nan=False)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def commands(mode, count, rate, binaries, work, authority):
    common = ["--authority-dir", str(authority)]
    server = [str(binaries["server"]), *common, "--ready", str(work / "ready.json")]
    client = [str(binaries["client"]), *common, "--samples", str(count), "--payload-bytes", "1024", "--offered-rate", str(rate)]
    if mode == "direct":
        server += ["--role", "server", "--connections", "1", "--requests-per-connection", str(count)]
        client += ["--role", "client", "--lifecycle", "warm"]
    elif mode in ("legacy", "credit-v1"):
        server += ["--result", str(work / "result.json"), "--completion-ack", str(work / "ack"), "--admission-mode", mode]
        client += ["--admission-mode", mode]
    else:
        raise ValueError("unsupported admission mode")
    return server, client


def shard(mode, count, rate, binaries, work, authority):
    work.mkdir()
    server_args, client_args = commands(mode, count, rate, binaries, work, authority)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("NBSR_")}
    env["NBSR_P2B_PROFILE"] = "1"
    if mode != "direct":
        env["NBSR_PERF_STREAM_SAMPLES"] = str(count)
    save(work / "server.json", server_args)
    with (work / "server.out").open("xb") as stdout, (work / "server.err").open("xb") as stderr:
        server = subprocess.Popen(server_args, cwd=ROOT, stdout=stdout, stderr=stderr, env=env)
        try:
            endpoint = wait_ready(work / "ready.json", server)["endpoint"]
            if endpoint.rpartition(":")[0] != "127.0.0.1":
                raise RuntimeError("unexpected endpoint")
            client_args += ["--endpoint", endpoint]
            save(work / "client.json", client_args)
            _, resources = measured_client(
                client_args,
                cwd=ROOT,
                server=server,
                timeout=60,
                env=env,
                stdout_path=work / "client.out",
                stderr_path=work / "client.err",
                sampling_interval_seconds=0.1,
            )
            save(work / "resources.json", resources)
            if mode != "direct":
                (work / "ack").touch(exist_ok=False)
            if server.wait(timeout=12):
                raise RuntimeError("destination failed")
        finally:
            if server.poll() is None:
                server.kill()
                server.wait(timeout=5)
    rows, source_profile = parse_output((work / "client.out").read_text())
    if mode in ("direct", "legacy"):
        _, destination_profile = parse_output((work / "server.out").read_text())
        if (
            not source_profile
            or source_profile.get("role") != "source"
            or not destination_profile
            or destination_profile.get("role") != "destination"
        ):
            raise ValueError("incomplete P2B instrumentation")
    if mode != "direct":
        result = json.loads((work / "result.json").read_text())
        if (
            result["status"] != "PASS"
            or result["samples"] != count
            or result["payload_bytes"] != 1024
            or result["payload_sha256"] != hashlib.sha256(b"\x5a" * 1024).hexdigest()
        ):
            raise ValueError("destination result mismatch")
    if mode == "credit-v1":
        events = [json.loads(line) for line in (work / "server.out").read_text().splitlines() if line.strip()]
        if [e["samples"] for e in events if e.get("event") == "p2c_destination"] != [count]:
            raise ValueError("missing destination metrics")
        dest = next(e for e in events if e.get("event") == "p2c_destination")
        if dest.get("mode") != mode:
            raise ValueError("destination mode mismatch")
    summary = summarize(mode, [rows], [count])
    if any(abs(row["scheduled_ns"] - round(i * 1e9 / rate)) > 1 for i, row in enumerate(sorted(rows, key=lambda row: row["sample_id"]))):
        raise ValueError("wrong offered load")
    # P2B substitutes zero for short samples. Here unavailable CPU must stay unavailable.
    cutoff = max((row["timestamp_ns"] for row in resources), default=0) - summary["duration_ns"]
    valid = all(sum(row["role"] == role and row["timestamp_ns"] >= cutoff for row in resources) >= 2 for role in ("source", "destination"))
    metrics = measured_resources(resources, summary["duration_ns"], count) if valid else None
    if metrics and any(v["cpu_ns"] <= 0 for v in metrics["roles"].values()):
        metrics = None
    return rows, metrics


def worker(directory, authority):
    config = json.loads((directory / "manifest.json").read_text())
    binaries = {k: Path(v) for k, v in config["binaries"].items()}
    if {k: digest(v) for k, v in binaries.items()} != config["binary_sha256"]:
        raise RuntimeError("binary changed")
    rows, resources = [], []
    for i, count in enumerate(config["counts"]):
        raw, resource = shard(config["mode"], count, config["rate"], binaries, directory / str(i), authority)
        rows.append(raw)
        resources.append(resource)
    if {k: digest(v) for k, v in binaries.items()} != config["binary_sha256"]:
        raise RuntimeError("binary changed during trial")
    result = summarize(config["mode"], rows, config["counts"])
    result["shard_resources"] = resources
    result["cpu_ns_per_op"] = sum(r["total_cpu_ns"] for r in resources) / result["completed"] if all(resources) else None
    save(directory / "measurements.json", result)


def run_cell(mode, rate, seconds, binary_dir, directory):
    counts = validate_cell(mode, rate, seconds)
    if os.name != "nt" or seconds > 30 or sum(counts) > 150000:
        raise ValueError("only bounded Windows loopback cells supported")
    if any(shutil.disk_usage(p).free < 8 * 2**30 for p in (ROOT, tempfile.gettempdir())):
        raise RuntimeError("disk preflight failed")
    binaries = {
        k: binary_dir / ("perf_direct_peer.exe" if mode == "direct" else v)
        for k, v in [("client", "perf_rust_source.exe"), ("server", "wp8_interop_server.exe")]
    }
    scope = ("crates/nbsr-transport", "scripts", "vectors/wp8-local-admission")
    paths = sorted(
        set(
            git("diff", "--name-only", "HEAD", "--", *scope).splitlines()
            + git("ls-files", "-o", "--exclude-standard", "--", *scope).splitlines()
        )
    )
    directory.mkdir(parents=True, exist_ok=False)
    free = shutil.disk_usage(directory).free
    if free < 8 * 2**30:
        raise RuntimeError("insufficient space")
    with tempfile.TemporaryDirectory(prefix="p2c-") as tmp:
        authority = Path(tmp) / "authority"
        write_loopback_authority(authority)
        save(
            directory / "manifest.json",
            dict(
                schema="p2c-local-cell-v1",
                mode=mode,
                rate=rate,
                seconds=seconds,
                counts=counts,
                payload_bytes=1024,
                outstanding=1,
                instrumentation=True,
                host=platform.platform(),
                cpu=platform.processor(),
                logical_cpus=os.cpu_count(),
                commit=git("rev-parse", "HEAD"),
                dirty_source={p: digest(ROOT / p) if (ROOT / p).is_file() else "absent" for p in paths},
                lock_sha256=digest(TRANSPORT / "Cargo.lock"),
                ca_sha256=digest(authority / "ca.der"),
                binaries={k: str(v) for k, v in binaries.items()},
                binary_sha256={k: digest(v) for k, v in binaries.items()},
                build_provenance="prebuilt-unverified",
                started_ns=time.time_ns(),
            ),
        )
        cmd = [
            sys.executable,
            "-c",
            "from scripts.run_p2c_profile import worker; "
            "from pathlib import Path; import sys; worker(Path(sys.argv[1]), Path(sys.argv[2]))",
            str(directory),
            str(authority),
        ]
        with (directory / "worker.log").open("xb") as log:
            deadline = time.monotonic() + 99
            proc = spawn_owned(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
            job = proc.nbsr_job
            try:
                while proc.poll() is None:
                    if time.monotonic() >= deadline or shutil.disk_usage(directory).free < max(6 * 2**30, free - 2**31):
                        raise RuntimeError("trial limit reached")
                    time.sleep(0.1)
                if proc.returncode or job.members():
                    raise RuntimeError("worker failed or descendants remained")
            finally:
                try:
                    if job.members():
                        job.terminate()
                    proc.wait(timeout=5)
                    remaining = job.members()
                    save(directory / "cleanup.json", dict(remaining=remaining, worker_exit=proc.returncode))
                    if remaining:
                        raise RuntimeError("incomplete process cleanup")
                finally:
                    job.close()
    if Path(tmp).exists():
        raise RuntimeError("temporary authority cleanup failed")
    save(directory / "checksums.json", {str(p.relative_to(directory)): digest(p) for p in directory.rglob("*") if p.is_file()})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=RUNNABLE)
    parser.add_argument("--rate", type=float)
    parser.add_argument("--seconds", type=int, default=5)
    parser.add_argument("--binary-dir", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.mode is None and args.rate is None and args.output is None and args.binary_dir is None:
        print(json.dumps(list(matrix()), indent=2))
        return
    if None in (args.mode, args.rate, args.binary_dir, args.output):
        parser.error("provide mode, rate, binary-dir and fresh output directory")
    run_cell(args.mode, args.rate, args.seconds, args.binary_dir.resolve(), args.output.absolute())


if __name__ == "__main__":
    main()
