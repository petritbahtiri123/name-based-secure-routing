"""Opt-in positive two-VM fixture or native authority tests; checks default local.
Adapted from retained run-pair.py. Never stores private worker output.
"""

import hashlib
import json
import argparse
import re
import uuid
from pathlib import Path
import queue
import shlex
import subprocess
import threading
import time
import sys
import vm_pair_stage3 as stage3
import vm_pair_composed as composed
import vm_pair_stage4 as stage4

from vm_pair_overlay import BASE, GO, RUST, digest, overlay, pinned_sources

TAG = "nbsr-connector-38f485cf-" + uuid.uuid4().hex[:12]
ROOT = "/tmp/" + TAG
HERE = None
WORK_END = TOTAL_END = 0.0
CLEANING = False
EVENTS = []
HOSTS = {"client": "10.77.0.2", "server": "10.77.0.1"}
FILES = {"client": ["go-connector"], "server": ["rust-gateway", "request.cbor"]}
AUTHORITY_PROFILE = "connector-r1.5-native-tests-v1"
AUTHORITY_INPUTS = [
    "crates/nbsr-transport",
    "vectors/connector-registration-development-v1/request.cbor",
    "vectors/connector-authority-local-v1/cases.json",
    "vectors/federation-v0.1-schema-proposal/literal-fixtures.json",
    "vectors/federation-v0.1/signed-vectors.json",
]
AUTHORITY_TESTS = {
    "authority::clock::tests::" + name for name in (
        "age_boundary_and_monotonic_rollback", "outward_rounding_cannot_hide_a_three_second_window",
        "read_latency_and_age_expand_instead_of_resetting", "rejects_invalid_rate_bounds_and_utc",
        "slow_clock_uses_rate_error_denominator",
    )
} | {"r1_interval_failure_latches_existing_authority_clock",
     "r1_subsecond_monotonic_rollback_latches_even_when_utc_floor_is_unchanged"}
OPTS = [
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "ConnectTimeout=5",
    "-o",
    "ConnectionAttempts=1",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=1",
]
attempted = set()
started = set()
removed = set()
created = set()
processes = []
worker_receipts = set()


def host(role):
    return "nbsr-" + role


def ssh(role, command):
    return ["ssh", "-T", *OPTS, host(role), command]


def remaining(seconds):
    left = (TOTAL_END if CLEANING else WORK_END) - time.monotonic()
    if left <= 0:
        raise TimeoutError("shared trial deadline")
    return min(seconds, left)


def emit(event):
    EVENTS.append(event)
    print(event, flush=True)


def run(args, seconds=35):
    return subprocess.run(
        args, cwd=HERE, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=remaining(seconds)
    )


def checked(result, msg):
    if result.returncode:
        raise RuntimeError(msg + f" (exit {result.returncode})")
    return result.stdout


# Only the fixed artifact list determines names and lengths. The xz stream
# contains no paths. Never extract an archive or accept a partial transfer.
RECEIVE_BUNDLE = """
import json, lzma, sys
with lzma.open(sys.stdin.buffer, 'rb') as src:
    for name, size in json.loads(sys.argv[1]):
        data = src.read(size)
        if len(data) != size:
            raise ValueError('short transfer')
        with open(name, 'xb') as dst:
            dst.write(data)
    if src.read(1):
        raise ValueError('extra bytes')
"""


def stage(role, expected_hashes, *, compress=False, bundle=None):
    files = FILES[role]
    for name in files:
        if hashlib.sha256((HERE / name).read_bytes()).hexdigest() != expected_hashes[name]:
            raise ValueError("artifact changed after validation")
    if bundle is not None:
        if compress or not files or any(not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name) for name in files):
            raise ValueError("invalid bundle selection")
        manifest = [(name, (HERE / name).stat().st_size) for name in files]
        if any(not 0 < size <= 64 << 20 for _, size in manifest) or sum(n for _, n in manifest) > 96 << 20:
            raise ValueError("invalid bundle size")
    attempted.add(role)
    ip = HOSTS[role]
    check = f"""test "$(hostname -s)" = {role} && ip -o -4 addr show dev eth1 | grep -Fq " {ip}/24 " """
    checked(run(ssh(role, check + f" && umask 077 && mkdir -m 700 -- {ROOT}")), role + " identity or exclusive staging check failed")
    created.add(role)
    packed = bundle is None and (compress or "go-work" in FILES["client"])
    if packed:
        import lzma
        for name in files:
            item = HERE / (name + ".xz")
            if hashlib.sha256(lzma.decompress(item.read_bytes())).hexdigest() != expected_hashes[name]:
                raise ValueError("packed executable mismatch")
    suffix = ".xz" if packed else ""
    if bundle is None:
        checked(run(["scp", *([] if packed else ["-C"]), *OPTS, *["./" + f + suffix for f in files], host(role) + ":" + ROOT + "/"], 65), role + " transfer failed")
    # Pin the remote bytes to the validated manifest, even if local files change during SCP.
    hashes = [expected_hashes[f] + "  " + f for f in files]
    script = f"cd {ROOT} && printf '%s\\n' " + " ".join("'" + h + "'" for h in hashes) + " | sha256sum -c -"
    if packed:
        script = "cd " + ROOT + " && " + " && ".join("xz -d -- " + name + ".xz" for name in files) + " && " + script
    script += " && chmod 700 " + " ".join(f for f in files if f != "request.cbor")
    if "rust-stage3" in files or composed.BINARY in files:
        script += " && mkdir -m 700 fixture-tmp"
        if "rust-authority" in files:
            script += " && chmod 700 rust-authority"
    if role == "server" and "request.cbor" in files:
        script += " && mkdir -p crates/nbsr-transport vectors/connector-registration-development-v1 && mv request.cbor vectors/connector-registration-development-v1/request.cbor"
    if bundle is not None:
        receive = "python3 -B -c " + shlex.quote(RECEIVE_BUNDLE) + " " + shlex.quote(json.dumps(manifest))
        command = f"cd {ROOT} && umask 077 && {receive} && {script}"
        result = subprocess.run(ssh(role, command), input=bundle, cwd=HERE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=remaining(65))
    else:
        result = run(ssh(role, script))
    checked(result, role + " checksum/staging failed")
    emit(role + " staged_sha256_verified")


def start(role, command, *, worker="worker"):
    # Fixed identifiers only: these names become remote paths, never shell input.
    if role not in HOSTS or (worker != "worker" and (role, worker) not in {
        ("client", "registration"), ("client", "application"), ("server", "gateway")
    }):
        raise ValueError("unknown worker identity")
    if worker != "worker" and (role, worker) in worker_receipts:
        raise ValueError("duplicate worker start")
    worker_receipts.add((role, worker))
    started.add(role)
    remaining(1)
    # A remote completion file is written only after timeout has reaped its worker.
    # Missing receipt leaves staging retained and cleanup explicitly unconfirmed.
    command = (
        f"cd {ROOT} && rm -f -- {worker}.exit && : > {worker}.started && " + command + "; code=$?; printf '%s\\n' \"$code\" > " + ROOT + f'/{worker}.exit; exit "$code"'
    )
    p = subprocess.Popen(ssh(role, command), cwd=HERE, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return observe(p)


def observe(p):
    processes.append(p)
    q = queue.Queue(maxsize=100)
    overflow = threading.Event()
    q.overflow = overflow

    def reader():
        try:
            while True:
                line = p.stdout.readline(150000)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    overflow.set()
                    return
                q.put_nowait(line.rstrip(b"\r\n"))
        except (queue.Full, OSError):
            overflow.set()
        finally:
            try:
                q.put_nowait(None)
            except queue.Full:
                overflow.set()

    threading.Thread(target=reader, daemon=True).start()
    return p, q


def each(q, seconds):
    end = time.monotonic() + remaining(seconds)
    while True:
        if q.overflow.is_set():
            raise RuntimeError("worker output limit exceeded")
        left = min(end - time.monotonic(), remaining(seconds))
        if left <= 0:
            raise TimeoutError("worker observation deadline")
        line = q.get(timeout=left)
        if q.overflow.is_set():
            raise RuntimeError("worker output incomplete")
        if line is None:
            return
        yield line


def write(p, data):
    p.stdin.write(data)
    p.stdin.flush()


def test():
    worker_seconds = max(1, int(remaining(45)) - 4)
    cp, cq = start(
        "client",
        f"cd {ROOT} && printf 'CLIENT_READY\\n' && export NBSR_CONNECTOR_LOOPBACK=1 && timeout --kill-after=3s {worker_seconds}s ./go-connector '-test.run=^TestDevelopmentLoopbackProcess$' -test.count=1 -test.timeout=15s",
    )
    if next(each(cq, 18), None) != b"CLIENT_READY":
        raise RuntimeError("client not ready")
    worker_seconds = max(1, int(remaining(40)) - 4)
    sp, sq = start(
        "server",
        f"cd {ROOT} && timeout --kill-after=3s {worker_seconds}s ./rust-gateway --exact isolated_go_rust_control_registration --ignored --nocapture",
    )
    lines = each(sq, 35)
    for line in lines:
        if line.startswith(b"SPHERE_HANDOFF "):
            fixture = line[len(b"SPHERE_HANDOFF ") :]
            d = json.loads(fixture)
            port = validate_handoff(d)
            write(cp, fixture + b"\n")
            cp.stdin.close()
            del d, fixture, line
            break
    else:
        raise RuntimeError("Gateway did not emit an approved synthetic test fixture")
    cl = list(each(cq, 22))
    if cp.wait(timeout=remaining(3)) or not any(valid_client_cleanup(x) for x in cl):
        raise RuntimeError("Connector did not finish successfully with its private UDP socket released")
    emit("SPHERE_CONNECTOR_CLEANUP client_socket_released=true process_exit=0")
    write(sp, b"CONNECTOR_EXIT_0_SOCKET_RELEASED\n")
    sp.stdin.close()
    seen = set()
    for line in lines:
        event = validate_server_line(line, port)
        if event:
            if event in seen:
                raise RuntimeError("duplicate worker receipt")
            seen.add(event)
            emit(event)
    if sp.wait(timeout=remaining(3)) or seen != {"peer_verified", "gateway_cleanup_verified", "synthetic_positive_pass", "one_test_passed"}:
        raise RuntimeError("Gateway result incomplete")


def validate_handoff(d):
    if d.get("Case") != "positive":
        raise ValueError("fixture case mismatch")
    endpoint = d.get("Endpoint", "")
    match = re.fullmatch(r"10\.77\.0\.1:([0-9]+)", endpoint)
    if not match or not 1024 <= int(match[1]) <= 65535:
        raise ValueError("fixture endpoint mismatch")
    return match[1]


def valid_client_cleanup(line):
    match = re.fullmatch(rb"loopback_socket_released=10\.77\.0\.2:([0-9]+)", line)
    return bool(match and 1 <= int(match[1]) <= 65535)


def validate_server_line(line, port):
    if line.startswith(b"SPHERE_PEER "):
        match = re.fullmatch(rb"SPHERE_PEER 10\.77\.0\.2:([0-9]+) -> 10\.77\.0\.1:" + port.encode(), line)
        if not match or not 1 <= int(match[1]) <= 65535:
            raise ValueError("peer receipt mismatch")
        return "peer_verified"
    expected = {
        b"SPHERE_GATEWAY_CLEANUP ": (b"SPHERE_GATEWAY_CLEANUP gateway_socket_released=true owner_count=0", "gateway_cleanup_verified"),
        b"SPHERE_CONNECTOR_PASS ": (b"SPHERE_CONNECTOR_PASS synthetic_authority=true", "synthetic_positive_pass"),
    }
    for prefix, (exact, event) in expected.items():
        if line.startswith(prefix):
            if line != exact:
                raise ValueError("worker receipt mismatch")
            return event
    if line.startswith(b"test result:"):
        if not re.fullmatch(
            rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s", line
        ):
            raise ValueError("test result mismatch")
        return "one_test_passed"
    return None


def cleanup(role):
    role_workers = {name for owner, name in worker_receipts if owner == role}
    legacy_started = "worker" in role_workers or (role in started and not role_workers)
    require_exit = "test -f worker.exit && " if legacy_started else ""
    cmd = f'cd {ROOT} && {require_exit}if test -e worker.started; then test -f worker.exit || exit 5; fi && rm -f -- worker.started worker.exit go-connector go-work go-connector.xz go-work.xz rust-stage3-live.xz rust-gateway rust-authority rust-stage3 rust-stage3-live request.cbor vectors/connector-registration-development-v1/request.cbor && for d in fixture-tmp crates/nbsr-transport crates vectors/connector-registration-development-v1 vectors; do if test -d "$d"; then rmdir -- "$d" || exit 4; fi; done && cd /tmp && rmdir -- {ROOT} && test ! -e {ROOT}'
    named = sorted(role_workers - {"worker"})
    if named:
        checks = " && ".join(f"test -f {ROOT}/{name}.started && test -f {ROOT}/{name}.exit" for name in named)
        removals = " ".join(f"{ROOT}/{name}.{suffix}" for name in named for suffix in ("started", "exit"))
        if legacy_started:
            checks += f" && test -f {ROOT}/worker.exit"
        cmd = checks + " && rm -f -- " + removals + " && " + cmd
    checked(run(ssh(role, cmd)), role + " cleanup not verified")
    removed.add(role)
    emit(role + " staging_removed")


def execute(manifest):
    global WORK_END, TOTAL_END, CLEANING, FILES
    is_split = manifest.get("profile") == stage4.PROFILE
    is_composed = manifest.get("profile") == composed.PROFILE
    is_stage3 = manifest.get("profile") == stage3.PROFILE
    native = manifest.get("profile") in (AUTHORITY_PROFILE, stage3.PROFILE, composed.PROFILE, stage4.PROFILE)
    previous_files = FILES
    if is_split:
        FILES = {"client": ["go-connector", "rust-stage3-live"], "server": ["rust-stage3-live"]}
        if manifest["case"] in stage4.PAIR_CASES:
            FILES["client"].append("go-work")
    elif is_composed:
        FILES = {"client": ["go-connector"], "server": [composed.BINARY]}
    elif is_stage3:
        FILES = {role: list(stage3.BINARIES) for role in HOSTS}
    elif native:
        FILES = {role: ["rust-authority"] for role in HOSTS}
    EVENTS.clear()
    attempted.clear()
    started.clear()
    worker_receipts.clear()
    removed.clear()
    created.clear()
    processes.clear()
    CLEANING = False
    start_time = time.monotonic()
    WORK_END, TOTAL_END = start_time + 95, start_time + 120
    errors = []
    try:
        active_pair = is_split and manifest["case"] in stage4.PAIR_CASES
        if active_pair:
            stage4.prepare_active_hosts(sys.modules[__name__], manifest["artifacts"])
        elif is_split:
            stage4.preflight(sys.modules[__name__])
        if not active_pair:
            for role in HOSTS:
                stage(role, manifest["artifacts"])
        if is_split:
            stage4.execute_tests(sys.modules[__name__], manifest)
        elif is_composed:
            composed.execute_tests(sys.modules[__name__], manifest)
        elif is_stage3:
            stage3.execute_tests(sys.modules[__name__], manifest)
        elif native:
            test_authority()
        else:
            test()
    except (Exception, KeyboardInterrupt) as exc:
        errors.append("trial:" + type(exc).__name__)
    finally:
        CLEANING = True
        for p in processes:
            try:
                if p.stdin is not None and not p.stdin.closed:
                    p.stdin.close()
            except Exception as exc:
                errors.append("local_stdin_close:" + type(exc).__name__)
            try:
                if p.poll() is None:
                    try:
                        p.wait(timeout=remaining(2))
                    except (subprocess.TimeoutExpired, TimeoutError):
                        # Kill must still be attempted when the shared wait budget is exhausted.
                        p.kill()
                        p.wait(timeout=remaining(2))
            except Exception as exc:
                errors.append("local_reap:" + type(exc).__name__)
        for role in sorted(created):
            try:
                cleanup(role)
            except Exception as exc:
                errors.append(role + "_cleanup:" + type(exc).__name__)
        FILES = previous_files
    return {
        "base_sha": manifest["source_commit"] if native else BASE,
        "profile": manifest["profile"] if native else "connector-positive-pair",
        "synthetic_authority": True,
        "ready": "NOT_ESTABLISHED",
        "pass": not errors and attempted == removed,
        "errors": errors,
        "events": EVENTS,
        "elapsed_seconds": time.monotonic() - start_time,
        "staging_root": ROOT,
        "local_ssh_exit_codes": [p.poll() for p in processes],
        "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "cleanup_confirmed": attempted == removed and not any("cleanup:" in e or "reap:" in e for e in errors),
    }


def validate_authority_line(line):
    for name in AUTHORITY_TESTS:
        if line.startswith(("test " + name + " ").encode()):
            if line != ("test " + name + " ... ok").encode():
                raise ValueError("authority regression failed")
            return name
    if line.startswith(b"test result:"):
        if not re.fullmatch(rb"test result: ok\. 41 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in [0-9.]+s", line):
            raise ValueError("authority summary mismatch")
        return "authority_summary"
    return None


def test_authority():
    for role in HOSTS:
        seconds = max(1, int(remaining(20)) - 4)
        proc, lines = start(role, f"timeout --kill-after=3s {seconds}s ./rust-authority --test-threads=1")
        proc.stdin.close()
        seen = set()
        for line in each(lines, 20):
            event = validate_authority_line(line)
            if event:
                if event in seen:
                    raise ValueError("duplicate authority receipt")
                seen.add(event)
        if proc.wait(timeout=remaining(3)) != 0 or seen != AUTHORITY_TESTS | {"authority_summary"}:
            raise ValueError("authority result incomplete")
        emit(role + " native_authority_tests_passed=41 supplied_test_inputs=true")


def authority_receipt(repo, artifacts):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo).decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("invalid source commit")
    untracked = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *AUTHORITY_INPUTS], cwd=repo)
    if untracked.strip():
        raise ValueError("untracked build source")
    patch = subprocess.check_output(["git", "diff", "HEAD", "--", *AUTHORITY_INPUTS], cwd=repo)
    return {"profile": AUTHORITY_PROFILE, "source_commit": head,
            "source_patch_sha256": hashlib.sha256(patch).hexdigest(),
            "synthetic_authority": True, "provenance": "operator-declared build; not build attestation",
            "artifacts": {"rust-authority": hashlib.sha256((artifacts / "rust-authority").read_bytes()).hexdigest()}}


def check_authority_artifacts(repo, artifacts):
    expected = authority_receipt(repo, artifacts)
    record = json.loads((artifacts / "manifest.json").read_text())
    if record != expected:
        raise ValueError("authority artifact provenance mismatch")
    return expected


def source_receipt(repo):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo).decode().strip()
    if head != BASE:
        raise ValueError("source checkout must be the pinned base")
    originals = pinned_sources(repo)
    patched = overlay(*originals)
    return originals, patched


def record_artifacts(repo, artifacts):
    originals, patched = source_receipt(repo)
    changed = subprocess.check_output(["git", "diff", "HEAD", "--name-only"], cwd=repo).decode().splitlines()
    if set(changed) != {GO, RUST}:
        raise ValueError("build checkout must contain only the two overlay edits")
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "--", "interop/nbsr-go-peer", "crates/nbsr-transport"], cwd=repo
    )
    if untracked.strip():
        raise ValueError("build source contains untracked files")
    for path, expected in zip((GO, RUST), patched):
        if (repo / path).read_text(encoding="utf-8") != expected:
            raise ValueError("build checkout overlay mismatch")
    record = {
        "base_sha": BASE,
        "synthetic_authority": True,
        "provenance": "operator-declared build; hashes are not build attestation",
        "source_sha256": dict(zip((GO, RUST), map(digest, originals))),
        "overlay_sha256": dict(zip((GO, RUST), map(digest, patched))),
        "artifacts": {
            name: hashlib.sha256((artifacts / name).read_bytes()).hexdigest() for name in ("go-connector", "rust-gateway", "request.cbor")
        },
    }
    with (artifacts / "manifest.json").open("x", encoding="utf-8") as f:
        json.dump(record, f, indent=2)


def check_artifacts(repo, artifacts):
    originals = pinned_sources(repo)
    patched = overlay(*originals)
    record = json.loads((artifacts / "manifest.json").read_text())
    if (
        record.get("base_sha") != BASE
        or record.get("synthetic_authority") is not True
        or record.get("source_sha256") != dict(zip((GO, RUST), map(digest, originals)))
        or record.get("overlay_sha256") != dict(zip((GO, RUST), map(digest, patched)))
    ):
        raise ValueError("artifact provenance mismatch")
    for name in ("go-connector", "rust-gateway", "request.cbor"):
        if hashlib.sha256((artifacts / name).read_bytes()).hexdigest() != record["artifacts"].get(name):
            raise ValueError("artifact hash mismatch")
    request = subprocess.check_output(
        [
            "git",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "show",
            BASE + ":vectors/connector-registration-development-v1/request.cbor",
        ],
        cwd=repo,
    )
    if (artifacts / "request.cbor").read_bytes() != request:
        raise ValueError("request fixture mismatch")
    # Do not echo arbitrary manifest fields into the public receipt.
    return {
        "base_sha": BASE,
        "synthetic_authority": True,
        "source_sha256": record["source_sha256"],
        "overlay_sha256": record["overlay_sha256"],
        "artifacts": {name: record["artifacts"][name] for name in ("go-connector", "rust-gateway", "request.cbor")},
    }


def main():
    global HERE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path)
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--authority-tests", action="store_true", help="historical R1.5 component tests; not cross-VM interoperability")
    profiles.add_argument("--stage3-tests", action="store_true", help="Stage 3 native conformance on each VM; not cross-VM authority interoperability")
    profiles.add_argument("--composed-case", choices=composed.CASES, help="real Go/Rust native-provider control with named fixture authority")
    profiles.add_argument("--stage4-case", choices=stage4.CASES + stage4.PAIR_CASES, help="three supervised workers; real registration and application TLS; fixture authority")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--prepare", type=Path, help="write overlay copies to a NEW local directory")
    modes.add_argument("--record-artifacts", action="store_true")
    modes.add_argument("--run-vm", action="store_true", help="explicitly contact both configured VMs")
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    if (args.authority_tests or args.stage3_tests or args.composed_case or args.stage4_case) and args.prepare:
        parser.error("authority tests do not use the historical positive overlay")
    if args.prepare:
        originals, patched = source_receipt(args.repo)
        args.prepare.mkdir(parents=False, exist_ok=False)
        for path, text in zip((GO, RUST), patched):
            dest = args.prepare / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8", newline="\n")
        print("OVERLAY_PREPARED_LOCAL_ONLY")
        return
    if args.artifacts is None:
        parser.error("--artifacts is required for checks, recording or execution")
    HERE = args.artifacts.resolve()
    if args.record_artifacts:
        if args.authority_tests or args.stage3_tests or args.composed_case or args.stage4_case:
            record = stage4.receipt(args.repo, HERE, args.stage4_case) if args.stage4_case else (composed.receipt(args.repo, HERE, args.composed_case) if args.composed_case else (stage3.receipt(args.repo, HERE) if args.stage3_tests else authority_receipt(args.repo, HERE)))
            manifest_name = "manifest-" + args.stage4_case + ".json" if args.stage4_case else "manifest.json"
            with (HERE / manifest_name).open("x", encoding="utf-8") as f:
                json.dump(record, f, indent=2)
        else:
            record_artifacts(args.repo, HERE)
        print("ARTIFACT_HASHES_RECORDED_LOCAL_ONLY")
        return
    if args.stage4_case:
        manifest = stage4.check(args.repo, HERE, args.stage4_case)
    elif args.composed_case:
        manifest = composed.check(args.repo, HERE, args.composed_case)
    elif args.stage3_tests:
        manifest = stage3.check(args.repo, HERE)
    else:
        manifest = check_authority_artifacts(args.repo, HERE) if args.authority_tests else check_artifacts(args.repo, HERE)
    if not args.run_vm:
        print("ARTIFACTS_VALID_LOCAL_ONLY; VM execution not performed")
        return
    if args.evidence is None:
        parser.error("--run-vm requires a new --evidence directory")
    args.evidence.mkdir(parents=False, exist_ok=False)
    result = execute(manifest)
    result["manifest"] = manifest
    (args.evidence / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (args.evidence / "redacted.log").write_text("\n".join(EVENTS) + "\n", encoding="utf-8")
    raise SystemExit(0 if result["pass"] else 1)


if __name__ == "__main__":
    main()
