"""Supervise the Stage 5 fixture. Only the registration and relay connection spans hosts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import lzma
import tempfile
import os
from pathlib import Path
import re
import subprocess
import time

import stage5_local as fixture
import vm_pair as vm
import vm_pair_stage4 as s4

FILES = {"client": ["go-connector", "origin-connector", "stage5_local.py"],
         "server": ["rust-stage3-live", "stage5_local.py"]}
PROFILE = "stage5-private-origin-pair-v1"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def matrix(client, server, remote, rows, ports):
    cp, cq = client
    sp, sq = server
    s4.vm = vm
    for case in fixture.CASES:
        if remote and vm.remaining(20) < (6 if case == "stall" else 3):
            raise TimeoutError("case budget")
        start = case.encode() + b"\n"
        vm.write(cp, start)
        vm.write(sp, start)
        configs = released = unregistered = 0
        result = None
        signalled = False
        required = set(fixture.markers(case))
        if case not in ("wrong-grant", "stale"):
            required.add("STAGE4_NATIVE_P2D allow=true delivered=1 socket_released=true")
        required.add("STAGE4_CONTROL_PASS sessions=2 expired_registration_rejected=true fresh_native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true")
        for line in vm.each(sq, 22):
            line = line.removeprefix(b"test native_go_rust_private_origin ... ")
            if line.startswith(b"S4_GO_CONFIG "):
                configs += 1
                raw = line.split(b" ", 1)[1]
                cfg = s4.config(raw, "go", s4.CASES[0], configs, remote)
                ports["server"].add(int(cfg["Endpoint"].split(":")[1]))
                vm.write(cp, raw + b"\n")
            elif line == b"S4_GO_READ":
                got = s4.next_receipt(cq)
                if s4.socket_receipt(got, remote):
                    released += 1
                    ports["client"].add(int(got.split(b":")[1]))
                elif not re.fullmatch(rb"STAGE4_(REGISTERED session=[12]|EXPIRED old_registration_rejected=true|CLEANED session=[12] owner_count=0 socket_released=true|CONNECTOR_PASS sessions=2 owner_count=0 socket_released=true)", got):
                    raise ValueError("Go receipt")
                vm.write(sp, got + b"\n")
            elif line == b"S5_ORIGIN_READ":
                if case != "disconnect" or configs != 1 or signalled or s4.next_receipt(cq) != b"S5_ORIGIN_RECEIVED":
                    raise ValueError("unconfirmed disconnect")
                signalled = True
                vm.write(sp, b"S5_ORIGIN_RECEIVED\n")
            elif line == b"S4_GO_EXIT":
                if result or s4.next_receipt(cq) != b"PASS":
                    raise ValueError("Go exit")
                expected = fixture.expected_requests(case)
                receipt = s4.next_receipt(cq)
                match = re.fullmatch(f"S5_SINK {case} {expected} {expected} ([0-9]+)".encode(), receipt)
                if not match or not 1024 <= int(match[1]) <= 65535:
                    raise ValueError("origin counts")
                ports["tcp"].add(int(match[1]))
                result = dict(case=case, origin_requests=expected, connections=expected,
                              disconnect_confirmed=signalled, client_udp_releases=released)
                vm.write(sp, b"S4_GO_EXIT_OK\n")
            elif line == b"S5_DONE " + case.encode():
                if unregistered != 2 or not result or required or configs != 2 or released != 2 or signalled != (case == "disconnect"):
                    raise ValueError("incomplete case")
                rows.append(result)
                vm.emit("PASS " + case)
                break
            elif re.fullmatch(rb"test result: ok\. 1 passed; 0 failed; .*", line):
                required.remove("test result: ok. 1 passed; 0 failed")
            elif line == b"STAGE4_NATIVE_P2D unregistered=true delivered=0 socket_released=true":
                unregistered += 1
            elif line.startswith((b"STAGE5_", b"STAGE4_CONTROL_PASS", b"STAGE4_NATIVE_P2D ")):
                required.remove(line.decode())
            elif line not in (b"", b"running 1 test", b"ok") and not line.startswith(b"PASS "):
                raise ValueError("unexpected gateway output")
        else:
            raise ValueError("missing gateway completion")
    for proc, q in (client, server):
        proc.stdin.close()
        if list(vm.each(q, 6)) or proc.wait(timeout=vm.remaining(4)):
            raise ValueError("worker exit")


def parallel(fn):
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(fn, FILES))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--verified-local", type=Path, help="explicitly select the two test VMs")
    args = parser.parse_args()
    remote = args.verified_local is not None
    mode = "vm" if remote else "local"
    vm.HERE = args.artifacts.resolve()
    vm.FILES = FILES
    vm.TAG = vm.TAG.replace("38f485cf", "stage5")
    vm.ROOT = "/tmp/" + vm.TAG
    hashes = {name: digest(vm.HERE / name) for files in FILES.values() for name in files}
    for module in (vm, s4):
        if digest(vm.HERE / Path(module.__file__).name) != digest(Path(module.__file__)):
            raise ValueError("supervisor drift")
    if hashes["stage5_local.py"] != digest(Path(fixture.__file__)):
        raise ValueError("fixture drift")
    report = dict(profile=PROFILE, mode=mode, sha256=hashes, runner=digest(Path(__file__)),
                  helpers=[digest(Path(m.__file__)) for m in (vm, s4)],
                  cases=[], tag=vm.TAG, events=vm.EVENTS, passed=False)
    if remote:
        local = json.loads(args.verified_local.read_text())
        if (local["passed"] is not True or local["mode"] != "local" or local["profile"] != PROFILE
                or local["helpers"] != report["helpers"] or local["sha256"] != hashes or local["runner"] != report["runner"]
                or [r["case"] for r in local["cases"]] != list(fixture.CASES)):
            raise ValueError("local matrix mismatch")
    args.evidence.touch(exist_ok=False)
    if remote:
        packed = tempfile.TemporaryDirectory()
        for name, expected in hashes.items():
            data = (vm.HERE / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("artifact drift")
            target = Path(packed.name) / name
            target.write_bytes(data)
            target.with_name(name + ".xz").write_bytes(lzma.compress(data, preset=5))
        vm.HERE = Path(packed.name)
    start = time.monotonic()
    vm.WORK_END, vm.TOTAL_END = start + 100, start + 120
    ports = {"server": set(), "client": set(), "tcp": set()}

    def launch(role):
        cmd = ["python3", "-B", "stage5_local.py"]
        if role == "server":
            cmd.append("gateway")
        if not remote:
            return vm.observe(subprocess.Popen(cmd, cwd=vm.HERE, env=dict(os.environ, NBSR_STAGE5_PAIR=mode),
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
        ttl = max(1, int(vm.remaining(70)) - 4)
        return vm.start(role, f"export NBSR_STAGE5_PAIR=vm TMPDIR={vm.ROOT}; timeout -k 2 {ttl} " + " ".join(cmd))

    def preflight(role):
        ip = vm.HOSTS[role]
        cmd = (f'test "$(hostname -s)" = {role} && ip -o -4 addr show dev eth1 | grep -Fq " {ip}/24 " '
               '&& command -v python3 ss timeout sha256sum xz >/dev/null')
        if role == "client":
            cmd += """ && python3 -c 'import socket; assert socket.gethostbyname("client") == "10.77.0.2"' """
            cmd += f""" && test "$(getent ahostsv4 client | awk '{{print $1}}' | sort -u)" = {ip}"""
        s4.preflight(vm, (role,), prerequisite=cmd)
        vm.emit(role + " identity_verified")

    def cleanup(role):
        if role not in vm.created:
            if role in vm.attempted:
                raise ValueError("unconfirmed staging")
            return
        checks = []
        if role in vm.started:
            checks.append("test -s worker.exit")
        for key, flag in [(role, "-Huan"), ("tcp", "-Hltn")]:
            if key == "tcp" and role != "client":
                continue
            if ports[key]:
                expr = " or ".join(f"sport = :{p}" for p in sorted(ports[key]))
                checks.append(f"""rows=$(ss {flag} '( {expr} )') && test -z "$rows" """)
        extra = "stage5_local.py" + (" origin-connector" if role == "client" else "")
        extra += " " + " ".join(name + ".xz" for name in FILES[role])
        cmd = " && ".join([f"cd {vm.ROOT}", *checks, "rm -f -- " + extra])
        vm.checked(vm.run(vm.ssh(role, cmd), 10), role + " postflight")
        if report.get("workers_exit_zero"):
            vm.emit(role + " sockets_absent")
        vm.cleanup(role)

    try:
        if remote:
            parallel(preflight)
            parallel(lambda role: vm.stage(role, hashes, compress=True))
        matrix(launch("client"), launch("server"), remote, report["cases"], ports)
        report["workers_exit_zero"] = True
    except Exception as exc:
        report["error"] = type(exc).__name__
        if isinstance(exc, (ValueError, RuntimeError)):
            vm.emit(str(exc)[:90])
    finally:
        vm.CLEANING = True
        for proc in vm.processes:
            if proc.poll() is None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=vm.remaining(4))
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=vm.remaining(2))
        try:
            if remote:
                parallel(cleanup)
            report["passed"] = bool(report.get("workers_exit_zero") and (not remote or vm.removed == set(FILES)))
        finally:
            if remote:
                packed.cleanup()
            report["removed"] = sorted(vm.removed)
            report["seconds"] = time.monotonic() - start
            args.evidence.write_text(json.dumps(report, indent=2))
    return report["passed"]


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
