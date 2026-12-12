"""Stage 4 split worker orchestration; shared runner supervision, no IPC authority."""

from concurrent.futures import ThreadPoolExecutor
import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import hashlib
import vm_pair_composed as composed
import vm_pair_stage3 as native

vm = None
PROFILE = "connector-stage4-split-v1"

CASES = ("reconnect-after-expiry", "r2-controller", "r2-normal", "r2-emergency", "renew-clock-loss")
PAIR_CASES = ("pair-r2-controller", "pair-r2-normal", "pair-r2-emergency", "pair-disconnect")
BOUND_CASES = ("pair-saturation", "pair-outage")
R2_OUTAGE_CASES = tuple("pair-outage-" + case for case in ("r2-controller", "r2-normal", "r2-emergency"))
PAIR_CASES += BOUND_CASES + R2_OUTAGE_CASES
PAIR_TESTS = ("stage4_pair_quic_server", "stage4_pair_quic_owner")
TESTS = ("stage4_split_gateway_worker", "stage4_split_application_worker")


def clean(line):
    for name in TESTS:
        prefix = ("test " + name + " ... ").encode()
        if line.startswith(prefix):
            return line[len(prefix) :]
    return line


def next_receipt(q):
    for line in vm.each(q, 10):
        line = clean(line)
        if line in (b"", b"running 1 test"):
            continue
        return line
    raise ValueError("worker EOF before receipt")


def config(raw, kind, case, seq, remote, *, local_epoch=None, signed_matrix=False):
    if local_epoch is not None and ((remote and not signed_matrix) or case != CASES[0] or kind != "go" or type(local_epoch) is not int):
        raise ValueError("invalid current registration scope")
    start = 1750000100 if local_epoch is None else local_epoch
    if len(raw) > 128 * 1024:
        raise ValueError("fixture size")
    d = json.loads(raw)
    endpoint = d.get("endpoint" if kind == "app" else "Endpoint", "")
    address = "10.77.0.1" if remote else "127.0.0.1"
    if not re.fullmatch(re.escape(address) + r":(?:[0-9]{4,5})", endpoint) or not 1024 <= int(endpoint.split(":")[1]) <= 65535:
        raise ValueError("fixture endpoint")
    if kind == "app":
        if (
            set(d) != {"seq", "endpoint", "registered", "allow", "material", "profile", "fixture"}
            or type(d["seq"]) is not int
            or d["seq"] != seq
            or d["profile"] != ("connector-stage6-split-v2" if case == "stage6" else "connector-stage4-split-v1")
            or d["fixture"] is not True
        ):
            raise ValueError("application phase binding")
        expected = (
            [(False, False), (True, True), (True, False), (False, False), (True, True)]
            if case == CASES[0]
            else [(True, True)] if case == "stage6" else [(True, True), (True, False)]
        )
        if (
            seq > len(expected)
            or (d["registered"], d["allow"]) != expected[seq - 1]
            or type(d["registered"]) is not bool
            or type(d["allow"]) is not bool
        ):
            raise ValueError("application scenario")
        arrays = d["material"]
        if type(arrays) is not list or len(arrays) != 3:
            raise ValueError("test TLS inventory")
    else:
        fields = {"Endpoint", "Case", "Now", "CA", "Cert", "Key", "ServerKey", "Request"}
        if case == CASES[0]:
            fields.add("PreviousCleanupSession")
        if set(d) != fields or d["Case"] != case or type(d["Now"]) is not int or d["Now"] != start + seq - 1:
            raise ValueError("registration fixture binding")
        arrays = [d[k] for k in ("CA", "Cert", "Key", "ServerKey", "Request")]
        if case == CASES[0] and d["PreviousCleanupSession"] != [115] * 16:
            raise ValueError("previous cleanup session")
    if any(type(a) is not list or not 1 <= len(a) <= 16384 or any(type(v) is not int or not 0 <= v <= 255 for v in a) for a in arrays):
        raise ValueError("test TLS bytes")
    return d


def socket_receipt(line, remote):
    address = b"10.77.0.2" if remote else b"127.0.0.1"
    match = re.fullmatch(b"loopback_socket_released=" + re.escape(address) + rb":([0-9]+)", line)
    return bool(match and 1 <= int(match[1]) <= 65535)


def go_exit(cp, cq, reconnect, remote=False):
    cp.stdin.close()
    lines = list(vm.each(cq, 8))
    if reconnect:
        if lines != [b"PASS"]:
            raise ValueError("registration final receipt")
    else:
        if (
            len(lines) != 3
            or not socket_receipt(lines[0], remote)
            or lines[1:] != [b"STAGE3_CONNECTOR_PASS owner_count=0 socket_released=true gateway_policy=supplied_fixture", b"PASS"]
        ):
            raise ValueError("negative registration cleanup")
    if cp.wait(timeout=vm.remaining(3)) != 0:
        raise ValueError("registration process exit")


def orchestrate(cp, cq, ap, aq, sp, sq, case, remote=False):
    seq = configs = results = 0
    state = "idle"
    registered = False
    go_done = summary = False
    final = set()
    for line in vm.each(sq, 75):
        line = clean(line)
        if line.startswith((b"S4_GO_CONFIG ", b"STAGE3_HANDOFF ")):
            configs += 1
            raw = line.split(b" ", 1)[1]
            config(raw, "go", case, configs, remote)
            vm.write(cp, raw + b"\n")
        elif line == b"S4_GO_READ":
            got = next_receipt(cq)
            if not re.fullmatch(
                rb"(?:STAGE4_REGISTERED session=[12]|STAGE4_EXPIRED old_registration_rejected=true|loopback_socket_released=(?:127\.0\.0\.1|10\.77\.0\.2):[0-9]+|STAGE4_CLEANED session=[12] owner_count=0 socket_released=true|STAGE4_CONNECTOR_PASS sessions=2 owner_count=0 socket_released=true)",
                got,
            ):
                raise ValueError("registration observation")
            if got.startswith(b"loopback_socket_released=") and not socket_receipt(got, remote):
                raise ValueError("registration socket scope")
            vm.write(sp, got + b"\n")
        elif line in (b"S4_GO_EXIT", b"S4_NEGATIVE_GO_EXIT"):
            if go_done:
                raise ValueError("duplicate registration exit")
            go_exit(cp, cq, case == CASES[0], remote)
            go_done = True
            vm.write(sp, b"S4_GO_EXIT_OK\n" if case == CASES[0] else b"STAGE3_CONNECTOR_EXIT_0_SOCKET_RELEASED\n")
        elif line.startswith(b"S4_APP_CONFIG "):
            if state != "idle":
                raise ValueError("duplicate application configuration")
            seq += 1
            raw = line.split(b" ", 1)[1]
            d = config(raw, "app", case, seq, remote)
            registered = d["registered"]
            state = "configured"
            vm.write(ap, raw + b"\n")
        elif line.startswith(b"S4_APP_GO "):
            if line != f"S4_APP_GO {seq}".encode() or state != "configured" or not registered:
                raise ValueError("stale or duplicate application phase")
            state = "opened"
            vm.write(ap, line + b"\n")
        elif line.startswith(b"S4_APP_READ "):
            if line != f"S4_APP_READ {seq}".encode() or state != ("opened" if registered else "configured"):
                raise ValueError("application cleanup phase")
            got = next_receipt(aq)
            if got != f"S4_APP_DONE {seq}".encode():
                raise ValueError("application cleanup sequence")
            vm.write(sp, got + b"\n")
            state = "cleaned"
        elif line.startswith(b"S4_APP_RESULT "):
            if (
                state != "cleaned"
                or line
                != f"S4_APP_RESULT seq={seq} registered={str(registered).lower()} delivered={int(d['allow'])} socket_released=true".encode()
            ):
                raise ValueError("application result binding")
            vm.emit(line.decode())
            results += 1
            state = "idle"
        elif line.startswith(b"test result:"):
            if summary or not re.fullmatch(
                rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s", line
            ):
                raise ValueError("gateway summary")
            summary = True
        elif line.startswith(
            (b"STAGE4_COMPOSED_P2D_PASS ", b"STAGE4_NEGATIVE_P2D_PASS ", b"STAGE4_CONTROL_PASS ", b"STAGE3_CONTROL_PASS ")
        ):
            exact = {
                b"STAGE4_COMPOSED_P2D_PASS": b"STAGE4_COMPOSED_P2D_PASS registration_wire=go-rust application_wire=rust-quinn fixture_sources=true sessions=2 delivered=2 denied_p2d=1 denied_unregistered_route=2 owned=0 socket_released=true",
                b"STAGE4_CONTROL_PASS": b"STAGE4_CONTROL_PASS sessions=2 expired_registration_rejected=true fresh_native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true",
                b"STAGE4_NEGATIVE_P2D_PASS": f"STAGE4_NEGATIVE_P2D_PASS case={case} delivered=1 denied_payloads=0 owned=0 socket_released=true".encode(),
                b"STAGE3_CONTROL_PASS": f"STAGE3_CONTROL_PASS case={case} native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true".encode(),
            }
            if exact.get(line.split(b" ", 1)[0]) != line:
                raise ValueError("final result mismatch")
            tag = line.split(b" ", 1)[0]
            if tag in final:
                raise ValueError("duplicate final receipt")
            final.add(tag)
            vm.emit(line.decode())
        elif line in (b"", b"running 1 test", b"ok") or line.startswith(b"PASS "):
            continue
        else:
            raise ValueError("unexpected gateway output; private diagnostics suppressed")
    expected = 5 if case == CASES[0] else 2
    required = (
        {b"STAGE4_COMPOSED_P2D_PASS", b"STAGE4_CONTROL_PASS"} if case == CASES[0] else {b"STAGE4_NEGATIVE_P2D_PASS", b"STAGE3_CONTROL_PASS"}
    )
    if (
        not go_done
        or not summary
        or final != required
        or seq != expected
        or results != expected
        or state != "idle"
        or configs != (2 if case == CASES[0] else 1)
        or sp.wait(timeout=vm.remaining(3))
    ):
        raise ValueError("incomplete split scenario")
    ap.stdin.close()
    tail = [clean(x) for x in vm.each(aq, 8)]
    if not tail or tail[0] != f"S4_APP_EXIT trials={expected}".encode() or ap.wait(timeout=vm.remaining(3)):
        raise ValueError("application process exit")
    if any(x not in (tail[0], b"", b"ok") and not x.startswith(b"test result:") for x in tail):
        raise ValueError("unexpected application tail")
    summaries = [x for x in tail if x.startswith(b"test result:")]
    if len(summaries) != 1 or not re.fullmatch(
        rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s", summaries[0]
    ):
        raise ValueError("application summary")


def local(artifacts, case, evidence):
    global vm
    import vm_pair as driver

    vm = driver
    if case not in CASES + PAIR_CASES:
        raise ValueError("unselected case")
    evidence.mkdir(exist_ok=False)
    vm.EVENTS.clear()
    vm.processes.clear()
    vm.CLEANING = False
    vm.WORK_END = time.monotonic() + 95
    vm.TOTAL_END = vm.WORK_END + 25
    env = os.environ | {"NBSR_STAGE4_SPLIT": "local", "NBSR_STAGE3_CASE": case, "NBSR_CONNECTOR_STAGE3": "1"}
    errors = []
    try:

        def spawn(cmd):
            return vm.observe(subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env))

        if case in PAIR_CASES:
            execute_active_pair(vm, case, local_artifacts=artifacts)
        else:
            cp, cq = spawn([str(artifacts / "go-connector"), "-test.run=^TestStage3ComposedProcess$", "-test.count=1", "-test.timeout=60s"])
            ap, aq = spawn([str(artifacts / "rust-stage3-live"), "--exact", TESTS[1], "--ignored", "--nocapture", "--test-threads=1"])
            sp, sq = spawn([str(artifacts / "rust-stage3-live"), "--exact", TESTS[0], "--ignored", "--nocapture", "--test-threads=1"])
            orchestrate(cp, cq, ap, aq, sp, sq, case)
    except Exception as exc:
        errors.append(type(exc).__name__ + ":" + str(exc))
    finally:
        for p in vm.processes:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3)
        record = {
            "case": case,
            "pass": not errors,
            "errors": errors,
            "events": vm.EVENTS,
            "worker_exits": [p.poll() for p in vm.processes],
            "processes_reaped": all(p.poll() is not None for p in vm.processes),
            "fixture_sources": True,
        }
        (evidence / "result.json").write_text(json.dumps(record, indent=2))
    return not errors


def receipt(repo, artifacts, case):
    if case not in CASES + PAIR_CASES:
        raise ValueError("unselected split case")
    pair = case in PAIR_CASES
    selected = PAIR_TESTS if pair else TESTS
    inputs = composed.INPUTS + ("docs/protocol/registries/core-v0.2-connector-connect-overlay.json",)
    if pair:
        inputs += ("client/nbsr-go-client", "interop/nbsr-go-peer/wirepeer", "interop/nbsr-go-peer/internal/transport")
    head, files = native.source_inventory(repo, inputs)
    names = json.loads((artifacts / "test-inventory.json").read_bytes())
    if (
        type(names) is not list
        or names != sorted(set(names))
        or not all(type(n) is str and re.fullmatch(r"[A-Za-z0-9_:]+", n) for n in names)
        or not set(selected) <= set(names)
    ):
        raise ValueError("split test inventory")
    return {
        "profile": PROFILE,
        "case": case,
        "source_commit": head,
        "source_sha256": files,
        "artifacts": {n: hashlib.sha256((artifacts / n).read_bytes()).hexdigest() for n in (("go-connector", "rust-stage3-live", "go-work") if pair else ("go-connector", "rust-stage3-live"))},
        "test_inventory": names,
        "selected_tests": list(selected),
        "synthetic_authority": True,
        "ready": "NOT_ESTABLISHED",
        "roles": {"client": ["registration", "owner"], "server": ["application-peer"]} if pair else {"client": ["registration", "application"], "server": ["gateway"]},
    }


def check(repo, artifacts, case):
    expected = receipt(repo, artifacts, case)
    if json.loads((artifacts / ("manifest-" + case + ".json")).read_bytes()) != expected:
        raise ValueError("split artifact provenance mismatch")
    return expected


def preflight(driver, roles=("client", "server"), *, prerequisite="true"):
    for role in roles:
        command = "test \"$(uname -m)\" = x86_64 && test \"$(id -u)\" = 1001 && awk '/MemAvailable:/ {if ($2 < 1048576) exit 1; found=1} END {if (!found) exit 1}' /proc/meminfo && df -Pk /tmp | awk 'NR==2 {if ($4 < 1048576) exit 1; found=1} END {if (!found) exit 1}'"
        driver.checked(driver.run(driver.ssh(role, prerequisite + " && " + command), 12), role + " resource preflight failed")
        driver.emit(role + " resource_preflight_pass min_available_ram_mib=1024 min_disk_mib=1024")


def prepare_active_hosts(vm, hashes):
    def prepare(role):
        preflight(vm, (role,))
        vm.stage(role, hashes)
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(prepare, ("client", "server")))


def peer_handoff(row, server_ip="10.77.0.1"):
    data = row.removeprefix(b"PAIR_PRIVATE ")
    fixture = json.loads(data)
    if set(fixture) != {"Endpoint","CA","Cert","Key"} or not re.fullmatch(re.escape(server_ip) + r":[1-9][0-9]{3,4}",fixture["Endpoint"]):
        raise ValueError("private peer fixture shape")
    port = int(fixture["Endpoint"].split(":")[1])
    if not 1024 <= port <= 65535 or any(not isinstance(fixture[k],list) or not 1 <= len(fixture[k]) <= 16384 or not all(type(v) is int and 0<=v<=255 for v in fixture[k]) for k in ("CA","Cert","Key")):
        raise ValueError("private peer fixture bounds")
    return data, port


def execute_active_pair(vm, case, *, local_artifacts=None):
    loopback = local_artifacts is not None
    server_ip, client_ip = ("127.0.0.1", "127.0.0.1") if loopback else ("10.77.0.1", "10.77.0.2")
    scenario = case.removeprefix("pair-outage-") if case in R2_OUTAGE_CASES else case.removeprefix("pair-")
    def launch(role, name, extra=""):
        if loopback:
            env = os.environ | dict(item.split("=", 1) for item in extra.split())
            env.update(NBSR_PAIR_CASE=scenario, NBSR_STAGE4_PAIR_LOCAL="1")
            return vm.observe(subprocess.Popen(
                [str(local_artifacts / "rust-stage3-live"), "--exact", name, "--ignored", "--nocapture", "--test-threads=1"],
                cwd=local_artifacts, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ))
        return vm.start(role, f"env TMPDIR={vm.ROOT}/fixture-tmp NBSR_PAIR_CASE={scenario} NBSR_STAGE4_PAIR_LOCAL={int(loopback)} {extra} timeout --kill-after=3s 45s ./rust-stage3-live --exact {name} --ignored --nocapture --test-threads=1")
    server, sq = launch("server", PAIR_TESTS[0])
    def rows(q, name):
        for row in vm.each(q, 48):
            yield row.removeprefix(f"test {name} ... ".encode())
    peer = rows(sq, PAIR_TESTS[0])
    for row in peer:
        if row.startswith(b"PAIR_PRIVATE "):
            break
        if row not in (b"", b"running 1 test"):
            raise ValueError("unexpected peer startup")
    else:
        raise ValueError("missing peer handoff")
    data, port = peer_handoff(row, server_ip)
    extra = "NBSR_CONNECTOR_GO_TEST=./go-connector NBSR_STAGE4_QUIC_WORK_TEST=./go-work"
    if case in BOUND_CASES or case in R2_OUTAGE_CASES:
        flag = "NBSR_STAGE4_SATURATION_FIXTURE" if scenario == "saturation" else "NBSR_STAGE4_TEMPORARY_OUTAGE_FIXTURE"
        extra += f" {flag}=1"
    owner, oq = launch("client", PAIR_TESTS[1], extra)
    vm.write(owner,data+b"\n")
    if case in BOUND_CASES:
        return finish_bound_pair(vm, scenario, owner, rows(oq, PAIR_TESTS[1]), server, peer, port, server_ip, client_ip)
    owner.stdin.close()
    expected = (b"PAIR_LOSS remote=true code=21316 stream=4 owned_before_cleanup=1" if scenario=="disconnect" else
                b"STAGE4_R2_QUIC_DENIED active_response_completed=true case=r2-emergency" if scenario=="r2-emergency" else
                f"STAGE4_R2_QUIC_TERMINATED retained=1 explicit_retry=1 streams=0 case={scenario}".encode())
    summary = rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s"
    # Keep only allowlisted receipts. Never retain the private handoff or arbitrary worker output.
    required = [expected]
    if case in R2_OUTAGE_CASES:
        required.insert(0, b"STAGE4_OUTAGE_R2_PASS successor_rejected=true")
    owner_receipts = [line for line in rows(oq,PAIR_TESTS[1]) if line in required or re.fullmatch(summary,line)]
    if owner_receipts[:-1] != required or not re.fullmatch(summary,owner_receipts[-1]) or owner.wait(timeout=vm.remaining(4)):
        raise ValueError("active owner result incomplete")
    for receipt in required:
        vm.emit(receipt.decode())
    peer_port = None
    confirmed = summaries = 0
    for line in peer:
        match = re.fullmatch(rf"PAIR_STREAM case={scenario} peer={re.escape(client_ip)}:([0-9]+) stream=4 credit_slot=0".encode(),line)
        if match:
            if peer_port is not None:
                raise ValueError("duplicate stream receipt")
            peer_port=int(match[1])
        confirmed += line==b"STAGE4_QUIC_APPLICATION_PASS requests=1 payload_match=true socket_released=true fixture_authority=true"
        summaries += bool(re.fullmatch(summary,line))
    if not peer_port or confirmed!=1 or summaries!=1 or server.wait(timeout=vm.remaining(4)):
        raise ValueError("active peer result incomplete")
    vm.emit(f"pair_verified case={scenario} client={client_ip}:{peer_port} server={server_ip}:{port} stream=4 credit_slot=0")
    def verify_socket(role, used):
        if loopback:
            return check_loopback_socket(used)
        command = f"rows=$(ss -Huan 'sport = :{used}') && test -z \"$rows\""
        vm.checked(vm.run(vm.ssh(role, command), 12), role + " UDP postflight failed")
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(verify_socket, ("client", "server"), (peer_port, port)))
    vm.emit("both_application_sockets_absent")


def check_loopback_socket(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", port))


def finish_bound_pair(vm, scenario, owner, owner_rows, server, peer_rows, first_port, server_ip="10.77.0.1", client_ip="10.77.0.2"):
    summary = rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s"
    ports = []
    peer_port = first_port
    client_port = None
    credits = 0
    saw_summary = False
    for line in peer_rows:
        if line.startswith(b"PAIR_PRIVATE "):
            if len(ports) != 1 or peer_port is not None:
                raise ValueError("unexpected second peer")
            data, peer_port = peer_handoff(line, server_ip)
            vm.write(owner, data + b"\n")
            owner.stdin.close()
        elif line == b"STAGE4_SATURATION_PEER epoch=1 distinct_slots=64":
            if ports or scenario != "saturation":
                raise ValueError("unexpected saturation evidence")
            credits += 1
        elif line.startswith(b"PAIR_BOUND_STREAM "):
            match = re.fullmatch(rf"PAIR_BOUND_STREAM peer={re.escape(client_ip)}:([0-9]+) stream=4 credit_slot=0".encode(), line)
            if not match or client_port is not None or not 1 <= int(match[1]) <= 65535:
                raise ValueError("invalid peer observation")
            client_port = int(match[1])
        elif line == b"STAGE4_QUIC_APPLICATION_PASS requests=1 payload_match=true socket_released=true fixture_authority=true":
            if client_port is None or peer_port is None:
                raise ValueError("unbound cleanup")
            ports.append((client_port, peer_port))
            client_port = peer_port = None
        elif re.fullmatch(summary, line):
            saw_summary = True
    if len(ports) != 2 or credits != int(scenario == "saturation") or not saw_summary or server.wait(timeout=vm.remaining(4)):
        raise ValueError("incomplete bounded peer evidence")
    evidence = b"STAGE4_BOUND_PASS pending=4 streams=8 credits=64" if scenario == "saturation" else b"STAGE4_OUTAGE_PASS fresh=1 stale_rejected=1 blocked_read_deadline=exact"
    completion = f"PAIR_BOUND_OWNER sessions=2 owned=0 case={scenario}".encode()
    retained = [row for row in owner_rows if row in (evidence, completion) or re.fullmatch(summary, row)]
    if len(retained) != 3 or retained[:2] != [evidence, completion] or owner.wait(timeout=vm.remaining(4)):
        raise ValueError("incomplete bounded owner evidence")
    for role, used in zip(("client", "server"), zip(*ports)):
        for port in sorted(set(used)):
            if server_ip == "127.0.0.1":
                check_loopback_socket(port)
                continue
            command = f"rows=$(ss -Huan 'sport = :{port}') && test -z \"$rows\""
            vm.checked(vm.run(vm.ssh(role, command), 12), role + " UDP postflight failed")
    vm.emit(evidence.decode())
    vm.emit("both_sessions_application_sockets_absent")


def execute_tests(driver, manifest):
    global vm
    vm = driver
    case = manifest["case"]
    if case in PAIR_CASES:
        return execute_active_pair(driver,case)
    if case not in CASES:
        raise ValueError("unselected split case")
    seconds = max(1, int(vm.remaining(80)) - 4)
    cp, cq = vm.start(
        "client",
        f"export NBSR_CONNECTOR_STAGE3=1 NBSR_STAGE3_TWO_VM=1 NBSR_STAGE4_SPLIT=vm; timeout --kill-after=3s {seconds}s ./go-connector '-test.run=^TestStage3ComposedProcess$' -test.count=1 -test.timeout=70s",
        worker="registration",
    )
    seconds = max(1, int(vm.remaining(75)) - 4)
    ap, aq = vm.start(
        "client",
        f"export NBSR_STAGE4_SPLIT=vm; timeout --kill-after=3s {seconds}s ./rust-stage3-live --exact {TESTS[1]} --ignored --nocapture --test-threads=1",
        worker="application",
    )
    seconds = max(1, int(vm.remaining(70)) - 4)
    sp, sq = vm.start(
        "server",
        f"export TMPDIR={vm.ROOT}/fixture-tmp NBSR_STAGE4_SPLIT=vm NBSR_STAGE3_CASE={case}; timeout --kill-after=3s {seconds}s ./rust-stage3-live --exact {TESTS[0]} --ignored --nocapture --test-threads=1",
        worker="gateway",
    )
    orchestrate(cp, cq, ap, aq, sp, sq, case, remote=True)
    vm.emit(f"split_case_pass case={case} workers=3 owned=0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--case", choices=CASES + PAIR_CASES, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(0 if local(args.artifacts.resolve(), args.case, args.evidence) else 1)
