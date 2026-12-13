"""Stage 5 relay or opt-in Stage 6 direct Go client and Connector pair."""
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
import sys
import time

import stage5_local as fixture
import vm_pair as vm
import vm_pair_stage4 as s4

FILES = {"client": ["go-connector", "origin-connector", "stage5_local.py"],
         "server": ["rust-stage3-live", "stage5_local.py"]}
PROFILE = "stage5-private-origin-pair-v1"
ADMITTED = "S6_STREAM_ADMITTED fresh_pop=true stale_proof_rejected=true"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def matrix(client, server, remote, rows, ports, application=None, epoch=None, scenario=None, deliver=None, lifecycle=None, *, split=False, workload=None):
    revoked = scenario not in (None, "allow")
    denial = f"S7_REVOKED mode={scenario} dispatch=0"
    status = 403 if revoked else 200
    live_denial = deliver is not None
    cp, cq = client
    sp, sq = server
    s4.vm = vm
    handed = False
    registered = False
    for case in (("allow",) if application else fixture.CASES):
        if remote and vm.remaining(20) < (6 if case == "stall" else 3):
            raise TimeoutError("case budget")
        start = case.encode() + b"\n"
        vm.write(cp, start)
        vm.write(sp, start)
        configs = released = unregistered = 0
        result = None
        signalled = False
        required = set(fixture.markers(case))
        if application:
            required.remove("STAGE5_RELAY case=allow stream_released=true")
            required.update((ADMITTED, "S6_QUIC_RELEASED"))
            if revoked:
                required.add(denial)
            if epoch is not None:
                required.add("S6_CURRENT_GRANT verified=true")
        elif case not in ("wrong-grant", "stale"):
            required.add("STAGE4_NATIVE_P2D allow=true delivered=1 socket_released=true")
        required.add("STAGE4_CONTROL_PASS sessions=2 expired_registration_rejected=true fresh_native_authority=true fixture_sources=true real_tls_exporter=true owner_count=0 socket_released=true")
        for line in vm.each(sq, 22):
            prefix = b"stage6_development_destination" if application else b"native_go_rust_private_origin"
            line = line.removeprefix(b"test " + prefix + b" ... ")
            if line.startswith(b"S4_GO_CONFIG "):
                configs += 1
                raw = line.split(b" ", 1)[1]
                cfg = s4.config(raw, "go", s4.CASES[0], configs, remote, local_epoch=epoch, signed_matrix=scenario is not None)
                ports["server"].add(int(cfg["Endpoint"].split(":")[1]))
                vm.write(cp, raw + b"\n")
            elif application and line.startswith(b"S4_APP_CONFIG "):
                if handed or configs != 2 or unregistered != 2:
                    raise ValueError("unexpected application handoff")
                raw = line.split(b" ", 1)[1]
                cfg = s4.config(raw, "app", "stage6", 1, remote)
                ports["server"].add(int(cfg["endpoint"].split(":")[1]))
                vm.write(application[0], raw + b"\n")
                handed = True
            elif application and epoch is not None and line == b"S6_CURRENT_GRANT verified=true":
                if not handed or ADMITTED not in required:
                    raise ValueError("current grant phase order")
                required.remove(line.decode())
            elif revoked and deliver and line == f"S6_R2_REQUEST {scenario}".encode():
                if ADMITTED in required or denial not in required or "S6_QUIC_RELEASED" not in required:
                    raise ValueError("early R2")
                wire = deliver()
                vm.write(sp, b"S6_R2 " + wire.encode() + b"\n")
                deliver = None
            elif revoked and line == denial.encode():
                if deliver:
                    raise ValueError("missing R2 request")
                if ADMITTED in required or "S6_QUIC_RELEASED" not in required:
                    raise ValueError("revocation order")
                required.remove(denial)
                if lifecycle:
                    lifecycle.withdraw("revoked")
            elif application and line in (ADMITTED.encode(), b"S6_QUIC_RELEASED"):
                if not handed or (line == b"S6_QUIC_RELEASED" and (ADMITTED in required or denial in required)):
                    raise ValueError("application phase order")
                required.remove(line.decode())
                if lifecycle:
                    if line == ADMITTED.encode():
                        if not registered or "S6_CURRENT_GRANT verified=true" in required:
                            raise ValueError("missing authenticated registration or grant")
                        lifecycle.admitted(scenario, epoch)
                    else:
                        lifecycle.withdraw("released")
                if line == b"S6_QUIC_RELEASED":
                    if workload is not None:
                        workload.confirm(scenario)
                        vm.write(application[0], b"S11_VERIFIED\n")
                    vm.write(application[0], line + b"\n")
            elif line == b"S4_GO_READ":
                got = s4.next_receipt(cq)
                if s4.socket_receipt(got, remote):
                    released += 1
                    ports["client"].add(int(got.split(b":")[1]))
                elif not re.fullmatch(rb"STAGE4_(REGISTERED session=[12]|EXPIRED old_registration_rejected=true|CLEANED session=[12] owner_count=0 socket_released=true|CONNECTOR_PASS sessions=2 owner_count=0 socket_released=true)", got):
                    raise ValueError("Go receipt")
                if got == b"STAGE4_REGISTERED session=2" and configs == 2:
                    registered = True
                vm.write(sp, got + b"\n")
            elif line == b"S5_ORIGIN_READ":
                if case != "disconnect" or configs != 1 or signalled or s4.next_receipt(cq) != b"S5_ORIGIN_RECEIVED":
                    raise ValueError("unconfirmed disconnect")
                signalled = True
                vm.write(sp, b"S5_ORIGIN_RECEIVED\n")
            elif line == b"S4_GO_EXIT":
                if result or s4.next_receipt(cq) != b"PASS":
                    raise ValueError("Go exit")
                expected = 0 if revoked else fixture.expected_requests(case)
                receipt = lifecycle.sink() if lifecycle else s4.next_receipt(cq)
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
                if application:
                    app, aq = application
                    if scenario:
                        if split:
                            expected_child = (b"S11_CHILD response_verified=true isolated=true" if workload is not None
                                              else b"S11_CHILD response_verified=true reaped=true")
                            if s4.next_receipt(aq) != expected_child:
                                raise ValueError("client process did not confirm the response and exit")
                        if live_denial and s4.next_receipt(aq) != b"S6_RESTART_REVOKED":
                            raise ValueError("missing revoked restart")
                        if s4.next_receipt(aq) != f"S7_CLIENT status={status} mode={scenario}".encode():
                            raise ValueError("response mismatch")
                        lines = [s4.next_receipt(aq), s4.next_receipt(aq)]
                        if s4.next_receipt(aq) != b"S7_APP_DONE":
                            raise ValueError("application incomplete")
                        result.update(case=scenario, verified_revocation=revoked)
                    else:
                        app.stdin.close()
                        lines = list(vm.each(aq, 6))
                        if app.wait(timeout=vm.remaining(4)):
                            raise ValueError("application worker exit")
                    if not handed or len(lines) != 2 or lines[1] != b"PASS":
                        raise ValueError("application exit")
                    match = re.fullmatch(rb"S6_CLIENT_PASS restart_denied=true port=8443 udp=([0-9]+) proxy=([0-9]+)", lines[0])
                    if not match or not all(1024 <= int(p) <= 65535 for p in match.groups()):
                        raise ValueError("application receipt")
                    ports["client"].add(int(match[1]))
                    ports["tcp"].add(int(match[2]))
                    result.update(application_quic=True, connector_quic=True, port=8443,
                                  enrollment="separate-fixture-http2", fresh_pop=True, restart_denied=True, stale_proof_rejected=True, response=status, proxy_released=True)
                rows.append(result)
                vm.emit("PASS " + result["case"])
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
    if not scenario:
        finish(client, server)


def finish(*workers):
    for proc, q in workers:
        proc.stdin.close()
        if list(vm.each(q, 6)) or proc.wait(timeout=vm.remaining(4)):
            raise ValueError("worker exit")


def parallel(fn):
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(fn, FILES))


DESTINATION = "connector_gateway_route_development.json"
STAGE6 = "stage6-commands-v4"
DIRECT_CASE = dict(case="allow", origin_requests=1, connections=1, disconnect_confirmed=False,
                     client_udp_releases=2, application_quic=True, connector_quic=True, port=8443,
                     enrollment="separate-fixture-http2", fresh_pop=True, restart_denied=True, stale_proof_rejected=True, response=200, proxy_released=True)


def check_destination(root):
    path = root / DESTINATION
    if (path.is_symlink() or not path.is_file() or path.stat().st_size > 8192 or
            digest(path) != "4d8f1aa64a19eab7f9dc694d39ee7c169785dd88c3abddc1310e728a4fe92811"):
        raise ValueError("expected original destination fixture")


CURRENT = "stage6-local-current-v1"


SIGNED = "stage6-signed-matrix-v1"
LIVE = "stage6-live-development-v1"


def epoch_bytes(pin, root=Path("/current")):
    path = root / "epoch.json"
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 262144:
        raise ValueError("missing local epoch")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("local epoch digest")
    return raw


def current_epoch(pin, root=Path("/current")):
    return validate_epoch(json.loads(epoch_bytes(pin, root)), CURRENT)


def validate_epoch(data, profile):
    epoch = data["route"]["now"]
    pair = data["bootstrap"]["pair"]
    if (data["profile"] != profile or type(epoch) is not int or pair["lower"] != epoch
            or pair["upper"] != epoch + 1 or not 0 <= int(time.time()) - epoch < 24):
        raise ValueError("local epoch interval")
    return epoch


def expected_matrix():
    return [dict(DIRECT_CASE, case=name, origin_requests=int(name == "allow"), connections=int(name == "allow"),
                 response=200 if name == "allow" else 403, verified_revocation=name != "allow")
            for name in fixture.MATRIX]


def check_matrix(report):
    # JSON comparisons must distinguish zero/one counts from booleans.
    if json.dumps(report["cases"], sort_keys=True) != json.dumps(expected_matrix(), sort_keys=True):
        raise ValueError("matrix incomplete")
    epochs = report["epochs"]
    if [entry["case"] for entry in epochs] != list(fixture.MATRIX):
        raise ValueError("matrix epoch order")
    for entry in epochs:
        if (type(entry["epoch"]) is not int or entry["epoch"] <= 0 or
                not all(re.fullmatch("[a-f0-9]{64}", entry[k]) for k in ("sha256", "grant_sha256"))):
            raise ValueError("matrix epoch receipt")
        if report.get("profile") == LIVE and (
                entry.get("persisted_start") is not True or entry.get("dynamic_issue") is not True or
                (entry["case"] != "allow" and (entry.get("revoked_restart_denied") is not True or
                 not re.fullmatch("[0-9a-f]{64}", entry.get("r2_sha256", "")))) or
                (entry["case"] == "allow" and "r2_sha256" in entry)):
            raise ValueError("live receipt")
    if len({entry["grant_sha256"] for entry in epochs}) != len(epochs):
        raise ValueError("matrix grant reuse")


def verify_split(report, dns_source):
    from scripts.core_v02_vectors.fixtures import FIXTURES
    check_split_receipts(report, dns_source, FIXTURES.route_id.hex())


def check_split_receipts(report, dns_source, expected_route):
    if (report.get("split_process") is not True or report.get("dns_source") != dns_source
            or report.get("ingress") != list(fixture.MATRIX) or report.get("profile") != LIVE):
        raise ValueError("missing split process evidence")
    if report.get("mode") == "compose":
        if report.get("workload_confirmed") != list(fixture.MATRIX):
            raise ValueError("missing isolated workload results")
        for key in ("workload_direct_origin", "direct_origin", "gateway_direct_origin"):
            if report.get(key) != "ENETUNREACH":
                raise ValueError("missing origin isolation receipt")
    check_matrix(report)
    for row in report["epochs"]:
        if row.get("client_verified_and_reaped") is not True or row.get("dns_route") != expected_route:
            raise ValueError("unverified client or route")


def run_signed(client, server, app, report, ports, supply, *, lifecycle=None, workload=None):
    split = report.get("split_process") is True
    live = report["profile"] == LIVE
    if workload is not None and not (live and split and lifecycle and report["mode"] == "compose"):
        raise ValueError("isolated workload requires supervised split Compose")
    if live:
        from scripts.stage6_local_current import issue_development_grant, signed_revocations
    # Compose reuses split endpoint checks without the SSH launcher.
    remote = report["mode"] in ("vm", "compose")
    report["epochs"] = []
    for label in fixture.MATRIX:
        for _, q in (client, server, app):
            if s4.next_receipt(q) != f"S7_READY {label}".encode():
                raise ValueError("matrix order")
        if lifecycle:
            lifecycle.begin(label)
        raw = supply()
        data = json.loads(raw)
        if live:
            validate_epoch(data, CURRENT)
            data["profile"] = LIVE
            for row in data["revocations"]:
                del row["wire"]
            raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
        epoch = validate_epoch(data, report["profile"])
        pin = hashlib.sha256(raw).hexdigest()
        grant = "" if live else data["grants"][label]
        if not live and (len(set(data["grants"].values())) != 4 or not re.fullmatch("[0-9a-f]{2,8192}", grant)):
            raise ValueError("signed grants")
        receipt = dict(case=label, epoch=epoch, sha256=pin)
        report["epochs"].append(receipt)
        vm.write(app[0], json.dumps(dict(label=label, epoch=epoch, grant=grant)).encode() + b"\n")
        if s4.next_receipt(app[1]) != b"S6_WAITING":
            raise ValueError("matrix application startup")
        vm.write(server[0], pin.encode() + b"\n" + raw + b"\n")
        vm.write(app[0], b"S6_START\n")
        deliver = None
        if live:
            if "ingress" in report:
                if workload is not None:
                    workload.exchange(app, label, epoch)
                marker = (b"S11_INGRESS child=true quic=true pop=true port=8443" if split
                          else b"S11_INGRESS quic=true pop=true port=8443")
                if workload is not None:
                    marker = b"S11_INGRESS isolated=true quic=true pop=true port=8443"
                if s4.next_receipt(app[1]) != marker:
                    raise ValueError("missing authenticated ingress before issuance")
                report["ingress"].append(label)
            if s4.next_receipt(app[1]) != b"S6_PERSISTED fresh=true" or s4.next_receipt(app[1]) != b"S6_ISSUE":
                raise ValueError("missing verified startup or issuance")
            validate_epoch(data, LIVE)
            grant = issue_development_grant(epoch)
            if "ingress" in report:
                from scripts.stage11_dns import resolve_once
                mapping = resolve_once("service.example", bytes.fromhex(grant), now=epoch)
                receipt["dns_route"] = mapping.route_binding
            vm.write(app[0], grant.encode() + b"\n")
            receipt.update(persisted_start=True, dynamic_issue=True)
            if label != "allow":
                def deliver():
                    validate_epoch(data, LIVE)
                    index = fixture.MATRIX.index(label) - 1
                    row = signed_revocations(data["bootstrap"], epoch)[index]
                    if row["trust"] != data["revocations"][index]["trust"]:
                        raise ValueError("changed R2 trust")
                    receipt["r2_sha256"] = hashlib.sha256(bytes.fromhex(row["wire"])).hexdigest()
                    return row["wire"]
        receipt["grant_sha256"] = hashlib.sha256(bytes.fromhex(grant)).hexdigest()
        matrix(client, server, remote, report["cases"], ports, app, epoch, label, deliver, lifecycle, split=split, workload=workload)
        if split:
            receipt["client_verified_and_reaped"] = True
            if workload is not None:
                report.setdefault("workload_confirmed", []).append(label)
        if live and label != "allow":
            receipt["revoked_restart_denied"] = True
        validate_epoch(data, report["profile"])
    finish(client, server, app)
    if "ingress" in report and report["ingress"] != list(fixture.MATRIX):
        raise ValueError("missing ingress cases")
    check_matrix(report)


def local_restart(artifacts, evidence, pin=None):
    """Run two independent local pairs. Only the destination sees the prior witness."""
    evidence.touch(exist_ok=False)
    trials = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for phase in ("initial", "replacement"):
            receipt = evidence.with_name(evidence.name + "." + phase + ".json")
            subprocess.run([sys.executable, "-B", __file__, "--stage6", "--profile", "development",
                            "--enroll-initial", "--artifacts", str(artifacts), "--evidence", str(receipt),
                            *(["--local-current", pin] if pin else [])],
                           env=dict(os.environ, NBSR_STAGE6_RESTART_DIR=tmp, NBSR_STAGE6_PHASE=phase),
                           check=True, timeout=35)
            trial = json.loads(receipt.read_bytes())
            if (trial["mode"] != "local" or trial["profile"] != (CURRENT if pin else STAGE6)
                    or trial["passed"] is not True or trial["workers_exit_zero"] is not True
                    or trial.get("epoch_sha256") != pin or trial["cases"] != [DIRECT_CASE]):
                raise ValueError("incomplete replacement trial")
            if trials and any(trial[k] != trials[0][k] for k in ("runner", "helpers", "sha256", "cases")):
                raise ValueError("replacement trial drift")
            trials.append(trial)
            if phase == "initial" and ((root / "prior").stat().st_size != 48 or (root / "verified").exists()):
                raise ValueError("invalid first witness")
        if (root / "verified").read_bytes() != b"replaced":
            raise ValueError("missing replacement confirmation")
    if root.exists():
        raise ValueError("restart cleanup")
    evidence.write_text(json.dumps(dict(profile="stage6-local-replacement-v1", mode="local", passed=True,
                                        trials=trials, previous_credit_denied=True, new_session=True,
                                        new_channel=True, witness_removed=True), indent=2))
    return True


def verify_local_container(container, hashes):
    # The controller runs on the host. Do not accept a different payload or
    # an Internet-connected container in place of the isolated Linux trial.
    def docker(*args):
        return subprocess.check_output(["docker", *args], timeout=5)

    info, = json.loads(docker("inspect", "--type=container", container))
    network, = info["NetworkSettings"]["Networks"].values()
    mount, = info["Mounts"]
    if (info["Id"] != container or not info["State"]["Running"] or
            info["Image"] != "sha256:7d59795425e21fc5ff09eabea1aad314806e8f20d3a505c5e47cc2df0e20e53d" or
            mount["Destination"] != "/artifacts" or mount["RW"] or
            docker("network", "inspect", network["NetworkID"], "--format", "{{.Internal}}").strip() != b"true"):
        raise ValueError("isolated local fixture required")
    observed = docker("exec", "-w", "/artifacts", container, "sha256sum", *hashes)
    if observed.decode().splitlines() != [f"{value}  {key}" for key, value in hashes.items()]:
        raise ValueError("container artifact drift")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--verified-local", type=Path, help="explicitly select the two test VMs")
    parser.add_argument("--stage6", action="store_true", help="direct Go application and Connector on client")
    parser.add_argument("--profile", choices=["development"])
    parser.add_argument("--enroll-initial", action="store_true")
    parser.add_argument("--local-restart", action="store_true")
    parser.add_argument("--local-current", metavar="SHA256")
    parser.add_argument("--signed-matrix", action="store_true")
    parser.add_argument("--matrix-digest")
    parser.add_argument("--live-development", action="store_true")
    parser.add_argument("--local-container")
    parser.add_argument("--stage11-split", action="store_true")
    args = parser.parse_args()
    if args.stage11_split and not args.live_development:
        parser.error("split client needs the live development matrix")
    if args.live_development:
        if (not args.stage6 or args.signed_matrix or args.local_current is not None or args.local_restart
                or args.matrix_digest is not None or (args.verified_local is None) != (args.local_container is not None)):
            parser.error("live development requires a dedicated local container or a verified local result")
        if args.local_container is not None and not re.fullmatch("[0-9a-f]{64}", args.local_container):
            parser.error("full development container id required")
        args.signed_matrix = True
        sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
        from scripts.stage6_local_current import render

        def supply():
            return render(int(time.time()))
    elif args.local_container is not None:
        parser.error("local container only for live development")
    elif args.signed_matrix:
        if not args.stage6 or args.local_current is not None or args.local_restart:
            parser.error("signed matrix requires dedicated Stage 6")
        if args.verified_local is None:
            if not re.fullmatch("[a-f0-9]{64}", args.matrix_digest or ""):
                parser.error("local matrix digest required")

            def supply():
                return epoch_bytes(args.matrix_digest)
        else:
            if args.matrix_digest is not None:
                parser.error("remote epoch must be fresh")
            sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
            from scripts.stage6_local_current import render_matrix

            def supply():
                return render_matrix(int(time.time()))
    elif args.matrix_digest is not None:
        parser.error("matrix digest without signed matrix")
    pin = args.local_current
    if pin is not None and (not args.stage6 or args.verified_local is not None or not re.fullmatch("[a-f0-9]{64}", pin)):
        parser.error("current authority is local Stage 6 only")
    if args.local_restart and (not args.stage6 or args.verified_local is not None):
        parser.error("replacement requires local Stage 6")
    if args.stage6 != (args.profile == "development") or args.stage6 != args.enroll_initial:
        parser.error("Stage 6 requires --stage6 --profile development --enroll-initial")
    epoch = current_epoch(pin) if pin else None
    if args.local_restart:
        return local_restart(args.artifacts, args.evidence, pin)
    files = {role: list(names) for role, names in FILES.items()}
    if args.stage6:
        files["server"].append(DESTINATION)
        files["client"] += ["nbsr-client", "nbsr-operator", "go-stage6", *(Path(name).name for name in fixture.CLIENT_INPUTS)]
    remote = args.verified_local is not None
    mode = "vm" if remote else "local"
    vm.HERE = args.artifacts.resolve()
    if args.stage6:
        fixture.check_public_fixture(vm.HERE)
        check_destination(vm.HERE)
    vm.FILES = files
    vm.TAG = vm.TAG.replace("38f485cf", "stage6" if args.stage6 else "stage5")
    vm.ROOT = "/tmp/" + vm.TAG
    hashes = {name: digest(vm.HERE / name) for names in files.values() for name in names}
    if args.local_container:
        verify_local_container(args.local_container, hashes)
    for module in (vm, s4):
        if digest(vm.HERE / Path(module.__file__).name) != digest(Path(module.__file__)):
            raise ValueError("supervisor drift")
    if hashes["stage5_local.py"] != digest(Path(fixture.__file__)):
        raise ValueError("fixture drift")
    report = dict(profile=STAGE6 if args.stage6 else PROFILE, mode=mode, sha256=hashes, runner=digest(Path(__file__)),
                  helpers=[digest(Path(m.__file__)) for m in (vm, s4)],
                  cases=[], tag=vm.TAG, events=vm.EVENTS, passed=False)
    if pin:
        report.update(profile=CURRENT, epoch_sha256=pin, epoch=epoch)
    if args.signed_matrix:
        report.update(profile=LIVE if args.live_development else SIGNED)
    if args.live_development:
        report["generator"] = digest(Path(sys.modules["scripts.stage6_local_current"].__file__))
    if args.stage11_split:
        from scripts import stage11_dns
        report.update(ingress=[], split_process=True, dns_source=digest(Path(stage11_dns.__file__)))
    if remote:
        local = json.loads(args.verified_local.read_text())
        if args.stage11_split:
            verify_split(local, report["dns_source"])
        if args.live_development and local.get("generator") != report["generator"]:
            raise ValueError("live generator drift")
        if args.signed_matrix:
            check_matrix(local)
        if args.stage6 and (local.get("workers_exit_zero") is not True or (not args.signed_matrix and local["cases"] != [DIRECT_CASE])):
            raise ValueError("missing direct application evidence")
        if (local["passed"] is not True or local["mode"] != "local" or local["profile"] != report["profile"]
                or local["helpers"] != report["helpers"] or local["sha256"] != hashes or local["runner"] != report["runner"]
                or [r["case"] for r in local["cases"]] != (list(fixture.MATRIX) if args.signed_matrix else ["allow"] if args.stage6 else list(fixture.CASES))):
            raise ValueError("local matrix mismatch")
    args.evidence.touch(exist_ok=False)
    args.evidence.write_text(json.dumps(report, indent=2))
    if remote:
        packed = tempfile.TemporaryDirectory()
        for name, expected in hashes.items():
            data = (vm.HERE / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("artifact drift")
            target = Path(packed.name) / name
            target.write_bytes(data)
            if not args.live_development:
                target.with_name(name + ".xz").write_bytes(lzma.compress(data, preset=5))
        vm.HERE = Path(packed.name)
        if args.live_development:
            bundles = {role: lzma.compress(b"".join((vm.HERE / f).read_bytes() for f in names), preset=6)
                       for role, names in files.items()}
            report["compressed_bytes"] = {role: len(value) for role, value in bundles.items()}
    start = time.monotonic()
    vm.WORK_END, vm.TOTAL_END = start + 100, start + 120
    ports = {"server": set(), "client": set(), "tcp": set()}

    def launch(role, application=False):
        cmd = ["python3", "-B", "stage5_local.py"]
        if args.signed_matrix:
            cmd.extend(["live-development" if args.live_development else "matrix", "application" if application else role])
        elif application:
            cmd.append("application")
        elif role == "server":
            cmd.append("gateway")
        env = dict(os.environ, NBSR_STAGE5_PAIR=mode)
        for key in ("NBSR_STAGE6_MATRIX", "NBSR_STAGE6_GRANT", "NBSR_STAGE6_DIR", "NBSR_STAGE6_LIVE_TEST"):
            env.pop(key, None)
        env.pop("NBSR_STAGE6_PAIR", None)
        env.pop("NBSR_STAGE6_CURRENT_SHA256", None)
        env.pop("NBSR_STAGE6_CURRENT_EPOCH", None)
        if pin and role == "server":
            env["NBSR_STAGE6_CURRENT_SHA256"] = pin
        if pin and application:
            env["NBSR_STAGE6_CURRENT_EPOCH"] = str(epoch)
        if args.stage6:
            env["NBSR_STAGE6_PAIR"] = mode
        if role != "server" or not args.stage6 or remote or args.signed_matrix:
            env.pop("NBSR_STAGE6_RESTART_DIR", None)
            env.pop("NBSR_STAGE6_PHASE", None)
        if not remote:
            if args.live_development:
                cmd = ["docker", "exec", "-i", "-w", "/artifacts", "-e", "NBSR_STAGE5_PAIR=local",
                       "-e", "NBSR_STAGE6_PAIR=local", args.local_container, "timeout", "-k", "2", "75", *cmd]
            return vm.observe(subprocess.Popen(cmd, cwd=vm.HERE, env=env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
        ttl = max(1, int(vm.remaining(70)) - 4)
        direct = "NBSR_STAGE6_PAIR=vm" if args.stage6 else ""
        return vm.start(role, f"export NBSR_STAGE5_PAIR=vm {direct} TMPDIR={vm.ROOT}; timeout -k 2 {ttl} " + " ".join(cmd),
                        worker="application" if application else "worker")

    def preflight(role):
        ip = vm.HOSTS[role]
        cmd = (f'test "$(hostname -s)" = {role} && ip -o -4 addr show dev eth1 | grep -Fq " {ip}/24 " '
               '&& command -v python3 ss timeout sha256sum xz >/dev/null')
        if args.stage6:
            cmd += """ && awk '{if ($1>1.0) exit 1}' /proc/loadavg"""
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
            if report.get("workers_exit_zero"):
                checks.append('test "$(cat worker.exit)" = 0')
        for key, flag in [(role, "-Huan"), ("tcp", "-Hltn")]:
            if key == "tcp" and role != "client":
                continue
            if ports[key]:
                expr = " or ".join(f"sport = :{p}" for p in sorted(ports[key]))
                checks.append(f"""rows=$(ss {flag} '( {expr} )') && test -z "$rows" """)
        extra = "stage5_local.py" + (" origin-connector" if role == "client" else "")
        if args.stage6 and role == "client":
            if (role, "application") in vm.worker_receipts:
                checks.append("test -s application.exit")
                if report.get("workers_exit_zero"):
                    checks.append('test "$(cat application.exit)" = 0')
        if args.stage6:
            extra += " " + " ".join(files[role][len(FILES[role]):])
        extra += " " + " ".join(name + ".xz" for name in files[role])
        cmd = " && ".join([f"cd {vm.ROOT}", *checks, "rm -f -- " + extra])
        vm.checked(vm.run(vm.ssh(role, cmd), 10), role + " postflight")
        if report.get("workers_exit_zero"):
            vm.emit(role + " sockets_absent")
        vm.cleanup(role)

    try:
        if remote:
            parallel(preflight)
            if args.live_development:
                parallel(lambda role: vm.stage(role, hashes, bundle=bundles[role]))
            else:
                parallel(lambda role: vm.stage(role, hashes, compress=True))
            vm.HERE = args.artifacts.resolve()
            report["staged_seconds"] = time.monotonic() - start
        application = launch("client", True) if args.stage6 else None
        s4.vm = vm
        if application and not args.signed_matrix:
            if s4.next_receipt(application[1]) != b"S6_WAITING":
                raise ValueError("application startup")
            vm.emit("application waiting")
        client, server = launch("client"), launch("server")
        if args.signed_matrix:
            run_signed(client, server, application, report, ports, supply)
            if args.stage11_split:
                verify_split(report, report["dns_source"])
        else:
            if application:
                vm.write(application[0], b"S6_START\n")
            matrix(client, server, remote, report["cases"], ports, application, epoch)
        if pin and current_epoch(pin) != epoch:
            raise ValueError("local epoch drift")
        if application:
            report["observed_ports"] = {key: sorted(values) for key, values in ports.items()}
        report["workers_exit_zero"] = True
    except Exception as exc:
        report["error"] = type(exc).__name__
        if isinstance(exc, (ValueError, RuntimeError)):
            if args.stage6:
                import traceback
                vm.emit("Stage 6 failure line " + str(traceback.extract_tb(exc.__traceback__)[-1].lineno))
            else:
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
            report["removed"] = sorted(vm.removed)
            report["seconds"] = time.monotonic() - start
            args.evidence.write_text(json.dumps(report, indent=2))
            if remote:
                packed.cleanup()
    return report["passed"]


if __name__ == "__main__":
    raise SystemExit(0 if main() else 1)
