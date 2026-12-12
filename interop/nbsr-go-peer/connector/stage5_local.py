"""Stage 5 development fixture. Run inside a dedicated internal Docker network."""
import hashlib
import ipaddress
import json
import os
import select
from pathlib import Path
import socket
import shutil
import subprocess
import sys
import tempfile
import time

REQUEST = b"GET / HTTP/1.1\r\nHost: service.example:8080\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
CASES = ("allow", "wrong-host", "wrong-port", "wrong-method", "wrong-path",
         "wrong-grant", "stale", "oversized", "incomplete", "non-200", "stall", "disconnect")


def expected_requests(case):
    if case not in CASES:
        raise ValueError("unknown case")
    return int(case in ("allow", "disconnect", "stall", "oversized", "incomplete", "non-200"))


def markers(case):
    required = [f"STAGE5_FINISHED case={case} owned=0 socket_released=true",
                "STAGE4_NATIVE_P2D allow=false delivered=0 socket_released=true",
                "test result: ok. 1 passed; 0 failed"]
    if case == "wrong-grant":
        required.append("STAGE5_GRANT_REJECTED dispatch=0")
    elif case == "stale":
        required.append("STAGE5_EXPIRED connected=true dispatch=0")
    else:
        required.append(f"STAGE5_RELAY case={case} stream_released=true")
    return required


ORIGIN = "10.203.16.3"
PORT = 18081


def private_service():
    # Separate namespace. Count every accept, including incomplete requests.
    for label in MATRIX:
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((ORIGIN, PORT))
            listener.listen(2)
            print("S7_LISTEN", label, flush=True)
            count = 0
            while True:
                events, _, _ = select.select([listener, sys.stdin], [], [], 20)
                if listener in events:
                    with listener.accept()[0] as conn:
                        count += 1
                        if count != 1 or label != "allow" or conn.getpeername()[0] != "10.203.16.2":
                            raise ValueError("unexpected origin connection")
                        conn.settimeout(4)
                        expected = REQUEST.replace(b":8080", b":8443")
                        raw = b""
                        while len(raw) < len(expected):
                            part = conn.recv(4097)
                            if not part:
                                break
                            raw += part
                        if raw != expected:
                            raise ValueError("origin request")
                        print("S7_PENDING", flush=True)
                        control, _, _ = select.select([listener, sys.stdin], [], [], 10)
                        if listener in control or sys.stdin not in control:
                            raise ValueError("retry or control timeout")
                        # Avoid TextIO read-ahead when cancel and end arrive together.
                        action = sys.stdin.buffer.raw.readline(16)
                        if action == b"reply\n":
                            conn.sendall(RESPONSE)
                        elif action != b"cancel\n":
                            raise ValueError("unexpected response command")
                    continue
                if sys.stdin not in events or sys.stdin.buffer.raw.readline(16) != b"end\n" or count != int(label == "allow"):
                    raise ValueError("origin accounting")
                break
        print(f"S5_SINK allow {count} {count} {PORT}", flush=True)


def exercise(case, address, pair=None, *, stage6=False, revoked=False, compose=False):
    if stage6 and (pair not in ("local", "vm") or case != "allow"):
        raise ValueError("Stage 6 requires a dedicated pair")
    if pair and (pair not in ("local", "vm") or (pair == "vm" and address != "10.77.0.2")):
        raise ValueError("invalid pair scope")
    origin_host = "client" if pair == "vm" else socket.gethostname()
    if compose:
        if not stage6 or pair != "vm":
            raise ValueError("invalid isolated connector")
        origin_host = "fixture-origin"
        address = socket.gethostbyname(origin_host)
        if address != ORIGIN:
            raise ValueError("invalid isolated fixture")
    authority = "service.example:8443" if stage6 else "service.example:8080"
    request = REQUEST.replace(b"service.example:8080", authority.encode())
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as origin:
        root = Path(tmp)
        if compose:
            port = PORT
        else:
            origin.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            origin.bind((address, 0))
            origin.listen()
            port = origin.getsockname()[1]
            origin.settimeout(0.05)
        config = dict(schema="nbsr-origin-config-v2", private_cidr=address + "/32",
                      service_authority=authority, origin_host=origin_host,
                      origin_port=port)
        (root / "origin-config.json").write_text(json.dumps(config))
        (root / "origin-connector").symlink_to((Path.cwd() if pair else Path("/artifacts")) / "origin-connector")
        env = dict(os.environ, NBSR_CONNECTOR_GO_TEST="/artifacts/go-connector",
                   NBSR_STAGE5_CASE=case)
        command = ["/artifacts/rust-stage3-live", "--ignored", "--exact",
                   "native_go_rust_private_origin", "--nocapture", "--test-threads=1"]
        if pair:
            env = dict(os.environ, NBSR_CONNECTOR_STAGE3="1", NBSR_STAGE4_SPLIT=pair,
                       NBSR_STAGE5_PAIR=pair, NBSR_STAGE5_CASE=case)
            if pair == "vm":
                env["NBSR_STAGE3_TWO_VM"] = "1"
            command = [str(Path.cwd() / "go-connector"), "-test.run=^TestStage3ComposedProcess$",
                       "-test.count=1", "-test.timeout=16s"]
        if compose:
            # Only the isolated service can issue the sink receipt.
            subprocess.run(command, cwd=root, env=env, check=True, timeout=16)
            return
        requests = 0
        accepted = 0
        deadline = time.monotonic() + 14
        with subprocess.Popen(command, cwd=root, env=env, stdout=None if pair else subprocess.PIPE,
                              stderr=subprocess.PIPE) as worker:
            try:
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(case)
                    try:
                        conn, peer = origin.accept()
                    except socket.timeout:
                        if worker.poll() is not None:
                            break
                        continue
                    accepted += 1
                    with conn:
                        if peer[0] != address:
                            raise ValueError("unexpected origin peer")
                        conn.settimeout(4)
                        raw = b""
                        while len(raw) < len(request):
                            chunk = conn.recv(4097)
                            if not chunk:
                                break
                            raw += chunk
                        if raw != request:
                            raise ValueError("unexpected origin bytes")
                        requests += 1
                        if case in ("disconnect", "stall"):
                            if pair and case == "disconnect":
                                print("S5_ORIGIN_RECEIVED", flush=True)
                            else:
                                (root / "origin-received").touch()
                            if conn.recv(1):
                                raise ValueError("unexpected retry bytes")
                        else:
                            conn.sendall({"oversized": RESPONSE + b"x" * 4096,
                                          "incomplete": RESPONSE[:-1],
                                          "non-200": RESPONSE.replace(b"200 OK", b"403 Forbidden")
                                          }.get(case, RESPONSE))
                output, _ = worker.communicate(timeout=1)
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=2)
        expected = 0 if revoked else expected_requests(case)
        required = markers(case)
        if worker.returncode or accepted != expected or requests != expected or (
            not pair and any(m.encode() not in output for m in required)
        ):
            raise RuntimeError(f"case={case} worker={worker.returncode} requests={requests}")
    if root.exists():
        raise RuntimeError("fixture cleanup failed")
    if pair:
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind((address, port))
        print(f"S5_SINK {case} {requests} {accepted} {port}", flush=True)
        return
    print(json.dumps(dict(case=case, origin_requests=requests, connections=accepted, worker_exit=0,
                          socket_released=True, fixture_removed=not root.exists())), flush=True)


# Only public, immutable inputs consumed by the development client.
CLIENT_INPUTS = (
    "docs/protocol/registries/federation-v0.1-development.json",
    "vectors/core-v0.2/artifacts/valid/objects/route-grant-sign1.cose",
    "vectors/core-v0.2/keys/test-only-route-grant-ed25519-public.hex",
    "vectors/core-v0.2/keys/test-only-session-ed25519-seed.hex",
    "crates/nbsr-transport/tests/fixtures/connector_gateway_route_development.json",
)


def check_public_fixture(root):
    # Never collect a substituted signing key into the test package.
    seed = root / "test-only-session-ed25519-seed.hex"
    if (seed.is_symlink() or not seed.is_file() or seed.stat().st_size > 128 or
            hashlib.sha256(seed.read_bytes()).hexdigest() !=
            "295e6fc5a9aae5c29c37dc0f466258ff4c619a596f26a38cb8e22873ee0c944a"):
        raise ValueError("expected original public Core signing fixture")


def application():
    check_public_fixture(Path.cwd())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for relative in CLIENT_INPUTS:
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(relative).name, target)
        cwd = root / "client/nbsr-go-client/internal/authority"
        cwd.mkdir(parents=True)
        print("S6_WAITING", flush=True)
        if sys.stdin.buffer.raw.readline(32) != b"S6_START\n":
            raise ValueError("application start")
        subprocess.run([str(Path.cwd() / "nbsr-client"), "--profile", "development",
                        "--scope", os.environ["NBSR_STAGE6_PAIR"], "--enroll-initial"], cwd=cwd, check=True, timeout=20)


MATRIX = ("allow", "controller", "normal", "emergency")


def gateway(selected, stage6):
    target = "stage6_development_destination" if stage6 else "native_go_rust_private_origin"
    subprocess.run(["./rust-stage3-live", "--ignored", "--exact", target,
                    "--nocapture", "--test-threads=1"], env=dict(os.environ, NBSR_STAGE5_CASE=selected),
                   check=True, timeout=18)
    print("S5_DONE", selected, flush=True)


def private_address(mode):
    ip = socket.gethostbyname("client" if mode == "vm" else socket.gethostname())
    if not any(ipaddress.ip_address(ip) in ipaddress.ip_network(net)
               for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("private IPv4 fixture required")
    return ip


def signed_matrix(role, scope, live=False, *, compose=False):
    if live:
        os.environ["NBSR_STAGE6_LIVE_TEST"] = "9cf036f25b27a49c9b794dc01e750deca8fc12a3ee61aeced7746dba8d730180"
    # The controller waits for each ready marker before sending the next envelope.
    for label in MATRIX:
        print("S7_READY", label, flush=True)
        if role == "application":
            cfg = json.loads(sys.stdin.buffer.readline(9000))
            if cfg["label"] != label:
                raise ValueError("application order")
            if live and cfg["grant"] != "":
                raise ValueError("unexpected pre-issued grant")
            os.environ.update(NBSR_STAGE6_MATRIX=label, NBSR_STAGE6_CURRENT_EPOCH=str(cfg["epoch"]),
                              NBSR_STAGE6_GRANT=cfg["grant"])
            application()
            print("S7_APP_DONE", flush=True)
        elif role == "server":
            pin = sys.stdin.buffer.readline(66).strip().decode("ascii")
            raw = sys.stdin.buffer.readline(262146).removesuffix(b"\n")
            if len(raw) > 262144 or hashlib.sha256(raw).hexdigest() != pin or input() != "allow":
                raise ValueError("matrix envelope")
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "epoch.json").write_bytes(raw)
                os.environ.update(NBSR_STAGE6_DIR=tmp, NBSR_STAGE6_MATRIX=label, NBSR_STAGE6_CURRENT_SHA256=pin)
                gateway("allow", True)
        elif role == "client" and input() == "allow":
            ip = private_address(scope)
            exercise("allow", ip, scope, stage6=True, revoked=label != "allow", compose=compose)
        else:
            raise ValueError("matrix role")


if __name__ == "__main__":
    mode = os.environ.get("NBSR_STAGE5_PAIR")
    stage6 = "NBSR_STAGE6_PAIR" in os.environ
    if stage6 and (mode not in ("local", "vm") or os.environ["NBSR_STAGE6_PAIR"] != mode):
        raise ValueError("invalid Stage 6 scope")
    if stage6 and mode == "vm" and len(sys.argv) == 3 and sys.argv[1] == "compose-development":
        if sys.argv[2] == "origin":
            private_service()
        else:
            signed_matrix(sys.argv[2], mode, True, compose=True)
        sys.exit(0)
    if stage6 and len(sys.argv) == 3 and sys.argv[1] in ("matrix", "live-development"):
        signed_matrix(sys.argv[2], mode, sys.argv[1] == "live-development")
        sys.exit(0)
    if stage6 and sys.argv[1:] == ["application"]:
        application()
        sys.exit(0)
    cases = ("allow",) if stage6 else CASES
    if sys.argv[1:] == ["gateway"]:
        if os.environ.get("NBSR_STAGE5_PAIR") not in ("local", "vm"):
            raise ValueError("pair profile required")
        for selected in cases:
            if input() != selected:
                raise ValueError("gateway order")
            gateway(selected, stage6)
        sys.exit(0)
    ip = private_address(mode)
    if sys.argv[1:]:
        raise ValueError("unknown fixture command")
    for selected in cases:
        if mode and input() != selected:
            raise ValueError("case order")
        exercise(selected, ip, mode, stage6=stage6)
