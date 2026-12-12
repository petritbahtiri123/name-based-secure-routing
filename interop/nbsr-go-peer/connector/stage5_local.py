"""Stage 5 development fixture. Run inside a dedicated internal Docker network."""
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

REQUEST = b"GET / HTTP/1.1\r\nHost: service.example:8080\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
CASES = ("allow", "wrong-host", "wrong-port", "wrong-method", "wrong-path",
         "wrong-grant", "stale", "oversized", "incomplete", "non-200", "stall", "disconnect")


def exercise(case, address):
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as origin:
        root = Path(tmp)
        origin.bind((address, 0))
        origin.listen()
        origin.settimeout(0.05)
        config = dict(schema="nbsr-origin-config-v2", private_cidr=address + "/32",
                      service_authority="service.example:8080", origin_host=socket.gethostname(),
                      origin_port=origin.getsockname()[1])
        (root / "origin-config.json").write_text(json.dumps(config))
        (root / "origin-connector").symlink_to("/artifacts/origin-connector")
        env = dict(os.environ, NBSR_CONNECTOR_GO_TEST="/artifacts/go-connector",
                   NBSR_STAGE5_CASE=case)
        command = ["/artifacts/rust-stage3-live", "--ignored", "--exact",
                   "native_go_rust_private_origin", "--nocapture", "--test-threads=1"]
        requests = 0
        accepted = 0
        deadline = time.monotonic() + 14
        with subprocess.Popen(command, cwd=root, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as worker:
            try:
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(case)
                    try:
                        conn, _ = origin.accept()
                    except socket.timeout:
                        if worker.poll() is not None:
                            break
                        continue
                    accepted += 1
                    with conn:
                        conn.settimeout(4)
                        raw = b""
                        while len(raw) < len(REQUEST):
                            chunk = conn.recv(4097)
                            if not chunk:
                                break
                            raw += chunk
                        if raw != REQUEST:
                            raise ValueError("unexpected origin bytes")
                        requests += 1
                        if case in ("disconnect", "stall"):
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
        expected = int(case in ("allow", "disconnect", "stall", "oversized", "incomplete", "non-200"))
        markers = [f"STAGE5_FINISHED case={case} owned=0 socket_released=true",
                   "STAGE4_NATIVE_P2D allow=false delivered=0 socket_released=true",
                   "test result: ok. 1 passed; 0 failed"]
        if case == "wrong-grant":
            markers.append("STAGE5_GRANT_REJECTED dispatch=0")
        elif case == "stale":
            markers.append("STAGE5_EXPIRED connected=true dispatch=0")
        else:
            markers.append(f"STAGE5_RELAY case={case} stream_released=true")
        if worker.returncode or accepted != expected or requests != expected or any(m.encode() not in output for m in markers):
            raise RuntimeError(f"case={case} worker={worker.returncode} requests={requests}")
    if root.exists():
        raise RuntimeError("fixture cleanup failed")
    print(json.dumps(dict(case=case, origin_requests=requests, connections=accepted, worker_exit=0,
                          socket_released=True, fixture_removed=not root.exists())), flush=True)


if __name__ == "__main__":
    ip = socket.gethostbyname(socket.gethostname())
    if not any(ipaddress.ip_address(ip) in ipaddress.ip_network(net)
               for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        raise ValueError("private IPv4 fixture required")
    for selected in CASES:
        exercise(selected, ip)
