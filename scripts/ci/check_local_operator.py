"""CI's bounded, loopback-only native operator start and live revocation checks."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import socket
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "client/nbsr-go-client"
PACKAGE = "./cmd/nbsr-local-gateway"
MOD = ("-mod=readonly", "-modfile=roadmap-join.mod", "-p=2")
TAGS = "nbsr_local_runtime,roadmap_fixture,roadmap_join,connector_development,stage6_quic,stage11_quic"
TARGET = "^TestInstalled(StartServesConfiguredOrigin|SelectiveLiveRevocation)$"


@contextmanager
def private_inventory(directory: Path, env: dict[str, str]):
    """Own one loopback app child; stops it even if grant or start fails."""
    with ThreadPoolExecutor(max_workers=1) as reader, subprocess.Popen(
        [sys.executable, "-B", str(ROOT / "tools" / "private-inventory-lab.py"), str(directory)],
        cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
    ) as app:
        port = None
        try:
            ready = reader.submit(app.stdout.readline).result(timeout=5).strip()
            if not ready.isascii() or not ready.isdecimal() or len(ready) > 5 or not 1 <= int(ready) <= 65535:
                raise ValueError("private inventory did not start on loopback")
            port = int(ready)
            yield dict(NBSR_RUNTIME_TEST_ORIGIN=f"127.0.0.1:{port}",
                       NBSR_RUNTIME_TEST_BODY=str(directory / "inventory.expected"),
                       NBSR_RUNTIME_TEST_RECEIPTS=str(directory / "inventory.receipts"))
        finally:
            if app.poll() is None:
                app.terminate()
                try:
                    app.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    app.kill()
                    app.wait(timeout=5)
            if port:
                with socket.socket() as check:
                    check.settimeout(0.5)
                    if check.connect_ex(("127.0.0.1", port)) == 0:
                        raise RuntimeError("inventory listener cleanup unconfirmed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolver", action="store_true", help="Include the local Resolver-bound installed start proof.")
    parser.add_argument("--service", help="Use this .test name in the lab provisioning proof.")
    parser.add_argument("--app", choices=("inventory",), help="Run one separate private inventory app.")
    args = parser.parse_args()
    if args.app and not args.service:
        parser.error("--app requires --service")
    if args.service and not args.resolver:
        parser.error("--service needs --resolver")
    target = "^TestInstalledStartServesResolverBoundOrigin$" if args.service else TARGET if not args.resolver else "^TestInstalled(StartServesConfiguredOrigin|SelectiveLiveRevocation|StartServesResolverBoundOrigin)$"
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith("NBSR_RUNTIME_TEST_") and not key.upper().startswith("NBSR_LIVE_TEST_")}
    env.update(GOWORK="off", GOPROXY="off", GOSUMDB="off", GOMAXPROCS="2", GOTOOLCHAIN="local")
    with tempfile.TemporaryDirectory(prefix="nbsr-local-runtime-ci-") as directory:
        binary = Path(directory).resolve(strict=True) / ("gateway.exe" if os.name == "nt" else "gateway")
        build = subprocess.run(["go", "build", *MOD, "-tags=nbsr_local_runtime", "-o", str(binary), PACKAGE],
                               cwd=MODULE, env=env, check=False)
        if build.returncode:
            return build.returncode
        env.update(NBSR_RUNTIME_TEST_EXE=str(binary), NBSR_RUNTIME_TEST_PYTHON=sys.executable)
        if args.resolver:
            env["NBSR_RUNTIME_TEST_RESOLVER"] = "1"
        if args.service:
            env["NBSR_RUNTIME_TEST_RESOLVER_SERVICE"] = args.service
        command = ["go", "test", *MOD, "-count=1", "-timeout=60s", "-v", "-tags=" + TAGS, "-run=" + target, PACKAGE]
        if args.app:
            with private_inventory(binary.parent, env) as origin:
                result = subprocess.run(command, cwd=MODULE, env=env | origin, check=False)
            return result.returncode
        return subprocess.run(command, cwd=MODULE, env=env, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
