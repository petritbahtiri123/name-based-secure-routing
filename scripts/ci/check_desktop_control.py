"""Bounded native desktop control, signed gateway and protected-profile tests."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CLIENT = ROOT / "client/nbsr-go-client"
DEMO = CLIENT / "demo"


def main() -> int:
    # Never inherit active runtime/benchmark fixture configuration.
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("NBSR_", "GOWORK"))}
    env.update(GOWORK="off", GOPROXY="off", GOSUMDB="off", GOMAXPROCS="2", GOTOOLCHAIN="local",
               PYTHONPATH=os.pathsep.join((str(ROOT / "scripts/lab"), str(ROOT))))
    exe = ".exe" if os.name == "nt" else ""
    with tempfile.TemporaryDirectory(prefix="nbsr-private-desktop-ci-") as directory:
        root = Path(directory).resolve(strict=True)
        worker = root / ("nbsr-demo-client" + exe)
        gateway = root / ("nbsr-local-gateway" + exe)
        builds = (
            (DEMO, ["go", "build", "-mod=readonly", "-p=2", "-tags=roadmap_fixture",
                    "-o", str(worker), "./cmd/nbsr-demo-client"]),
            (CLIENT, ["go", "build", "-mod=readonly", "-modfile=roadmap-join.mod", "-p=2",
                      "-tags=nbsr_local_runtime", "-o", str(gateway), "./cmd/nbsr-local-gateway"]),
        )
        for cwd, argv in builds:
            result = subprocess.run(argv, cwd=cwd, env=env, check=False, timeout=120)
            if result.returncode:
                return result.returncode
        env.update(NBSR_DESKTOP_TEST_GATEWAY=str(gateway),
                   NBSR_TEST_DESKTOP_CONTROL_BINARY=str(worker), NBSR_TEST_DESKTOP_GATEWAY_BINARY=str(gateway))
        result = subprocess.run(
            ["go", "test", "-mod=readonly", "-p=2", "-parallel=1", "-count=1",
             "-timeout=100s", "-tags=roadmap_fixture", "./internal/client",
             "./internal/fixture", "./cmd/nbsr-demo-client"],
            cwd=DEMO, env=env, check=False, timeout=120,
        )
        if result.returncode:
            return result.returncode
        return subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                               "scripts/lab/test_desktop_control.py"], cwd=ROOT, env=env, check=False,
                              timeout=120).returncode


if __name__ == "__main__":
    raise SystemExit(main())
