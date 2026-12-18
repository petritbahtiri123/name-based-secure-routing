"""CI's bounded, loopback-only native operator start and live revocation checks."""
from __future__ import annotations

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


def main() -> int:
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
        result = subprocess.run(["go", "test", *MOD, "-count=1", "-timeout=60s", "-v", "-tags=" + TAGS,
                                 "-run=" + TARGET, PACKAGE], cwd=MODULE, env=env, check=False)
        return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
