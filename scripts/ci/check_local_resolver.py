"""Fixed, local DNS-to-QUIC rehearsal invoked by nbsrctl. Not a deployment."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    cargo, go = shutil.which("cargo"), shutil.which("go")
    if sys.platform != "win32" or not cargo or not go:
        print("lab-resolve needs Windows with Rust, Go, Python and the cached project dependencies.", file=sys.stderr)
        return 2
    sys.path.insert(0, str(repo / "tools" / "demo-lab"))
    from nbsr_demo_lab.setup import guarded

    temp = Path(tempfile.gettempdir()).resolve(strict=True)
    if temp.drive.casefold() != repo.drive.casefold() or shutil.disk_usage(temp).free < 8 * 1024**3:
        print("lab-resolve needs 8 GiB free and the Windows temp directory on the checkout drive.", file=sys.stderr)
        return 2
    root = Path(tempfile.mkdtemp(prefix="nbsr-resolver-lab-", dir=temp))
    if root != root.resolve(strict=True) or root.parent != temp:
        print("lab-resolve requires a materialized temporary directory.", file=sys.stderr)
        return 2
    allowed = {
        "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC",
        "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "APPDATA",
        "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "PROGRAMDATA",
        "LIB", "LIBPATH", "INCLUDE", "VCTOOLSINSTALLDIR", "WINDOWSSDKDIR", "WINDOWSSDKVERSION",
    }
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env.update(TEMP=str(root), TMP=str(root), CARGO_TARGET_DIR=str(root / "target"),
               CARGO_INCREMENTAL="0", CARGO_NET_OFFLINE="true", GOWORK="off", GOPROXY="off",
               GOSUMDB="off", GOTOOLCHAIN="local", GOMAXPROCS="2", PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
               PYTHONDONTWRITEBYTECODE="1")
    runtime = root / "target" / "release" / "wp8_interop_server.exe"
    backend, trust = root / "backend.exe", root / "trust"
    env.update(NBSR_TASK4_RUST_BINARY=str(runtime), NBSR_TASK4_BACKEND_BINARY=str(backend),
               NBSR_TASK4_AUTHORITY_DIR=str(trust), NBSR_CHECK_GO_RESOLVER_HANDOFF="1",
               NBSR_CHECK_GO_RESOLVER_QUIC="1")
    stage = "destination_build"
    passed, cleaned = False, False
    try:
        print("Building the local Destination Edge offline (cold cache may take a few minutes).", file=sys.stderr, flush=True)
        argv = [cargo, "build", "--locked", "--offline", "--release", "--jobs", "2", "--manifest-path",
                str(repo / "crates/nbsr-transport/Cargo.toml"), "--bin", "wp8_interop_server"]
        try:
            guarded(argv, repo, env, root / "rust")
        except RuntimeError as exc:
            if "'cleanup': 'CLEAN'" not in str(exc) or "'reason': 'timeout'" not in str(exc):
                raise
            guarded(argv, repo, env, root / "rust-warm")
        stage = "backend_build"
        guarded([go, "build", "-mod=readonly", "-p", "2", "-o", str(backend), "./cmd/nbsr-demo-backend"],
                repo / "client/nbsr-go-client/demo", env, root / "backend-build")
        stage = "test_trust_setup"
        guarded([go, "run", "-mod=readonly", "-p", "2", ".", "--output", str(trust)],
                repo / "tools/demo-lab/fixturegen", env, root / "fixture")
        stage = "local_rehearsal"
        print("Checking the live resolver, signed grant and one application request.", file=sys.stderr, flush=True)
        guarded([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                 "tests/test_name_node.py::test_signed_name_over_udp_hands_off_live_resolution_context"],
                repo, env, root / "proof")
        result = (root / "proof" / "stdout.log").read_text(encoding="utf-8")
        if "1 passed" not in result:
            raise ValueError("expected the resolver proof to run")
        passed = True
        stage = "complete"
    except (OSError, ValueError, RuntimeError):
        pass
    finally:
        try:
            if root.resolve(strict=True) == root and root.parent == temp:
                shutil.rmtree(root)
                cleaned = not root.exists()
        except OSError:
            pass
    passed = passed and cleaned
    print(json.dumps(dict(mode="isolated-local-resolver-quic", passed=passed, stage=stage,
                          cleanup_confirmed=cleaned, ready=False, pilot_authorized=False)))
    return 0 if passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
