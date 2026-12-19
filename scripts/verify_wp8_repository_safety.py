from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib


ORIGINAL_DEPENDENCY_FILES = {
    "crates/nbsr-transport/Cargo.lock",
    "crates/nbsr-transport/Cargo.toml",
    "pyproject.toml",
    "tools/core-v02-node-verifier/package.json",
    "verifiers/federation-go/go.mod",
    "verifiers/federation-node/package.json",
}
TASK10B_DEPENDENCY_FILES = {"interop/nbsr-go-peer/go.mod", "interop/nbsr-go-peer/go.sum"}
TRANCHE2B_DEPENDENCY_FILES = {"client/nbsr-go-client/go.mod", "client/nbsr-go-client/go.sum"}
DEMO_DEPENDENCY_FILES = {"client/nbsr-go-client/demo/go.mod", "client/nbsr-go-client/demo/go.sum"}
# Reviewed isolated test package at 469ee115; preserve original transport authority.
STAGE3_DEPENDENCY_HASHES = {
    "crates/nbsr-connector-stage3/Cargo.toml": "ac54eefdb9ba32ca4e6cc7eacd179da16520e2ab90bdde21de762f0b4cd256af",
    "crates/nbsr-connector-stage3/Cargo.lock": "d9481972525de37830ae0de9485d45f4a19c9fb9d42f7bdd0fb37f1b52b38780",
}
# Successor at 77033aaf: preserve the historical Stage 3 pins above.
STAGE3_CURRENT_DEPENDENCY_HASHES = {
    **STAGE3_DEPENDENCY_HASHES,
    "crates/nbsr-connector-stage3/Cargo.toml": "99477408c7796de53a341aa7abb4de0a0daffca85fdca0c3c7857e60af7c4e5e",
}
DEMO_LAB_MANIFEST = "tools/demo-lab/fixturegen/go.mod"
ISP_ADAPTER_MANIFEST = "deploy/isp-federation-poc/adapter/go.mod"
# Approved source-only Lab dependency files; hashes normalize checkout line endings.
PERFORMANCE_LAB_DEPENDENCY_HASHES = {
    "tools/performance-lab/package.json": "c1cccba15861d8190ba80dd36f24b6738c0e3cbeecac44e4b038952cac909ce0",
    "tools/performance-lab/package-lock.json": "9f854030cc6d489232936ca058268b30ca73a15743a03317a8520693627bcd69",
    "tools/performance-lab/requirements.txt": "28b3c13a315d011749e30c5884ed8ddbb099880d33f0d7cef3b8a985ddbe08e6",
    "tools/performance-lab/requirements-dev.txt": "cd704ee23ea4171c534e5aa4fb6722d8ab4c78c1033cf4bf34a90b033627a6d7",
}
# Archived Connected 16k inputs at 19a8999, cross-checked with snapshot.json.
# Keep exact on-disk bytes; the snapshot disables line-ending conversion.
CONNECTED16K_SNAPSHOT_DEPENDENCY_HASHES = {
    "benchmarks/connected16k/files/crates/nbsr-transport/Cargo.toml":
        "81103d93ae135c3e7763c5f81ca4960efd581bd881a1de5016a2731054af0d11",
    "benchmarks/connected16k/files/native/a/application/Cargo.toml":
        "f22908242a3fe032691740304d84177ace549663b9be4acc4cfb92709bcf39e4",
    "benchmarks/connected16k/files/native/a/vendor/quinn-0.11.11/Cargo.toml":
        "154099ecdb71599574e75fb84a1cbab3c7b26c07d56df6a0b9410e90ca2dbda3",
    "benchmarks/connected16k/files/native/b/application/Cargo.lock":
        "f02edef186676498cc7034030f8ec4d2e56c6ce0123fb2445897d8158c986079",
    "benchmarks/connected16k/files/native/b/application/Cargo.toml":
        "116dabc497735effb638de2e93bdacbba6a2f50197d354e86b7dfced5b3c804a",
    "benchmarks/connected16k/files/native/b/vendor/quinn-0.11.11/Cargo.lock":
        "19d1373831b5caa615f97316dc09d27866cce671efc65c54239c7d52834c97f3",
    "benchmarks/connected16k/files/native/b/vendor/quinn-0.11.11/Cargo.toml":
        "5ae9f0ef6d6b95aadd66f7150b9cb4f889a5725f7e50d35b0e5d5c30125d02b9",
    "benchmarks/connected16k/files/native/b/vendor/quinn-proto-0.11.16/Cargo.lock":
        "b7d48ce5bcc55bb283673f1bb5b72a6d8cc0e1a352f715a8d511465a3ee1a92b",
    "benchmarks/connected16k/files/native/b/vendor/quinn-proto-0.11.16/Cargo.toml":
        "e83fa383d3a86b46e25a054ec4017d0249bf46f0475dfa4d00fbd4a64a5d24b8",
}
# Connected 22k at 5222e9a2. Both roles use the same byte-exact inventory.json inputs.
CONNECTED22K_SNAPSHOT_DEPENDENCY_HASHES = {
    "benchmarks/connected22k/additions/vendor/quinn-udp-0.5.15/Cargo.lock":
        "e71c08198f1908ed90deefcf776bbba3942fcd42bb14e901b3d53533ec7dba73",
    "benchmarks/connected22k/additions/vendor/quinn-udp-0.5.15/Cargo.toml":
        "eec4b520d44d810c97b906f1a2dcb6118c0ca46b620803dcce78bd13f39ac2b6",
}
PERFORMANCE_LAB_MANIFESTS = {"tools/performance-lab/package.json", "tools/performance-lab/package-lock.json"}
DEPENDENCY_NAMES = {"Cargo.lock", "Cargo.toml", "go.mod", "go.sum", "package.json", "package-lock.json", "pyproject.toml"}
PRIVATE_SUFFIXES = {".env", ".key", ".p12", ".pfx", ".pkcs8"}
BINARY_SUFFIXES = {".bin", ".cbor", ".cose", ".pcapng"}
SECRET_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"AKIA",
)
TEXT_SECRET = re.compile(r"(?im)^\s*(?:password|api[_-]?key|client[_-]?secret)\s*[:=]\s*\S+")
IPV4 = re.compile(rb"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")


def _relative(root: Path, path: Path) -> str:
    resolved = path.resolve(strict=True)
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError as exc:
        raise ValueError(f"path escapes repository: {path}") from exc


def dependency_inspection(root: Path) -> str:
    found = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
        and path.name in DEPENDENCY_NAMES
        and ".git" not in path.parts
        and ".worktrees" not in path.relative_to(root).parts
    }
    expected = (
        ORIGINAL_DEPENDENCY_FILES | TASK10B_DEPENDENCY_FILES
        | TRANCHE2B_DEPENDENCY_FILES | DEMO_DEPENDENCY_FILES | {ISP_ADAPTER_MANIFEST, DEMO_LAB_MANIFEST}
        | PERFORMANCE_LAB_MANIFESTS | set(STAGE3_DEPENDENCY_HASHES)
        | set(CONNECTED16K_SNAPSHOT_DEPENDENCY_HASHES)
        | set(CONNECTED22K_SNAPSHOT_DEPENDENCY_HASHES)
    )
    if found != expected:
        raise ValueError(f"dependency manifest inventory differs: {sorted(found ^ expected)}")
    for profile, hashes in (
        ("16k", CONNECTED16K_SNAPSHOT_DEPENDENCY_HASHES),
        ("22k", CONNECTED22K_SNAPSHOT_DEPENDENCY_HASHES),
    ):
        for relative, expected_digest in hashes.items():
            path = root / relative
            if path.is_symlink() or _relative(root, path) != relative:
                raise ValueError(f"Connected {profile} snapshot dependency path differs: {relative}")
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected_digest:
                raise ValueError(f"Connected {profile} snapshot dependency digest differs: {relative}")
    for relative, expected_digest in STAGE3_CURRENT_DEPENDENCY_HASHES.items():
        if hashlib.sha256((root / relative).read_text(encoding="utf-8").encode()).hexdigest() != expected_digest:
            raise ValueError(f"Stage 3 dependency digest differs: {relative}")
    for relative, expected_digest in PERFORMANCE_LAB_DEPENDENCY_HASHES.items():
        path = root / relative
        if not path.is_file() or hashlib.sha256(path.read_text(encoding="utf-8").encode()).hexdigest() != expected_digest:
            raise ValueError(f"Performance Lab dependency digest differs: {relative}")
    # This approved adapter is stdlib-only; no other Go directives are allowed.
    adapter_lines = [
        line.split() for line in (root / ISP_ADAPTER_MANIFEST).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if adapter_lines != [["module", "nbsr.local/isp-federation-poc/adapter"], ["go", "1.26.5"]]:
        raise ValueError("ISP adapter declarations differ from approved stdlib-only manifest")
    # The approved Demo Lab fixture generator also has no third-party modules.
    demo_lines = [
        line.split() for line in (root / DEMO_LAB_MANIFEST).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if demo_lines != [["module", "nbsr.local/demo-lab/fixturegen"], ["go", "1.26.5"]]:
        raise ValueError("Demo Lab declarations differ from approved stdlib-only manifest")
    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "--", *sorted(ORIGINAL_DEPENDENCY_FILES)],
        cwd=root,
        check=True,
        text=True,
        capture_output=True,
    ).stdout
    if status.strip():
        raise ValueError(f"Task 10 changed dependency authority:\n{status}")
    lock = json.loads((root / "interop/nbsr-go-peer/dependency-lock.json").read_text(encoding="utf-8"))
    if set(lock) != {"schema", "reason", "files"} or lock["schema"] != "nbsr-wp8-task10b-isolated-go-dependencies-v1":
        raise ValueError("Task 10B dependency lock schema differs")
    entries = {entry["path"]: entry for entry in lock["files"]}
    if set(entries) != TASK10B_DEPENDENCY_FILES or len(lock["files"]) != len(entries):
        raise ValueError("Task 10B dependency lock paths differ")
    for relative, entry in entries.items():
        if set(entry) != {"path", "length", "sha256"}:
            raise ValueError(f"Task 10B dependency entry differs: {relative}")
        wire = (root / relative).read_bytes()
        if len(wire) != entry["length"] or hashlib.sha256(wire).hexdigest() != entry["sha256"]:
            raise ValueError(f"Task 10B dependency digest differs: {relative}")

    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    python_count = len(pyproject["project"].get("dependencies", []))
    cargo = tomllib.loads((root / "crates/nbsr-transport/Cargo.lock").read_text(encoding="utf-8"))
    cargo_count = len(cargo.get("package", []))
    node_count = 0
    for relative in (
        "tools/core-v02-node-verifier/package.json",
        "verifiers/federation-node/package.json",
    ):
        package = json.loads((root / relative).read_text(encoding="utf-8"))
        node_count += sum(len(package.get(key, {})) for key in ("dependencies", "devDependencies"))
    go_text = (root / "verifiers/federation-go/go.mod").read_text(encoding="utf-8")
    go_count = len(re.findall(r"(?m)^\s*[A-Za-z0-9_.~/-]+\s+v[0-9]", go_text))
    peer_go = (root / "interop/nbsr-go-peer/go.mod").read_text(encoding="utf-8")
    peer_go_count = len(re.findall(r"(?m)^\s*[A-Za-z0-9_.~/-]+\s+v[0-9]", peer_go))
    return f"dependency inspection: PASS (python={python_count}, cargo-lock={cargo_count}, node={node_count}, task9-go={go_count}, task10b-go={peer_go_count}; original manifests unchanged, isolated overlay locked)"


def _privacy_paths(root: Path) -> list[Path]:
    paths: list[Path] = []
    for relative in (
        "crates/nbsr-transport/src",
        "nbsr/federation",
        "evidence/wp8-task10",
        "evidence/wp8-task10b",
        "interop/nbsr-go-peer",
        "scripts/capture_wp8_task10b_interop.ps1",
        "scripts/verify_wp8_task10b.py",
        "vectors/wp8-f75-route-open",
        "vectors/wp8-local-admission",
    ):
        base = root / relative
        if base.exists():
            if base.is_file() or base.is_symlink():
                paths.append(base)
                continue
            paths.extend(path for path in base.rglob("*") if "__pycache__" not in path.parts and (path.is_file() or path.is_symlink()))
    return paths


def privacy_scan(root: Path) -> str:
    scanned = 0
    for path in _privacy_paths(root):
        relative = _relative(root, path)
        if path.is_symlink():
            raise ValueError(f"privacy scope contains symlink: {relative}")
        if path.suffix.lower() in PRIVATE_SUFFIXES:
            raise ValueError(f"credential-like file is forbidden: {relative}")
        wire = path.read_bytes()
        scanned += 1
        if any(marker in wire for marker in SECRET_MARKERS):
            raise ValueError(f"private credential marker in {relative}")
        if path.suffix.lower() not in BINARY_SUFFIXES:
            text = wire.decode("utf-8", errors="strict")
            if TEXT_SECRET.search(text):
                raise ValueError(f"credential assignment in {relative}")
        if relative.startswith(("evidence/wp8-task10/", "evidence/wp8-task10b/")):
            for match in IPV4.findall(wire):
                if match != b"127.0.0.1":
                    raise ValueError(f"non-loopback address in public evidence {relative}: {match.decode()}")
            for forbidden in (b"subscriber", b"origin.internal", b"NBSR-WP8-TASK10-LIVE-v1", b"NBSR-WP8-TASK10B-INDEPENDENT-WIRE"):
                if forbidden in wire:
                    raise ValueError(f"privacy marker in public evidence {relative}: {forbidden!r}")
    return f"repository privacy/secret scan: PASS ({scanned} scoped files)"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("dependencies", "privacy"))
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    try:
        result = dependency_inspection(root) if args.mode == "dependencies" else privacy_scan(root)
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"{args.mode} inspection: FAIL: {exc}", file=sys.stderr)
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
