from __future__ import annotations

import hashlib
import importlib.util
import re
import subprocess
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGER = ROOT / "scripts" / "package_release.py"
PYTHON_IMAGE = "python:3.13.14-slim-bookworm@sha256:9d7f287598e1a5a978c015ee176d8216435aaf335ed69ac3c38dd1bbb10e8d64"


def load_packager():
    assert PACKAGER.is_file()
    spec = importlib.util.spec_from_file_location("nbsr_package_release", PACKAGER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_runtime_support_and_container_are_bounded_and_pinned():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert 'requires-python = ">=3.12,<3.15"' in pyproject
    assert 'target-version = "py313"' in pyproject
    assert "error::DeprecationWarning:nbsr" in pyproject
    assert "error::PendingDeprecationWarning:nbsr" in pyproject
    assert "[build-system]" in pyproject
    assert "[tool.setuptools.packages.find]" in pyproject
    assert f"FROM {PYTHON_IMAGE}" in dockerfile
    assert "COPY LICENSE /app/LICENSE" in dockerfile
    assert "COPY constraints/runtime.txt" in dockerfile
    assert "--constraint constraints/runtime.txt" in dockerfile


def test_constraints_are_exact_and_cover_runtime_and_dev():
    runtime = (ROOT / "constraints" / "runtime.txt").read_text(encoding="utf-8").splitlines()
    dev = (ROOT / "constraints" / "dev.txt").read_text(encoding="utf-8").splitlines()

    for lines in (runtime, dev):
        requirements = [line for line in lines if line and not line.startswith("#")]
        assert requirements
        assert all(re.fullmatch(r"[A-Za-z0-9_.-]+==[A-Za-z0-9_.+!-]+", line) for line in requirements)
        assert requirements == sorted(requirements, key=str.casefold)
    assert set(runtime) <= set(dev)
    assert any(line.startswith("pytest==") for line in dev)
    assert any(line.startswith("ruff==") for line in dev)


def test_release_wrappers_require_an_explicit_ref_and_delegate_to_shared_packager():
    powershell = (ROOT / "scripts" / "package-release.ps1").read_text(encoding="utf-8")
    shell = (ROOT / "scripts" / "package-release.sh").read_text(encoding="utf-8")

    assert "[Parameter(Mandatory = $true)]" in powershell
    assert "package_release.py" in powershell
    assert "${1:?" in shell
    assert "package_release.py" in shell
    assert "command -v cygpath" in shell
    assert 'ROOT="$(cygpath -w "$ROOT")"' in shell
    assert "NBSR_GIT_EXECUTABLE=git.exe" in shell


def test_packager_honors_an_explicit_git_executable(monkeypatch, tmp_path: Path):
    packager = load_packager()
    observed: list[str] = []

    def fake_run(args, *, cwd, capture_output=True, text=True):
        observed.extend(args)
        return subprocess.CompletedProcess(args, 0, stdout="clean\n")

    monkeypatch.setenv("NBSR_GIT_EXECUTABLE", "git.exe")
    monkeypatch.setattr(packager, "_run", fake_run)

    assert packager._git(tmp_path, "status") == "clean\n"
    assert observed[0] == "git.exe"


def test_packager_rejects_prohibited_paths_and_secret_like_content_without_echoing_values():
    packager = load_packager()

    for path in (
        ".git/config",
        "secrets/demo.pem",
        "tokens/client.jwt",
        ".venv/lib/site.py",
        "dist/old.zip",
        "pkg/__pycache__/module.pyc",
        "generated/client-cert.pem",
    ):
        assert packager.prohibited_path_reason(path)
    assert packager.prohibited_path_reason("docs/security-model.md") is None
    assert packager.prohibited_path_reason(".env.example") is None
    assert packager.prohibited_path_reason(".env.local")

    finding = packager.secret_like_reason(b"prefix\n-----BEGIN " + b"PRIVATE KEY-----\nvalue")
    assert finding == "private-key material"
    assert "value" not in finding


def test_packager_builds_sorted_inventory_and_byte_stable_zip(tmp_path: Path):
    packager = load_packager()
    source = tmp_path / "source"
    source.mkdir()
    (source / "z.txt").write_text("last\n", encoding="utf-8")
    (source / "a.txt").write_text("first\n", encoding="utf-8")

    inventory = packager.build_inventory(source)
    assert [entry.path for entry in inventory] == ["a.txt", "z.txt"]

    first = tmp_path / "first.zip"
    second = tmp_path / "second.zip"
    modes = {"a.txt": "100644", "z.txt": "100644"}
    packager.write_deterministic_zip(source, inventory, modes, first)
    packager.write_deterministic_zip(source, inventory, modes, second)
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as archive:
        assert {entry.compress_type for entry in archive.infolist()} == {zipfile.ZIP_STORED}


def test_ignore_files_exclude_release_and_sensitive_local_output():
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")

    for entry in ("dist/", "secrets/", "tokens/", "*.zip", "*.pem", "*.key"):
        assert entry in gitignore
    for entry in ("dist", "secrets", "tokens", "*.zip", "*.pem", "*.key"):
        assert entry in dockerignore


@pytest.mark.parametrize("existing", [False, True])
def test_failed_release_validation_does_not_publish_zip(monkeypatch, tmp_path: Path, existing: bool):
    packager = load_packager()
    (tmp_path / ".git").mkdir()
    commit = "a" * 40
    out = tmp_path / "dist"
    archive = out / f"nbsr-{commit[:12]}.zip"
    if existing:
        out.mkdir()
        archive.write_bytes(b"previous verified archive")

    def extract(_repo, _commit, source):
        source.mkdir()
        (source / "source.txt").write_text("release candidate", encoding="utf-8")
        (source / "LICENSE").write_bytes((ROOT / "LICENSE").read_bytes())

    def reject(_source):
        raise packager.ReleaseError("synthetic validation failure")

    monkeypatch.setattr(packager, "ensure_tracked_source_clean", lambda _repo: None)
    monkeypatch.setattr(packager, "resolve_commit", lambda _repo, _ref: commit)
    monkeypatch.setattr(packager, "git_modes", lambda _repo, _commit: {"source.txt": "100644", "LICENSE": "100644"})
    monkeypatch.setattr(packager, "extract_git_archive", extract)
    monkeypatch.setattr(packager, "validate_extracted_source", reject)

    with pytest.raises(packager.ReleaseError, match="synthetic validation failure"):
        packager.build_release(tmp_path, commit)
    if existing:
        assert archive.read_bytes() == b"previous verified archive"
    else:
        assert not archive.exists()
    assert not list(out.glob("*.tmp"))


@pytest.mark.parametrize("license_state", ["missing", "empty", "present"])
def test_release_source_license_is_verified_before_publication(monkeypatch, tmp_path: Path, license_state: str):
    packager = load_packager()
    (tmp_path / ".git").mkdir()
    commit = "b" * 40
    expected = (ROOT / "LICENSE").read_bytes()
    modes = {"source.txt": "100644"}
    if license_state != "missing":
        modes["LICENSE"] = "100644"

    def extract(_repo, _commit, source):
        source.mkdir()
        (source / "source.txt").write_bytes(b"release fixture")
        if license_state != "missing":
            (source / "LICENSE").write_bytes(expected if license_state == "present" else b" \n")

    monkeypatch.setattr(packager, "ensure_tracked_source_clean", lambda _repo: None)
    monkeypatch.setattr(packager, "resolve_commit", lambda _repo, _ref: commit)
    monkeypatch.setattr(packager, "git_modes", lambda _repo, _commit: modes)
    monkeypatch.setattr(packager, "extract_git_archive", extract)
    # No actual Docker process or dependency downloads for this packaging regression.
    monkeypatch.setattr(packager, "validate_extracted_source", lambda _source: None)

    if license_state != "present":
        with pytest.raises(packager.ReleaseError, match="project LICENSE"):
            packager.build_release(tmp_path, commit)
        assert not (tmp_path / "dist").exists()
    else:
        archive, inventory, _, _ = packager.build_release(tmp_path, commit)
        with zipfile.ZipFile(archive) as candidate:
            assert candidate.read("LICENSE") == expected
        assert f"{hashlib.sha256(expected).hexdigest()}  LICENSE\n" in inventory.read_text(encoding="utf-8")
