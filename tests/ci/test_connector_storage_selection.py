import tomllib
import hashlib
import json
from pathlib import Path
from scripts.ci.check import command_groups


def test_native_storage_is_explicitly_selected_and_optional():
    cmd = next(c for c in command_groups("rust") if c.name == "rust-connector-storage")
    assert cmd.argv[-6:] == ("--features", "connector-storage-fixture", "--test", "connector_storage", "--test", "connector_authority")
    assert "--offline" in cmd.argv and "--locked" in cmd.argv
    assert "crates/nbsr-connector-stage3/Cargo.toml" in cmd.argv
    assert "benchmark-harness" not in cmd.argv
    assert cmd.argv.count("--features") == 1
    data = tomllib.loads(Path("crates/nbsr-connector-stage3/Cargo.toml").read_text(encoding="utf-8"))
    dep = data["dependencies"]["rusqlite"]
    assert dep == {"version": "=0.43.0", "optional": True, "default-features": False, "features": ["bundled"]}
    assert data["features"]["connector-storage-fixture"] == ["dep:rusqlite"]
    assert "connector-storage-fixture" not in data["features"].get("default", [])


def test_native_storage_cannot_change_frozen_transport_build_inputs():
    registries = Path("docs/protocol/registries")
    lifecycle = json.loads((registries / "core-v0.2-transport-lifecycle-overlay.json").read_bytes())
    successor = json.loads((registries / "core-v0.2-connector-connect-overlay.json").read_bytes())
    # Only the transport manifest was replaced. The lockfile keeps its original pin.
    manifest = "crates/nbsr-transport/Cargo.toml"
    lockfile = "crates/nbsr-transport/Cargo.lock"
    for path, entries in ((manifest, successor["replacements"]), (lockfile, lifecycle["supplemental_dependencies"])):
        (entry,) = [item for item in entries if item["path"] == path]
        raw = Path(path).read_bytes().replace(b"\r\n", b"\n")
        assert len(raw) == entry["length"]
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]
