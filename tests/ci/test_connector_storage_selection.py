import tomllib
from pathlib import Path
from scripts.ci.check import command_groups


def test_native_storage_is_explicitly_selected_and_optional():
    cmd = next(c for c in command_groups("rust") if c.name == "rust-connector-storage")
    assert cmd.argv[-6:] == ("--features", "connector-storage-fixture", "--test", "connector_storage", "--test", "connector_authority")
    assert "--offline" in cmd.argv and "--locked" in cmd.argv
    data = tomllib.loads(Path("crates/nbsr-transport/Cargo.toml").read_text(encoding="utf-8"))
    dep = data["dependencies"]["rusqlite"]
    assert dep == {"version": "=0.43.0", "optional": True, "default-features": False, "features": ["bundled"]}
    assert data["features"]["connector-storage-fixture"] == ["dep:rusqlite"]
    assert "connector-storage-fixture" not in data["features"].get("default", [])
