"""Reconstruct public 30-minute inputs offline, never in the checkout."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "connected28k" / "materialize.py"
INVENTORY = "c5896c0b9f7725254cbfe38051b6cc522a43eab7bca87c1d060bf73a1f2fda19"


def checked(data, expected):
    if sha256(data).hexdigest() != expected:
        raise ValueError("Unexpected input or output hash")
    return data


def restore(role, dest):
    output = dest.resolve()
    if output.exists() or output.is_relative_to(HERE.parents[1]):
        raise ValueError("Use a fresh output outside the repository")
    cfg = json.loads(checked((HERE / "inventory.json").read_bytes(), INVENTORY))[role]
    patch = checked((HERE / f"{role}.patch").read_bytes(), cfg["patch"])
    files = cfg["files"]
    with TemporaryDirectory() as temp:
        stage = Path(temp) / "historical"
        subprocess.run([sys.executable, "-B", str(BASE), role, str(stage)],
                       check=True, timeout=60)
        raw = json.loads((stage / "input-b.json").read_bytes())
        checked(json.dumps(sorted(raw), separators=(",", ":")).encode(), cfg["base"])
        if len(raw) != 206 or len(files) != 199:
            raise ValueError("Unexpected source count")
        tree = Path(temp) / "public"
        for name, digest in raw:
            data = checked((stage / "b" / name).read_bytes(), digest)
            if name in cfg["drop"]:
                continue
            if name in cfg["normalize"]:
                data = data.replace(b"\r\n", b"\n")
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply",
                        "--no-index", "--whitespace=error", "-"],
                       input=patch, cwd=tree, timeout=15, check=True)
        actual = {p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()}
        if actual != set(files):
            raise ValueError("Unexpected file inventory")
        data = {k: checked((tree / k).read_bytes(), h) for k, h in files.items()}
    output.mkdir()
    for name, contents in data.items():
        path = output / "b" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(contents)
    (output / "input-b.json").write_bytes(json.dumps(sorted(files.items()), indent=2).encode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("source", "destination"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    restore(args.role, args.output)
