"""Reconstruct the 28K native benchmark inputs with documentation addresses only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "connected22k" / "materialize.py"
INVENTORY = "1a16ebc0515c36a1e9432157b921aaa662746b6c89ee93c3a7353f1eb7c500cc"


def checked(data, digest):
    if sha256(data).hexdigest() != digest:
        raise ValueError("Source or manifest hash mismatch")
    return data


def restore_endings(data, runs):
    lines = data.splitlines(keepends=True)
    if any(type(n) is not int or not n for n in runs) or sum(map(abs, runs)) != len(lines):
        raise ValueError("Invalid line count")
    if any(not line.endswith(b"\n") or b"\r" in line for line in lines):
        raise ValueError("Invalid normalized line")
    flags = (run > 0 for run in runs for _ in range(abs(run)))
    return b"".join(line[:-1] + b"\r\n" if cr else line for line, cr in zip(lines, flags, strict=True))


def materialize(role, output):
    profiles = json.loads(checked((HERE / "inventory.json").read_bytes(), INVENTORY))
    cfg = profiles[role]
    patch = checked((HERE / f"{role}.patch").read_bytes(), cfg["patch_sha256"])
    output = output.resolve()
    if output.exists() or output.is_relative_to(HERE.parents[1]):
        raise ValueError("Use a fresh directory outside the checkout")
    cmd = [sys.executable, "-B", str(BASE), role, str(output)]
    if role == "destination":
        cmd.append("--trace-peaks")
    subprocess.run(cmd, check=True, timeout=45)
    tree = output / "b"
    inventory = output / "input-b.json"
    files = dict(json.loads(inventory.read_bytes()))
    if len(files) != 206 or not cfg["overrides"].keys() <= files.keys():
        raise ValueError("Unexpected base inventory")
    for name, spec in cfg["overrides"].items():
        path = tree / name
        data = checked(path.read_bytes(), spec["before"])
        path.write_bytes(data.replace(b"\r\n", b"\n"))
    subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index",
                    "--whitespace=error", "-"], input=patch, cwd=tree, check=True, timeout=15)
    if {p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()} != set(files):
        raise ValueError("File inventory changed")
    for name, spec in cfg["overrides"].items():
        path = tree / name
        data = restore_endings(path.read_bytes(), spec["endings"])
        path.write_bytes(checked(data, spec["after"]))
        files[name] = spec["after"]
    for name, digest in files.items():
        checked((tree / name).read_bytes(), digest)
    checked(json.dumps(sorted(files.items()), separators=(",", ":")).encode(), cfg["inventory_sha256"])
    inventory.write_text(json.dumps(sorted(files.items()), indent=2), encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("source", "destination"))
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    materialize(args.role, args.output)
