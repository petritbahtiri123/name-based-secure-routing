"""Rebuild either measured SPHERE source tree offline, outside the checkout."""
import argparse
import hashlib
from ipaddress import IPv4Address
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
BASES = {
    "transport": HERE.parents[1] / "crates/nbsr-transport",
    "native": HERE.parent / "connected16k/files/native/b",
    "additions": HERE / "additions",
}


def checked(data, digest, name):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Unexpected content in {name}")
    return data


def line_endings(data, runs):
    # The measured sources mix CRLF (+) and LF (-). Patches always use LF.
    lines = iter(data.splitlines(keepends=True))
    return b"".join(
        next(lines).replace(b"\n", b"\r\n" if run > 0 else b"\n")
        for run in runs for _ in range(abs(run))
    )


def bind_measured(data, profile):
    client = str(IPv4Address(profile["client"])).encode("ascii")
    server = str(IPv4Address(profile["server"])).encode("ascii")
    test_port = str(int(profile["test_port"])).encode("ascii")
    return (data.replace(b"192.0.2.2:0", client + b":0")
            .replace(b"192.0.2.1:0", server + b":0")
            .replace(b"[192,0,2,1]", b"[" + server.replace(b".", b",") + b"]")
            .replace(b"192.0.2.1:4433", server + b":" + test_port))


def materialize(role, output, profile=None):
    index = ("source", "destination").index(role)
    manifest = json.loads((HERE / "inventory.json").read_bytes())
    rows = manifest["files"]
    if len(rows) != 206 or len({r[0].casefold() for r in rows}) != 206:
        raise ValueError("Invalid file inventory")
    output = output.resolve()
    if output.is_relative_to(HERE.parents[1]):
        raise ValueError("Use a fresh directory outside the checkout")
    output.mkdir()
    tree = output / "b"
    for name, base, digest, _, _, *runs in rows:
        path = Path(name)
        if (path.anchor or ".." in path.parts or path.as_posix() != name
                or ":" in name or path.parts[0] not in ("application", "vendor")):
            raise ValueError(name)
        src = BASES[base] / (path.relative_to("application") if base == "transport" else path)
        data = checked(src.read_bytes(), digest, src)
        dest = tree / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data.replace(b"\r\n", b"\n") if runs else data)

    for patch in ("client", "server")[:index + 1]:
        src = HERE / f"{patch}.patch"
        data = checked(src.read_bytes(), manifest[f"{patch}_patch"], src)
        subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index", "--whitespace=error", "-"],
                       cwd=tree, input=data, check=True, timeout=15)

    if {p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()} != {r[0] for r in rows}:
        raise ValueError("Unexpected output inventory")
    inputs = []
    for name, _, _, client, server, *runs in rows:
        dest = tree / name
        data = dest.read_bytes()
        if runs:
            data = line_endings(data, runs[index])
        digest = (client, server)[index]
        checked(data, digest, name)
        if profile is not None and name in manifest["measured_overrides"]:
            data = bind_measured(data, profile)
            digest = manifest["measured_overrides"][name][index]
            checked(data, digest, name)
        if runs or profile is not None:
            dest.write_bytes(data)
        inputs.append([name, digest])
    (output / "input-b.json").write_text(json.dumps(inputs, indent=2), encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("source", "destination"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--profile", type=Path, help="Private measured bindings JSON")
    args = parser.parse_args()
    materialize(args.role, args.output, json.loads(args.profile.read_bytes()) if args.profile else None)
