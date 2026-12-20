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


PEAK_PATCH = "5a4e6c8040e812531e400f9d28d932fe2b3c5c499c0080b19647729fca2588a5"
PEAK_OUTPUTS = {
    "application/src/bin/wp8_interop_server.rs":
        "740bbb378c04fa726234ae5bbdd4008b45234e5934113dd72f7a11e75635edd5",
    "vendor/quinn-proto-0.11.16/src/lib.rs":
        "249a899fe67b3686303e0f78669db24f7773881547f6e3aeafdb3f2e2631eb21",
}


def apply_patch(tree, patch, digest):
    src = HERE / f"{patch}.patch"
    data = checked(src.read_bytes(), digest, src)
    subprocess.run(["git", "-c", "core.autocrlf=false", "apply", "--no-index", "--whitespace=error", "-"],
                   cwd=tree, input=data, check=True, timeout=15)


def materialize(role, output, profile=None, *, trace_peaks=False):
    if trace_peaks and role != "destination":
        raise ValueError("Peak traces are server only")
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
        # This one historical input predates test-only changes in the active crate.
        # Keep the original inventory digest; never fall back to current sources.
        if base == "transport" and name == "application/src/channel_streams.rs":
            src = HERE / "inputs/channel_streams.rs"
        data = checked(src.read_bytes(), digest, src)
        dest = tree / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data.replace(b"\r\n", b"\n") if runs else data)

    for patch in ("client", "server")[:index + 1]:
        apply_patch(tree, patch, manifest[f"{patch}_patch"])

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
    if trace_peaks:
        apply_patch(tree, "peak199", PEAK_PATCH)
        if {p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file()} != {r[0] for r in rows}:
            raise ValueError("Unexpected diagnostic inventory")
        for entry in inputs:
            name = entry[0]
            entry[1] = PEAK_OUTPUTS.get(name, entry[1])
            checked((tree / name).read_bytes(), entry[1], name)
    (output / "input-b.json").write_text(json.dumps(inputs, indent=2), encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("source", "destination"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--profile", type=Path, help="Private measured bindings JSON")
    parser.add_argument("--trace-peaks", action="store_true", help="Enable server peak breakdown")
    args = parser.parse_args()
    profile = json.loads(args.profile.read_bytes()) if args.profile else None
    materialize(args.role, args.output, profile, trace_peaks=args.trace_peaks)
