"""Verify or export the connected 16k source snapshot. No deployment or execution."""
import argparse
from hashlib import sha256
import difflib
import io
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent
BASE = "aff5d0534d85175359b2f2b4b89808c5e76723c4"


def safe(name):
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]+", part) or part in (".", "..")
           for part in name.split("/")):
        raise ValueError(f"invalid snapshot path {name!r}")
    return name


def inherited(paths):
    # Read immutable blobs, independent of dirty files, sparse checkout and autocrlf.
    queries = "".join(f"{BASE}:{safe(path)}\n" for path in paths)
    raw = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "--batch"],
        input=queries.encode(), stdout=subprocess.PIPE, check=True,
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0"),
    ).stdout
    stream = io.BytesIO(raw)
    for name in paths:
        header = stream.readline().split()
        if len(header) != 3 or header[1] != b"blob":
            raise ValueError(f"need local Git blob {BASE}:{name}")
        data = stream.read(int(header[2]))
        if stream.read(1) != b"\n":
            raise ValueError("truncated Git response")
        yield "git:" + name, data


def diagnostic_patch(files):
    """Recreate the original LF unified diff from the two pinned build inputs."""
    def lines(name):
        return files.get(name, b"").decode("utf-8").splitlines(keepends=False)

    parts = []
    for key in sorted(files):
        if not key.startswith("native/b/"):
            continue
        name = key.removeprefix("native/b/")
        old = "native/a/" + name
        if files.get(old) != files[key]:
            parts.extend(difflib.unified_diff(
                lines(old), lines(key), "a/" + name, "b/" + name, lineterm=""
            ))
    return ("\n".join(parts) + "\n").encode()


def verified():
    meta = json.loads((ROOT / "snapshot.json").read_bytes())
    if meta["base_commit"] != BASE:
        raise ValueError("unexpected Git base")
    entries = meta["files"]
    paths = sorted({ref[4:] for _, ref in entries.values() if ref.startswith("git:")})
    cache = dict(inherited(paths))
    result = {}
    for name, (digest, ref) in entries.items():
        safe(name)
        if ref not in cache:
            path = ROOT / safe(ref)
            if not ref.startswith("files/") or path.resolve(strict=True) != path:
                raise ValueError(f"unexpected local source {ref}")
            # Original source pins include trailing blanks and mixed line endings.
            raw = bytearray(path.read_bytes())
            for offset, whitespace in meta["restore_whitespace"].get(ref, []):
                if not whitespace.isspace() or not 0 <= offset <= len(raw):
                    raise ValueError(f"invalid whitespace record for {ref}")
                raw[offset:offset] = whitespace.encode("ascii")
            cache[ref] = bytes(raw)
        data = cache[ref]
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"source digest mismatch for {name}")
        if name.endswith(".py"):
            compile(data, name, "exec")
        result[name] = data
    for arm in ("a", "b"):
        prefix = f"native/{arm}/"
        actual = {n[len(prefix):]: sha256(b).hexdigest()
                  for n, b in result.items() if n.startswith(prefix)}
        if actual != dict(json.loads(result[f"native/input-{arm}.json"])):
            raise ValueError(f"native inventory mismatch for {arm}")
    result["diagnostic.patch"] = diagnostic_patch(result)
    if sha256(result["diagnostic.patch"]).hexdigest() != meta["patch_sha256"]:
        raise ValueError("native patch mismatch")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, help="new directory with an existing parent")
    args = parser.parse_args()
    files = verified()
    if args.export is not None:
        args.export.mkdir(mode=0o700, exist_ok=False)
        for name, data in files.items():
            target = args.export / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as handle:
                handle.write(data)
    print(f"Verified {len(files)} files. No live actions.")


if __name__ == "__main__":
    main()
