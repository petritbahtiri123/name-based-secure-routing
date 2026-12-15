"""Assemble two fixed SPHERE role payloads. No upload, launch or trust changes."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from zipfile import ZipFile, ZipInfo

import launch_sphere16k_75 as launch
from finite16k_inputs import PROGRAMS, verify_program
from finite16k_pair import encode

RELEASE = Path.home()/"example-private-workspace/recv-error-release01"
INVENTORY = "3bc80f1d3dcd68769beb00c4380ba6fbf19837d6e0ec70585007911063ccce89"
ENDPOINT = "scripts/performance/linux_native_finite_endpoint.py"


def digest(data):
    return sha256(data).hexdigest()


def member(base, item):
    path = base/item["path"]
    if path.resolve(strict=True) != path or not path.is_file() or path.stat().st_size != item["bytes"]:
        raise ValueError("release file metadata")
    data = path.read_bytes()
    if len(data) != item["bytes"] or digest(data) != item["sha256"]:
        raise ValueError("release file content")
    return data


def collector_archive():
    index = launch._verified(RELEASE/"final-evidence-index.json", INVENTORY, 8*1024*1024)
    rows = json.loads(index)["files"]
    files = {r["path"]:r for r in rows}
    if len(files) != len(rows):
        raise ValueError("duplicate release entry")
    checkout = {}
    for name, item in files.items():
        if name.startswith("collector/scripts/"):
            blob = member(RELEASE, item)
            checkout[name.removeprefix("collector/")] = blob
    if len(checkout) != 123 or ENDPOINT not in checkout:
        raise ValueError("incomplete endpoint inventory")
    out = BytesIO()
    with ZipFile(out,"w") as archive:
        for name, raw in sorted(checkout.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100400 << 16
            archive.writestr(entry,raw)
    return out.getvalue(), files


def _candidates():
    _, data, admin, roles = launch._package_inputs()
    service, _, _ = launch._service()
    collector, files = collector_archive()
    with ZipFile(BytesIO(collector)) as z:
        checkout = {name:digest(z.read(name)) for name in z.namelist()}
    config = data["config"]
    manifest = data["release-build-manifest"]
    if config["source_sha"] != manifest["runtime_source_sha"] or admin["run"] != launch.RUN:
        raise ValueError("checkout or run mismatch")
    output = {}
    for role in launch.ROLES:
        name = PROGRAMS[role]
        key = "artifacts/b/"+name
        binary = member(RELEASE, files[key])
        spec = roles[role]
        verified = verify_program(RELEASE/key, manifest, role)
        if (spec["binary"] != verified or digest(binary) != verified["sha256"]
                or spec["argv_sha256"] != data[role]["argv_sha256"]
                or spec["role"] != role or spec["run"] != launch.RUN):
            raise ValueError("role program mismatch")
        entries = {"service.zip":service, "role.json":encode(spec), "bin/"+name:binary}
        if digest(entries["role.json"]) != admin["sha256"][role+".json"]:
            raise ValueError("administrative role digest")
        entries["payload.json"] = encode(dict(
            run=launch.RUN, role=role, host=spec["host"], boot=spec["boot"],
            admin_sha256=launch.ADMIN_SHA, release_index_sha256=INVENTORY,
            checkout=config[role]["checkout"], required_commit=config["source_sha"],
            reference_scripts=checkout, binary_directory=config[role]["binaries"],
            native_admission=False, sha256={k:digest(v) for k,v in entries.items()}))
        out = BytesIO()
        with ZipFile(out,"w") as archive:
            for filename, raw in sorted(entries.items()):
                info = ZipInfo(filename)
                info.create_system = 3
                info.external_attr = (0o100500 if filename.startswith("bin/") else 0o100600) << 16
                archive.writestr(info,raw)
        output[role] = out.getvalue()
    return output


def assemble():
    output = _candidates()
    for role, raw in output.items():
        if (len(raw),digest(raw)) != launch.PAYLOADS[role]:
            raise ValueError("unrecognized role payload")
    return output


def check_checkout(expected, *, commit, dirty, scripts):
    """Compare independent checkout observations to a locally rebuilt payload."""
    with ZipFile(BytesIO(expected)) as archive:
        spec = json.loads(archive.read("payload.json"))
    if (type(commit) is not str or commit != spec["required_commit"]
            or type(dirty) is not str or dirty != ""
            or type(scripts) is not dict or scripts != spec["reference_scripts"]):
        raise ValueError("unverified role checkout")


def check(path, expected):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != len(expected):
        raise ValueError("role payload metadata")
    if path.read_bytes() != expected:
        raise ValueError("role payload mismatch")


if __name__ == "__main__":
    if sys.argv[1:] not in (["--build"],["--check"],["--collector"]):
        raise SystemExit("expected --build, --collector or --check")
    if sys.argv[1:] == ["--collector"]:
        raw, _ = collector_archive()
        if digest(raw) != launch.COLLECTOR_SHA:
            raise ValueError("collector digest")
        with launch.COLLECTOR.open("xb") as stream:
            if stream.write(raw) != len(raw):
                raise OSError("short collector write")
        check(launch.COLLECTOR,raw)
        print(launch.COLLECTOR.name,len(raw),digest(raw))
        raise SystemExit(0)
    payloads = assemble()
    for role, raw in payloads.items():
        path = launch.ROOT/f"sphere16k-selected-payload-{role}-{launch.RUN}.zip"
        if sys.argv[1] == "--build":
            with path.open("xb") as f:
                if f.write(raw) != len(raw):
                    raise OSError("short payload write")
        check(path, raw)
        print(path.name, len(raw), digest(raw), "native_admission=false")
