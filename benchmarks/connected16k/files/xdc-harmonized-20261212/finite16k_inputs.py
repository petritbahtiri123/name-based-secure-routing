"""Build and recheck the two SPHERE workload inputs locally. No service or transport."""
import hashlib
import io
import json
from pathlib import Path
import secrets
import zipfile

from finite16k_guest_gate import argv_pin

MANIFEST_SHA = "2789558794e885099a3db24dd4cc3fc8ee2624f9d2f86fc7abd0b7d743ff41b5"
PROGRAMS = {"source": "perf_rust_source", "destination": "wp8_interop_server"}
MAX_PACKAGE = 98304


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def verify_program(path, manifest, role):
    name = PROGRAMS[role]
    size = manifest["binary_sizes"][name]
    expected = manifest["binary_sha256"][name]
    if path.name != name or path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        raise ValueError("wrong binary identity or size")
    digest = hashlib.sha256()
    with path.open("rb") as f:
        remaining = size
        while remaining:
            block = f.read(min(65536, remaining))
            if not block:
                raise ValueError("short binary")
            digest.update(block)
            remaining -= len(block)
        if f.read(1) or digest.hexdigest() != expected:
            raise ValueError("binary digest mismatch")
    return dict(name=name, bytes=size, sha256=expected)


def package(config_raw, manifest_raw, binaries, run):
    from finite16k_launch_plan import ARCHIVE_SHA, PROFILE, ROLES, prepare_plan
    if type(manifest_raw) is not bytes or hashlib.sha256(manifest_raw).hexdigest() != MANIFEST_SHA:
        raise ValueError("release manifest pin")
    manifest = json.loads(manifest_raw)
    if manifest["runtime_source_sha"] != PROFILE["source_sha"]:
        raise ValueError("runtime source mismatch")
    holders = {r: dict(run=run, role=r, unit=f"nbsr-load-{run}-{r}-tls-expiry.service") for r in ROLES}
    plan = prepare_plan(config_raw, run=run, holders=holders)
    files = {"release-build-manifest.json": manifest_raw, "config.json": encode(plan["config"])}
    for role in ROLES:
        args = plan["roles"][role]["argv"]
        binary = verify_program(binaries / PROGRAMS[role], manifest, role)
        files[role+".json"] = encode(dict(
            run=run, role=role, argv=args, argv_sha256=argv_pin(args), binary=binary,
            holder_unit=holders[role]["unit"], service=f"nbsr-load-{run}-{role}.service",
            native_admission=False))
    files["index.json"] = encode(dict(
        status="LOCAL_INPUTS_ONLY", run=run, native_admission=False, original_config_sha256=ARCHIVE_SHA,
        expected_measurements=PROFILE["benchmark_seconds"]*PROFILE["diagnostic_rate"][0],
        warmup_seconds=3, sha256={k:hashlib.sha256(v).hexdigest() for k,v in files.items()}))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as z:
        for name, data in sorted(files.items()):
            member = zipfile.ZipInfo(name)
            member.create_system = 3
            member.external_attr = 0o100600 << 16
            z.writestr(member, data)
    if out.tell() > MAX_PACKAGE:
        raise ValueError("input package too large")
    return out.getvalue()


def local_inputs(run):
    base = Path(__file__).resolve().parent.parent
    archive = Path.home()/"example-private-workspace"
    config = archive/"throughput-streams01/cells/baseline8/run01-trial/coordinator/config.json"
    manifest = base.parent/"connected16k-disabled-package01/contracts/release-build-manifest.json"
    with config.open("rb") as c, manifest.open("rb") as m:
        return package(c.read(65537), m.read(65537), archive/"recv-error-release01/artifacts/b", run)


if __name__ == "__main__":
    import argparse
    import re
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", action="store_true")
    modes.add_argument("--check", metavar="RUN")
    args = parser.parse_args()
    if args.check is not None and not re.fullmatch("[a-f0-9]{32}", args.check):
        parser.error("expected 32 lower-case hex digits")
    run = args.check or secrets.token_hex(16)
    output = Path(__file__).resolve().parent.parent / f"sphere16k-inputs-{run}.zip"
    raw = local_inputs(run)
    if args.prepare:
        with output.open("xb") as f:
            if f.write(raw) != len(raw):
                raise OSError("short package write")
    if output.is_symlink() or not output.is_file() or output.stat().st_size != len(raw):
        raise ValueError("unexpected package type or length")
    with output.open("rb") as f:
        saved = f.read(MAX_PACKAGE+1)
    if saved != raw:
        raise ValueError("input readback mismatch")
    print(output.name, len(raw), hashlib.sha256(raw).hexdigest())
