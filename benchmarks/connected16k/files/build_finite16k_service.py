"""Assemble only the fixed service and XDC readback modules, with no private or live inputs."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
X = ROOT/"xdc-harmonized-20261212"
sys.path.insert(0, str(X))
sys.path.append(str(ROOT.parent/"connected16k-t0-binding01"))
sys.path.append(str(ROOT.parent/"connected16k-lease-review01/continuation01"))
from finite16k_service import RUN, PACKAGE, inputs

MODULES = ("finite16k_selection", "finite16k_stop75", "finite16k_runtime75", "finite16k_supervisor75", "finite16k_permit", "finite16k_service", "finite16k_clock", "finite16k_inputs", "finite16k_freshness",
           "finite16k_deadline", "finite16k_guest_gate", "finite16k_guest_runtime", "finite16k_pair",
           "holder_pipe_transport", "holder_finite_readiness_gate", "holder_initial_clock",
           "holder_clock_settlement", "holder_clock_lane", "holder_clock_coverage", "holder_guest_observer",
           "start_readback_contract", "role_key_offline")


def build():
    paths = [X/(name+".py") for name in MODULES]
    paths += [ROOT/"xdc_load_lease_binding.py",
              ROOT.parent/"connected16k-lease-review01/continuation01/archive_json.py",
              ROOT/"tls_public_collector.py", ROOT/"xdc_clock_trace.py",
              ROOT.parent/"connected16k-t0-binding01/phases.py",
              ROOT.parent/"connected16k-lease-review01/continuation01/clock_mapping.py"]
    items = {p.name:p.read_bytes() for p in paths}
    base = ROOT.parent/"connected-baseline-contiguous02-8076237d"/"candidate"
    pinned = {
        "benchmark_contract.py":"574e789c39824a640edfc22ce7fc1d7dfb7c9f1371aec1d115addd64ed6d8c21",
        "throttle_intervals.py":"0a7bcb9d684ee34b277489891e710e84926420632ff36269283b1ee19370983c",
        "fresh_output.py":"ac75076999c1bd06d191e4db90e5ae4839cac7d48381f385932ff61135fa1052",
    }
    for name, expected in pinned.items():
        member = base/name
        blob = member.read_bytes()
        if member.is_symlink() or sha256(blob).hexdigest() != expected:
            raise ValueError("unverified guard dependency "+name)
        items[name] = blob
    items[PACKAGE] = (ROOT/PACKAGE).read_bytes()
    inputs(items[PACKAGE])
    with ZipFile(BytesIO(items[PACKAGE])) as package:
        items["release-build-manifest.json"] = package.read("release-build-manifest.json")
    items["service-index.json"] = json.dumps(dict(run=RUN, native_admission=False,
        scope="SIGNED_SERVICE_READBACK_ONLY", sha256={n:sha256(raw).hexdigest() for n,raw in items.items()}),
        sort_keys=True, separators=(",",":")).encode("ascii")
    out = BytesIO()
    with ZipFile(out, "w") as z:
        for name, data in sorted(items.items()):
            info = ZipInfo(name)
            if name in pinned or name == "finite16k_service.py":
                info.compress_type = ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100600 << 16
            z.writestr(info, data)
    return out.getvalue()


if __name__ == "__main__":
    path = ROOT/f"sphere16k-service-selected75-{RUN}.zip"
    if sys.argv[1:] not in (["--build"], ["--check"]):
        raise SystemExit("expected --build or --check")
    raw = build()
    if sys.argv[1:] == ["--build"]:
        with path.open("xb") as f:
            f.write(raw)
    if path.is_symlink() or path.stat().st_size != len(raw) or path.read_bytes() != raw:
        raise ValueError("service inventory mismatch")
    with ZipFile(BytesIO(raw)) as archive:
        index = json.loads(archive.read("service-index.json"))
    if index["scope"] != "SIGNED_SERVICE_READBACK_ONLY" or index["native_admission"] is not False:
        raise ValueError("unexpected service authority")
    print(path.name, len(raw), sha256(raw).hexdigest(), index["scope"], "native_admission=false")
