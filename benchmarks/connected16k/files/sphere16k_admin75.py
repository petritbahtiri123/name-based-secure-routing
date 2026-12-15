"""Build a reproducible administrative proposal. No privileged commands or dispatch."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import sys
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent/"connected16k-disabled-package01"
BASE_SHA = "30ca7a93c787a336fdc9019ed59ff12542dbb0ec238fb9abf357e74524615744"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",",":"), allow_nan=False).encode("ascii")


def digest(raw):
    return sha256(raw).hexdigest()


def template():
    raw = (BASE/"MANIFEST.json").read_bytes()
    if digest(raw) != BASE_SHA:
        raise ValueError("administrative parent seal")
    manifest = json.loads(raw)
    def read(name):
        key = "contracts/"+name
        blob = (BASE/key).read_bytes()
        if digest(blob) != manifest[key]["sha256"]:
            raise ValueError("administrative template pin")
        return json.loads(blob)
    parent = read("ACTIONS.PROPOSED.json")
    if parent["native_enabled"] is not False or set(parent["actions"]) != {"source","destination"}:
        raise ValueError("wrong administrative parent")
    return parent, read("STAGED-INVENTORY.json")["remote_ops.py"]


def role_plan(role, data, parent, target, run):
    fixed, config = data[role], data["config"][role]
    prior = parent["scopes"][role]
    old = parent["actions"][role]
    start = old["start_endpoint"]
    if (start[-3:] != ["--qualification-only","--role",role] or start[35] != "--"
            or fixed["role"] != role or fixed["run"] != run or fixed["native_admission"] is not False):
        raise ValueError("wrong service template or role")
    control = str(PurePosixPath(config["build_manifest"]).parent)
    unit, tls = fixed["service"], fixed["holder_unit"]
    if (unit != f"nbsr-load-{run}-{role}.service"
            or tls != unit[:-8]+"-tls-expiry.service"
            or config["authority"] != "/run/"+tls.removesuffix("-expiry.service")
            or control != str(PurePosixPath(config["checkout"]).parent/f"controlload-{run}")):
        raise ValueError("service or holder outside run")
    def bind(args):
        result = [v.replace(prior["control"], control).replace(prior["unit"][:-8], unit[:-8])
                  for v in args]
        if any("noload" in v or prior["run"] in v for v in result):
            raise ValueError("stale administrative scope")
        return result

    # Preserve every systemd option and the stop hook. The new service needs
    # two authenticated launch values. These are typed fields, never shell text.
    options = bind(start[:35])
    actions = {name:bind(old[name]) for name in ("start_tls","stop_endpoint","stop_tls")}
    if (actions["stop_endpoint"][-1] != unit or actions["stop_tls"][-1] != tls
            or "--unit="+tls not in actions["start_tls"]
            or "--property=RuntimeMaxSec=75" not in actions["start_tls"]
            or "--property=RuntimeDirectory="+PurePosixPath(config["authority"]).name not in actions["start_tls"]
            or "--unit="+unit[:-8] not in options
            or "--property=WorkingDirectory="+config["checkout"] not in options
            or not options[-1].endswith(control+"/remote_ops.py receipt "+role)):
        raise ValueError("scope mismatch in administrative operations")
    options[-1] = options[-1].replace(control+"/remote_ops.py", control+"/finite16k_stop75.py")
    actions["start_endpoint"] = dict(systemd=options,
        program=[start[36], "-B", control+"/finite16k_service.py", "--role", role],
        required_arguments=[["--pair-sha256","original_pair_digest"],["--xdc-public","independent_xdc_public_key"]])
    return dict(run=run, role=role, host=target[0], boot=target[1], alias=config["host"],
                uid=60002, gid=60002, unit=unit, tls_unit=tls, authority=config["authority"],
                control=control, argv_sha256=fixed["argv_sha256"], binary=fixed["binary"],
                actions=actions, action_template_sha256={k:digest(canonical(v)) for k,v in actions.items()},
                native_enabled=False)


def build(service, service_sha, run, data, targets, cuts, *, experimental=False):
    if digest(service) != service_sha or set(targets) != {"source","destination"}:
        raise ValueError("service archive or target pair")
    parent, receipt = template()
    entries = {"service.zip":service}
    for role in ("source","destination"):
        entries[role+".json"] = canonical(role_plan(role,data,parent,targets[role],run))
    summary = dict(run=run, profile="connected-single16k", scope="ADMINISTRATIVE_PROPOSAL_ONLY",
        parent_sha256=BASE_SHA, native_enabled=False, launch_allowed=False, tls_seconds=75,
        deadlines_seconds=cuts, expected_measurements=data["index"]["expected_measurements"],
        receipt_reference_only=receipt,
        required=["reviewed_load_service_and_stop_receipt","site_authorized_action_hashes",
                  "fresh_host_and_unit_checks","qualified_clock_source","same_run_tls_and_single_use_permit",
                  "independent_cleanup_and_archive"],
        sha256={k:digest(v) for k,v in entries.items()})
    if type(experimental) is not bool:
        raise ValueError("explicit timing profile required")
    if experimental:
        from finite16k_service import observed_policy
        summary["qualified_parent_sha256"] = digest(build(service, service_sha, run, data, targets, cuts))
        summary["clock_policy"] = observed_policy()
        requirements = summary["required"]
        requirements[requirements.index("qualified_clock_source")] = "live_xdc_watch"
    entries["admin-index.json"] = canonical(summary)
    output = BytesIO()
    with ZipFile(output, "w") as z:
        for name, value in sorted(entries.items()):
            info = ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100600 << 16
            z.writestr(info, value)
    return output.getvalue()


def verify(path, expected):
    if (path.is_symlink() or not path.is_file() or path.stat().st_size != len(expected)
            or path.read_bytes() != expected):
        raise ValueError("administrative package mismatch")
    return digest(expected)


if __name__ == "__main__":
    if sys.argv[1:2] not in (["--build"],["--check"]) or sys.argv[2:] not in ([],["--experimental-xdc"]):
        raise SystemExit("expected --build or --check [--experimental-xdc]")
    from launch_sphere16k_75 import admin_package
    path, raw = admin_package(experimental=len(sys.argv)==3)
    if sys.argv[1] == "--build":
        with path.open("xb") as f:
            if f.write(raw) != len(raw):
                raise OSError("short administrative package write")
    print(path.name, len(raw), verify(path, raw), "ADMINISTRATIVE_PROPOSAL_ONLY")
