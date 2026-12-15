"""Pure argv planning for the separate SPHERE 16k launch; no native authority."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import phases
import re

from holder_authority_binding import ROLES, check_pair


# Only the two offline planning helpers are selected from the sealed T0 overlay.
# Never select an executable by module name or use this overlay for dispatch.
PLANNER_SOURCE_SHA = "4c87f99acf556a43011575dbdd158179805f2090f3de5bf034702d617e3c3992"


def _planning_helpers(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != 18946:
        raise ValueError("sealed planning source required")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PLANNER_SOURCE_SHA:
        raise ValueError("sealed planning source digest")
    # Load exactly the verified bytes, without a second path lookup or cached bytecode.
    scope = {"__name__": "_finite16k_plan_only", "__file__": str(path)}
    exec(compile(raw, str(path), "exec"), scope)
    return scope["endpoint_arguments"], scope["validate_config"]


endpoint_arguments, validate_config = _planning_helpers(
    Path(phases.__file__).resolve().parent / "overlay" / "linux_native_finite_run.py")


ARCHIVE_SHA = "f782ca8ca5108e925bfde1ebebae22a8dbedda360fc09d59a9840d56162a4b4c"
PROFILE = dict(path="nbsr", source_sha="47d2ae41df49fedd21768db5fa6be71377acebf3",
               payload=1024, streams=8, depth=1, benchmark_seconds=20,
               diagnostic_rate=[16000,1], post_close_reports=True, recv_errors_mode="off")
TARGETS = {"source":("source.example.invalid","192.0.2.2:0"),"destination":("destination.example.invalid","192.0.2.1:0")}


def prepare_plan(raw, *, run, holders):
    if type(raw) is not bytes or not 0 < len(raw) <= 65536 or hashlib.sha256(raw).hexdigest() != ARCHIVE_SHA:
        raise ValueError("fixed workload profile source hash")
    if type(run) is not str or not re.fullmatch("[a-f0-9]{32}",run) or run == "0"*32:
        raise ValueError("fresh 16k run identifier")
    if type(holders) is not dict or set(holders) != set(ROLES):
        raise ValueError("exact load holder scope")
    config = json.loads(raw)
    if run == config["recv_errors_run"]:
        raise ValueError("historical run cannot be reused")
    config["recv_errors_run"] = run
    if any(config.get(k)!=v for k,v in PROFILE.items()):
        raise ValueError("fixed 16k configuration")
    for role in ROLES:
        unit = f"nbsr-load-{run}-{role}-tls-expiry.service"
        h = holders[role]
        if not isinstance(h,dict) or h.get("unit") != unit or h.get("run") != run or h.get("role") != role:
            raise ValueError("exact load holder scope")
        row = config[role]
        if (row["host"],row["bind"]) != TARGETS[role] or row["transport"] != "ssh":
            raise ValueError("fixed SPHERE role")
        row["authority"] = "/run/" + unit.removesuffix("-expiry.service")
        root = PurePosixPath(row["checkout"]).parent
        row["build_manifest"] = str(root / f"controlload-{run}" / "release-build-manifest.json")
        row["output"] = str(root / "evidence" / f"runload-{run}" / role)
    validate_config(config)
    check_pair(config, holders, run=run)
    return {"run":run,"status":"PLANNED_ONLY","native_admission":False,"config":config,
            "roles":{r:{"argv":endpoint_arguments(config,r),"holder_unit":holders[r]["unit"]}
                     for r in ROLES}}


def guest_scope(raw, *, run, holders, role, origin_ns):
    """Encode a fixed role for review; origin must eventually come from live clock attestation."""
    from finite16k_guest_gate import NS, TARGETS as GUESTS, argv_pin
    if role not in ROLES:
        raise ValueError("review plan only")
    if type(origin_ns) is not int or not 0<=origin_ns<1<<63:
        raise ValueError("invalid original monotonic origin")
    plan=prepare_plan(raw,run=run,holders=holders)
    host,boot=GUESTS[role]
    return dict(run=run,role=role,argv_sha256=argv_pin(plan["roles"][role]["argv"]),
                service=f"nbsr-load-{run}-{role}.service",host=host,boot=boot,
                origin_ns=origin_ns,readiness_ns=origin_ns+20*NS,active_ns=origin_ns+60*NS)
