"""ExecStopPost for one fixed service. Independent unit absence is still required."""
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

import finite16k_pair as pair
import finite16k_service as service
from finite16k_guest_runtime import _persist_once, _scope_dir

FLAGS = os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW


def _remove_material(role, plan, claim):
    path = "/run/nbsr-load-"+service.RUN+"-"+role+"-tls"
    fd = os.open(path, FLAGS)
    try:
        _scope_dir(fd)
        row = plan["roles"][role]
        meta = os.fstat(fd)
        if (meta.st_dev, meta.st_ino) != tuple(row["directory"]):
            raise ValueError("different TLS directory")
        pair._check_claim(fd, claim)
        allowed = {role+"-key.der", role+".der", role+".csr", "ca.der", "public-hashes.json"}
        names = set(os.listdir(fd)) - {"load-entry.claim"}
        if not names <= allowed:
            raise ValueError("unexpected TLS inventory")
        for name in names:
            s = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(s.st_mode) or (s.st_uid,s.st_gid,s.st_nlink) != (60002,60002,1):
                raise ValueError("TLS file ownership")
        pair._holder(fd, path, row, plan["lease"][role], role)
        # Keep the replay sentinel until systemd removes the runtime directory.
        for name in sorted(names):
            os.unlink(name, dir_fd=fd)
        if os.listdir(fd) != ["load-entry.claim"]:
            raise ValueError("TLS material remains")
        pair._check_claim(fd, claim)
    finally:
        os.close(fd)


def record(role, plan, state):
    _scope_dir(state)
    claim = json.loads(service._owned_file(state, "load-entry.claim", 1024))
    pair._check_claim(state, claim)
    scope = plan["roles"][role]["scope"]
    facts = pair.linux_facts()
    unit = scope["service"]
    invocation = facts["invocation"]
    if (facts != dict(host=scope["host"], boot=scope["boot"], uid=60002, gid=60002,
                      invocation=invocation, cgroup="/system.slice/"+unit)
            or not re.fullmatch("[0-9a-f]{32}", invocation) or invocation == "0"*32
            or any(type(claim[k]) is not int or claim[k] <= 0 for k in ("pid","start_ticks"))
            or pair.encode(claim) != pair.encode(dict(run=service.RUN, role=role, service=unit,
                invocation=invocation, pid=claim["pid"], start_ticks=claim["start_ticks"],
                scope_sha256=pair.pin(scope), readiness_ns=scope["readiness_ns"],
                active_ns=scope["active_ns"], native_admission=False, pair_sha256=pair.pin(plan),
                holder_invocation=plan["lease"][role]["binding"]["invocation"]))):
        raise ValueError("stop identity")
    end = scope["origin_ns"] + 119*service.NS
    _persist_once(state, "stop.claim", dict(claim_sha256=pair.pin(claim)), end, time.monotonic_ns)
    result = dict(facts, run=service.RUN, role=role, unit=unit, claim_sha256=pair.pin(claim),
                  pair_sha256=pair.pin(plan), native_admission=False, tls_cleanup="UNCONFIRMED")
    for k in ("SERVICE_RESULT","EXIT_CODE","EXIT_STATUS"):
        value = os.environ.get(k)
        result[k] = value if value and re.fullmatch("[a-zA-Z0-9_-]{1,64}", value) else None
    try:
        if not scope["origin_ns"] <= time.monotonic_ns() < end:
            raise TimeoutError("outside original cleanup window")
        _remove_material(role, plan, claim)
        result["tls_cleanup"] = "MATERIAL_REMOVED"
    except BaseException as exc:
        result["failure"] = type(exc).__name__
        raise
    finally:
        result["observed_ns"] = time.monotonic_ns()
        _persist_once(state, "unit-"+role+".json", result, end, time.monotonic_ns)
    return result


def entry(role):
    stage = Path(__file__).resolve().parent
    root = os.open(stage, FLAGS)
    try:
        _scope_dir(root)
        data = service.inputs(service._owned_file(root, service.PACKAGE, service.MAX_PACKAGE))
        config = data["config"][role]
        if stage != Path(config["build_manifest"]).parent or Path.cwd() != Path(config["checkout"]):
            raise ValueError("stop stage")
        raw = service._owned_file(root, "pair.json", 16384)
        plan = json.loads(raw)
        if pair.encode(plan) != raw:
            raise ValueError("noncanonical pair")
        service.validate_pair(data, plan, pair.pin(plan))
        state = os.open("entry-state", FLAGS, dir_fd=root)
        try:
            if os.fstat(state).st_dev != os.fstat(root).st_dev:
                raise ValueError("different state mount")
            return record(role, plan, state)
        finally:
            os.close(state)
    finally:
        os.close(root)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "receipt" or sys.argv[2] not in service.ROLES:
        raise SystemExit("expected receipt and fixed role")
    entry(sys.argv[2])
