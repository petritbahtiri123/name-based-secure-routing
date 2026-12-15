"""Check endpoint authority paths against an already observed pair. No I/O or admission."""
import re

ROLES = ("source", "destination")
SUFFIX = "-expiry.service"


def check_pair(config, binding, *, run):
    if not isinstance(run, str) or not re.fullmatch("[a-f0-9]{32}", run):
        raise ValueError("run identifier")
    if not isinstance(binding, dict) or set(binding) != set(ROLES):
        raise ValueError("exact observed holder pair")
    for role in ROLES:
        row = binding[role]
        if not isinstance(row, dict) or row.get("run") != run or row.get("role") != role:
            raise ValueError("same run and role required")
        tail = f"-{run}-{role}-tls" + SUFFIX
        unit = row.get("unit")
        if not isinstance(unit, str) or not re.fullmatch(r"nbsr-[a-z0-9-]{1,32}" + re.escape(tail), unit):
            raise ValueError("invalid holder namespace")
        if config.get(role, {}).get("authority") != "/run/" + unit.removesuffix(SUFFIX):
            raise ValueError("endpoint authority is not the observed holder directory")
