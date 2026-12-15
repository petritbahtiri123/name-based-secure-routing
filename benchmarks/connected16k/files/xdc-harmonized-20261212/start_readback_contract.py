"""Offline contract for a final same-run TLS readback; never authorizes a launch."""
from phases import CUTS
from clock_mapping import NS

ROLES = ("source", "destination")
MAX_READ_NS = NS


def verify_start_readback(lease, receipt, directories, *, t0_ns, now_ns):
    """Join an already verified public readback to a conservative clock mapping."""
    if lease.get("native_admission") is not False or (set(receipt) != set(ROLES) or set(directories) != set(ROLES)):
        raise ValueError("exact offline pair")
    if any(type(x) is not int for x in (t0_ns, now_ns)) or not (
        0 <= t0_ns <= now_ns < t0_ns + CUTS["readiness"] * NS
    ):
        raise ValueError("original readiness deadline")
    for role in ROLES:
        proof, row = lease[role], receipt[role]
        binding = proof["binding"]
        if row["binding"] != binding or row["origin_xdc_ns"] != t0_ns:
            raise ValueError("same run, original origin and role required")
        before, after = row["xdc_bracket_ns"]
        if any(type(x) is not int for x in (before, after)) or not (
            t0_ns <= before <= after <= now_ns
            and now_ns - before <= MAX_READ_NS
        ):
            raise ValueError("stale or unbracketed readback")
        public = row["public"]
        expected = {"ca.der": binding["ca"], role + ".der": binding[
            "source_cert" if role == "source" else "destination_cert"]}
        if public["role"] != role or public["digests"] != expected:
            raise ValueError("public TLS binding")
        start, end = public["before"], public["after"]
        origin = proof["not_after_ns"] - 75 * NS
        wanted = (binding["unit"], binding["invocation"], origin, 75 * NS)
        for sample in (start, end):
            if tuple(sample[k] for k in ("unit", "invocation", "origin_ns", "runtime_ns")) != wanted:
                raise ValueError("holder replaced")
        lo = proof["t0_remote_lo_ns"] + before - t0_ns
        hi = proof["t0_remote_hi_ns"] + after - t0_ns
        if start["directory"] != directories[role] or end["directory"] != directories[role] or not (
            lo <= start["observed_ns"] < end["observed_ns"] <= hi
            and end["observed_ns"] < proof["not_after_ns"]
        ):
            raise ValueError("readback outside mapped holder window")
    return {"status": "OFFLINE_START_READBACK_VALIDATED", "native_admission": False}
