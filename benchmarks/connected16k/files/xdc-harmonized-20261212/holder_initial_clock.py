"""Run-bound first clock sample validation for no-load only.

Call with frames returned by the pinned transport, not archive data supplied
by a guest. This reports observed bounds only, not clock coverage or admission.
"""
from datetime import datetime, timedelta, timezone

PAIR = {"source", "destination"}
BRACKET_NS = 250_000_000


def initial_window(frames, expected, *, run, t0_ns):
    if set(frames) != PAIR or set(expected) != PAIR or type(t0_ns) is not int or t0_ns < 0:
        raise ValueError("exact initial sample pair")
    if type(run) is not str or len(run) != 32 or any(c not in "0123456789abcdef" for c in run):
        raise ValueError("run id")
    if len(set(expected.values())) != 2:
        raise ValueError("distinct guest boots")
    out = {}
    for role in sorted(PAIR):
        ready, row = frames[role]
        if tuple(ready) != (run, role, expected[role]):
            raise ValueError("fresh transport scope")
        if len(row) != 7 or any(type(n) is not int or n < 0 for n in row):
            raise ValueError("clock sample shape")
        before, after, g0, _raw, _boot, utc, g1 = row
        if not (t0_ns <= before < after <= t0_ns + BRACKET_NS
                and 0 <= g1 - g0 <= BRACKET_NS and utc > 0
                and g0 >= after - t0_ns):
            raise ValueError("initial sample outside original T0")
        out[role] = {
            "t0_remote_lo_ns": g0 - (after - t0_ns),
            "t0_remote_hi_ns": g1 - (before - t0_ns),
            "observed_utc_ns": utc,
        }
    return {"run": run, "t0_ns": t0_ns, "roles": out, "native_admission": False}


def xdc_utc_window(sample, *, t0_ns, clock_ns, reserve_seconds):
    """Build the cert verification interval from a fresh XDC-local sample."""
    if len(sample) != 3 or any(type(n) is not int or n < 0 for n in (*sample, t0_ns, clock_ns)):
        raise ValueError("UTC sample shape")
    before, utc, after = sample
    if not (t0_ns <= before <= after <= clock_ns <= t0_ns + 20_000_000_000
            and after - before <= BRACKET_NS and clock_ns - after <= 1_000_000_000 and utc > 0):
        raise ValueError("stale XDC UTC sample")
    if type(reserve_seconds) is not int or not 1 <= reserve_seconds <= 65:
        raise ValueError("certificate check window")
    base = datetime(1970, 1, 1, tzinfo=timezone.utc)
    earliest = base + timedelta(microseconds=utc // 1000, seconds=-2)
    latest = base + timedelta(microseconds=(utc + 999) // 1000, seconds=reserve_seconds)
    return earliest, latest
