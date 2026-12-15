"""Finish the initial no-load clock check with the same run's full samples.

Consumed by the controller after collection. Does not provide evidence of an
authenticated channel by itself, dispatch any command, or authorize traffic.
"""
from holder_initial_clock import initial_window
from xdc_clock_trace import verify


def check_coverage(frames, samples, boots, *, reported, run, t0_ns):
    first = initial_window(frames, boots, run=run, t0_ns=t0_ns)
    trace = verify(samples, boots, reported, t0_ns)
    for role in boots:
        ready, row = frames[role]
        if tuple(row) != tuple(samples[role][0]):
            raise ValueError("trace did not retain the original clock sample")
    return {"run": run, "t0_ns": t0_ns, "initial": first["roles"],
            "observed": trace["roles"], "native_admission": False}
