"""Guest-local veto for the fixed load. Does not assume a hypervisor advances guest time."""
import time

from finite16k_guest_gate import NS, TARGETS
from holder_initial_clock import initial_window, BRACKET_NS
from phases import CUTS


def anchors(frames, run, t0, prepared, lease):
    boots = {r: target[1] for r, target in TARGETS.items()}
    initial_window(frames, boots, run=run, t0_ns=t0)
    result = {}
    for role in boots:
        row = tuple(frames[role][1])
        before, after, mono, _, boot, _, end = row
        lo, hi = (lease[role][k] for k in ("t0_remote_lo_ns", "t0_remote_hi_ns"))
        if (not before < after <= prepared or not lo+before-t0 <= mono <= end <= hi+after-t0
                or boot < mono):
            raise ValueError("unbound first guest clock sample")
        result[role] = row
    return result


class GuestDeadline:
    """Keep the original offset interval. No re-anchoring on resume or phase change."""

    def __init__(self, row):
        anchor = row["first_sample"]
        mono, boot, end = anchor[2], anchor[4], anchor[6]
        self.low = boot-end
        self.high = boot-mono
        self.last_mono = end
        self.last_boot = boot
        self.origin = row["scope"]["origin_ns"]
        self.failed = False

    def check(self, phase):
        if self.failed:
            raise RuntimeError("guest deadline already refused")
        try:
            if phase not in ("readiness", "active", "local", "cleanup"):
                raise ValueError("unknown guest phase")
            before = time.monotonic_ns()
            boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            after = time.monotonic_ns()
            if (not self.last_mono <= before <= after <= before+BRACKET_NS
                    or boot < self.last_boot):
                raise ValueError("guest clock reversal or long sample")
            cutoff = self.origin + CUTS[phase]*NS
            # BOOTTIME was read somewhere inside the original MONOTONIC bracket.
            # Use its earliest possible offset. Never add time on later samples.
            if after >= cutoff or boot >= cutoff+self.low:
                raise TimeoutError("original guest "+phase+" cutoff")
            if boot-after > self.high or boot-before < self.low:
                raise ValueError("guest suspend or discontinuity")
            self.last_mono, self.last_boot = after, boot
            return after
        except BaseException:
            self.failed = True
            raise
