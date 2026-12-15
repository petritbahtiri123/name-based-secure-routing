"""P2C paired design and strict, pooled application latency accounting."""

import itertools
import math
import statistics

from scripts.performance.p2b_profile import LOADS, shard_plan

RUNNABLE = ("direct", "legacy", "credit-v1")


def balanced():
    """All six orders balance positions and adjacent pairs."""
    return list(itertools.permutations(RUNNABLE))


def matrix(capacities=None):
    """Offline design. Capacities must come from separate sustained-load evidence."""
    loads = sorted({rate for group in LOADS.values() for rate in group.values()})
    if capacities is not None:
        if set(capacities) != set(balanced()[0]) or any(
            type(v) not in (int, float) or not math.isfinite(v) or v <= 0 for v in capacities.values()
        ):
            raise ValueError("all three measured capacities required")
    for percent in [25, 50, 75, 90, 95] if capacities else [None]:
        for rate in [None] if capacities else loads:
            for block, order in enumerate(balanced(), 1):
                for arm in order:
                    yield dict(
                        arm=arm, block=block, percent=percent, offered_rate=rate if percent is None else capacities[arm] * percent / 100
                    )


def validate_cell(mode, rate, seconds):
    if (
        mode not in RUNNABLE
        or type(rate) not in (int, float)
        or not math.isfinite(rate)
        or not 1 <= rate <= 1_000_000
        or type(seconds) is not int
        or not 1 <= seconds <= 180
    ):
        raise ValueError("invalid or unavailable P2C cell")
    return [round(rate * seconds)] if mode == "direct" else shard_plan(rate, seconds)


def summarize(mode, shards, counts):
    if mode not in RUNNABLE or not counts or len(shards) != len(counts):
        raise ValueError("missing shard or unsupported arm")
    scheduled, actual = [], []
    elapsed = 0
    for rows, count in zip(shards, counts, strict=True):
        if type(count) is not int or count <= 0 or len(rows) != count:
            raise ValueError("sample loss")
        previous = -1
        for i, row in enumerate(rows):
            if (
                row.get("success") is not True
                or type(row.get("sample_id")) is not int
                or row["sample_id"] != i
                or row.get("bytes_received") != 1024
                or row.get("bytes_transmitted") != 1024
                or row.get("mode", "legacy" if mode == "legacy" else "direct") != mode
            ):
                raise ValueError("wrong arm, ID, status or payload")
            fields = ["scheduled_ns", "started_ns", "completed_ns", "request_latency_ns"]
            if mode == "credit-v1":
                fields += ["credit_admission_ns", "service_latency_ns", "release_ns", "refill_ns"]
            if any(type(row.get(k)) is not int or row[k] < 0 for k in fields):
                raise ValueError("missing or invalid timing")
            start = row["started_ns"]
            end = row["scheduled_ns"] + row["request_latency_ns"]
            if not (previous <= start and row["scheduled_ns"] <= start < end <= row["completed_ns"]):
                raise ValueError("invalid serial lifecycle")
            if mode == "credit-v1" and (
                end != row["completed_ns"] or end - start != row["credit_admission_ns"] + row["service_latency_ns"]
            ):
                raise ValueError("inconsistent credit timing")
            previous = row["completed_ns"]
            scheduled.append(row["request_latency_ns"])
            actual.append(end - start)
        elapsed += max(row["completed_ns"] for row in rows)
    result = dict(
        completed=len(scheduled),
        duration_ns=elapsed,
        throughput=len(scheduled) * 1e9 / elapsed,
        mean_ns=statistics.fmean(scheduled),
        max_ns=max(scheduled),
    )
    for prefix, values in [("", scheduled), ("start_to_response_", actual)]:
        values.sort()
        for label, permille in (("p50", 500), ("p95", 950), ("p99", 990), ("p999", 999)):
            result[f"{prefix}{label}_ns"] = values[(len(values) * permille - 1) // 1000]
    return result
