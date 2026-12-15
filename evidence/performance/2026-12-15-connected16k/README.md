# Connected 16k on two SPHERE VMs, 15 December 2026

Attempt 29 passed the controlled finite pair. All 320,000 offers were issued and completed with zero misses, errors or timeouts. Bidirectional application payload throughput including drain was 262.141 Mbit/s. The medians of 19 steady-window sampled p50, p95 and p99 values were 273.218, 309.496 and 351.548 microseconds respectively. These are window statistics.

## Conditions and limits

One group, eight streams, depth one, 1,024-byte payload, one runtime worker on CPU 0. After a 3-second warmup the source offered 160 requests per 10 ms for 20 seconds, followed by 245,463 ns of drain. The experimental XDC profile used one-use Ed25519 authorization, 75-second TLS supervision and 128 paired clock samples at one-second intervals over 127 seconds both before launch and during supervision. The 250 ms bracket limit held. Observations cannot guarantee future clock drift or behavior during suspension.

The XDC had two WireGuard interfaces with the same identity and peer endpoint after reconnection. Only the interface without guest routes was disabled at runtime. The provisioning cause remains unresolved. Attempts 19 through 28 still missed offers after connectivity stabilized. See result.json for individual counts. Earlier attempts 1 through 18 were incomplete or failed, including one with clean source counts but incomplete clock verification.

The supervisor began waiting on pidfds with a 50 ms bound on attempt 24. The background systemctl status reader ran at nice +10 from attempt 26 and was pinned to CPU 1 for attempt 29. Benchmark placement and validation limits stayed fixed. One pass cannot isolate a cause or establish sustained capacity or strict 16k qualification.

## Evidence

Both paired validators accepted the result. Independent checks covered both guests' processes, units, cgroups, TLS state, jobs and mount restoration. Runtime ownership counters were all zero. After archival, process and active path absence were checked again. The source snapshot alone cannot establish cleanup.

The snapshot contains 20 progress records and one final record. The local clock origin, private launcher, raw logs and host details are excluded. The hashes in result.json identify the retained inputs and reports. A new live run requires a fresh authorized session.

To check the published source counts and latency summary, run this Python code in this directory with LF snapshot bytes and assertions enabled.

```python
from hashlib import sha256
from pathlib import Path
from statistics import median
import json

raw = Path("attempt-29.ndjson").read_bytes()
report = json.loads(Path("result.json").read_bytes())
assert sha256(raw).hexdigest() == report["sha256"]["snapshot"]
*windows, final = map(json.loads, raw.splitlines())
assert [r["window_index"] for r in windows] == list(range(1, 21))
assert final["schema"] == "nbsr-b5-grouped-final-v1"
previous = {}
for r in windows + [final]:
    assert r["evidence_valid"] and r["errors"] == r["timeouts"] == r["missed"] == 0
    assert r["offered"] == r["reserved"] + r["missed"] + r["unreserved_current"]
    assert r["completed"] <= r["issued"] <= r["reserved"]
    for key in ("offered", "reserved", "issued", "completed"):
        assert r[key] >= previous.get(key, 0)
    previous = r
assert final["offered"] == final["issued"] == final["completed"] == 320000
assert all(final[k] == v for k, v in report["counts"].items())
steady = [r for r in windows if r["phase"] == "steady"]
assert len(steady) == 19
for q, value in report["median_of_steady_window_quantiles_ns"].items():
    assert median(r[q + "_latency_ns"] for r in steady) == value
```
