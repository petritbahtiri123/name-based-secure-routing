# SPHERE 22K repeatability check

The three repeats did not meet the three-of-three latency gate. Keep this
candidate separate from `codex/nbsr-v3-wp0-wp1`.

| Trial | Completed | Missed | Sampled P99 (µs) | ≥400 µs, all requests | Whole-run P99 <400 µs | 10 ms bins with slow requests |
| --- | ---: | ---: | ---: | ---: | --- | ---: |
| 193 | 440,000 | 0 | 401.316 | 4,297 | Yes | 822 |
| 194 | 440,000 | 0 | 391.788 | 4,056 | Yes | 740 |
| 195 | 440,000 | 0 | 399.357 | 4,281 | Yes | 868 |
| 196 | 440,000 | 0 | 396.616 | 5,004 | No | 1,005 |
| 197 | 440,000 | 0 | 398.086 | 5,236 | No | 923 |
| 198 | 440,000 | 0 | 390.779 | 4,528 | No | 882 |

## Interpretation

Each trial used two SPHERE VMs, 12 streams, one outstanding request per stream,
one runtime worker, 1,024-byte payloads, 3 s of warmup and 20 measured seconds
at 22,000 requests/s. The profile uses adaptive QUIC receive width 4/12/32
and a two-segment send cap. Trials 193–195 are the original series. Trials
196–198 used the same build manifest and freshly rebuilt client and server.
Both executable hashes matched the originals. The direct-peer control in the
archive was unchanged. Each new trial used its own controller and admission,
128 paired clock observations, verified paired results and cleanup of both VMs.
Temporary IRQ affinity was checked after automatic restoration on each VM.

The delivery PASS, paired validation and both cleanups are required separately.
For 440,000 completions, nearest-rank P99 is below 400 µs only when at least
435,600 requests took less than 400 µs. The CSVs retain every 10 ms bin.
Five phase counts in the source slow-request record must agree
with the total across 2,000 bins. These data bound P99 without locating the
exact percentile. Sampled P99 is the median steady-second P99 at stride 64.

Trials 196 and 197 have 4,527 and 4,755 slow requests respectively outside
their 20 highest-count bins alone. Concentration in a few spikes cannot explain
those misses. No observations were excluded from the gate. Identical binaries
limit attribution to branch edits. These runs do not identify a root cause,
validate unrelated branch features or establish sustained capacity.

## Offline reproduction

Base commit `a4ceb6310dea4e161abf448a90d40a00e8e9f555`. From the repository
root, with Git and Python available, use fresh paths outside the checkout.

```powershell
python -B benchmarks/connected22k/test_connected22k.py
python -B benchmarks/connected22k/materialize.py source ../fresh-22k-source
python -B benchmarks/connected22k/materialize.py destination ../fresh-22k-destination
```

The inventory selects exact blobs from the branch transport, the connected16k
native snapshot and additions here. Each row records the path, origin, input
SHA-256, client and server output SHA-256, and optional line-ending runs.
Both roles use client.patch, then only the destination uses server.patch.
The reconstruction checks the 206 files for each role before writing the
input manifest. Discard partial output from failed runs. Use a fresh path
for the next attempt.

The default output uses documentation addresses. For private reproduction
`--profile` accepts a local JSON file with client and server IPv4 strings and
the test_port integer. Only the previously measured file digests are accepted.
Keep the profile outside the checkout. The historical build record in
[evidence/rebuild.json](evidence/rebuild.json) includes the offline image,
commands, filter, runner digests and build results. The input manifest digest
uses the original Windows JSON line endings. The CSV and JSON summaries are
derived evidence. The signed live package, controller, site data and raw
archives stay local. No command here launches a trial or grants authority.
