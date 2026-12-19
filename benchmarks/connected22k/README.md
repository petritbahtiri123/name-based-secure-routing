# SPHERE 22K repeatability check

Trials 199–201 met the whole-run latency and delivery target three times
in succession on the same two SPHERE VMs. All three used identical binaries,
a fresh single-use authorization, 128 paired clock checks and verified cleanup
of both VMs. Temporary IRQ affinity was restored and checked after each trial.

## Server peak instrumentation, trials 199–201

| Trial | Completed | Missed | Sampled P50 (µs) | Sampled P95 (µs) | Sampled P99 (µs) | ≥400 µs, all requests | Whole-run P99 <400 µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 199 | 440,000 | 0 | 261.358 | 335.419 | 382.777 | 3,035 | Yes |
| 200 | 440,000 | 0 | 273.478 | 344.427 | 390.807 | 4,088 | Yes |
| 201 | 440,000 | 0 | 268.827 | 343.367 | 394.515 | 4,306 | Yes |

The client, workload and security controls were unchanged. The only native
change from 198 was server instrumentation and its regression. The server
[build record](evidence/peak-build199.json) and per-trial CSV and JSON files
retain the classifications separately from delivery PASS. The trial JSON
groups are [10 ms bins, requests, slow requests]. The suffix is the offset
in bins used to check sensitivity to alignment. These observations do not
show that the instrumentation caused a speedup. Run the offline checks from
this directory with `python -B -m unittest test_connected22k test_peak199`.

Across the three trials, 11,429 of 1,320,000 requests reached 400 µs.
Trial 201 had the narrowest margin, 94 requests below the 4,400 limit.
All 60 measured seconds contributed to these counts. Each trial passed
individually. No QUIC path loss or congestion events were reported.

### Where slow requests clustered

Outside either monitor's possible overlap, with less than 100 µs of observed
CPU wait for each worker, the table groups client requests by the dominant
component of the aligned server peak. The 120 µs split predates this series.

| Server peak | 10 ms bins | Slow / completed | Slow rate |
| --- | ---: | ---: | ---: |
| Below 120 µs | 3,547 | 3,873 / 780,340 | 0.496% |
| ≥120 µs, write to send | 944 | 2,193 / 207,680 | 1.056% |
| ≥120 µs, receive to wake | 509 | 1,355 / 111,980 | 1.210% |
| ≥120 µs, wake to read | 60 | 154 / 13,200 | 1.167% |
| ≥120 µs, ambiguous | 165 | 331 / 36,300 | 0.912% |

Write-to-send dominated the most high-peak bins. Receive-to-wake had
the highest slow rate. Moving the server observations one bin earlier or
later reduces those rates to 0.655–0.735% and 0.777–0.784%, respectively.
The association is time-local. Different requests can account for a server
peak and a slow client result in the same interval. No bins were excluded
from the whole-run latency gate.

## Original series and first repeats

The first three repeats, 196–198, missed the latency gate. All original
measurements are retained below.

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

## Server timing analysis for trials 193–198

[Aggregated observations](evidence/server-peaks193-198.json) use the original
120 µs server threshold and the existing clock brackets for both VMs. Exclude
bins that can overlap either periodic monitor. For the low-wait subset also
require both worker scheduler deltas to be observed and below 100 µs.
The comparison unit is a 10 ms bin. Slow counts refer to the client threshold
of 400 µs. Server peak is the maximum local sum of receive-to-wake,
wake-to-read and write-to-send spans. No one-way latency is inferred.

| Series | All slow | Outside checks | Outside with low waits | Slow rate with server peak ≥120 µs | Slow rate below 120 µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 193–195 | 12,634 | 8,966 | 8,412 | 3,001 / 230,340 (1.303%) | 5,411 / 928,180 (0.583%) |
| 196–198 | 14,768 | 10,913 | 10,401 | 5,236 / 379,720 (1.379%) | 5,165 / 780,340 (0.662%) |

Of the 2,134 additional slow requests, 1,947 were outside the checks.
At low waits in 196–198 the ratio was 2.08 in aligned bins. Moving the
server series one bin earlier or later gave 1.05 and 1.04. This association
does not identify the cause. Only eight slow requests appeared in the
1,290 paired markers across six trials. The old traces cannot assign the
dominant phase of every server peak.

### Optional diagnostic build

From the repository root, use a new directory outside the checkout.

```powershell
python -B benchmarks/connected22k/materialize.py destination ../fresh-peak-server --trace-peaks
```

The server stores two extra durations when a peak increases and keeps the
first observation on a tie. After traffic, it writes NBSR_PEAK199 with two
base64url characters per bin, up to 3,200 bins. Each character encodes the
floor of 63 times the share of the peak spent in write-to-send and
receive-to-wake, respectively. The third share follows from the remainder.
The decoder in peak199.py checks the corresponding server intervals and
reports a dominant phase only when its lower bound exceeds both other upper
bounds. A double underscore marks no positive peak. Partially observed bins
are flagged. These counters describe one local peak per bin and cannot match
individual client requests. See the measured series above.
