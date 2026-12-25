# 28K continuous benchmark on SPHERE

On 24 December 2026 the last **three consecutive 30-minute trials** completed
151,200,000 requests with zero unissued requests, errors or timeouts. All 90
minutes met the full-population P99 threshold. Five of the ten trials with this
configuration passed all gates. The other five missed 759 offers in 35 windows.
The three successes establish repeatability over those runs. The series still
shows intermittent stalls and does not establish uninterrupted two-hour capacity.

## 25 December 2026 repeat pair

Two additional 30-minute runs with the same signed route revision (v13)
passed all 60 minute checks. Each minute completed 1,680,000 requests with
zero unissued requests, errors or timeouts. At most 16,800 responses per
minute could take 400 µs or longer. The counts cover every completion.

| Trial | Completed | ≥400 µs | Worst minute ≥400 µs | Maximum grant age |
| --- | ---: | ---: | ---: | ---: |
| 122fcc96c33571da | 50,400,000 | 247,224 | 9,667 (minute 9) | 123.201 ms |
| 39b02bf47b046c4b | 50,400,000 | 247,144 | 9,400 (minute 15) | 129.598 ms |

The [pair record](evidence/repeats-v13.json) and [minute counts](evidence/repeats-v13.csv)
use the same Q10 release, Rust binaries and workload as the original series.
Each run used a fresh 128-pair preflight and 90 grants. Both guests covered
all 89 renewal windows and passed cleanup after each run. The offline test
checks the published counts and consistency of the recorded supervision
results. Live receipts remain private.

The pair covers all v13 attempts in this comparison. An earlier run on v11
stopped at the clock guard in minute 20 and a v12 run passed. Neither counts
toward this pair. The two runs had separate starts and cleanups. A third
consecutive pass on this profile and continuous two-hour stability remain
unverified.

## Original 24 December comparison

This is the complete sequence after the last route change (v10), in launch
order. Each trial offered 50,400,000 requests and passed the latency test in
all 30 minutes. Every row includes the full measurement period. The slow count
includes responses at exactly 400 µs. All ten runs had zero errors and timeouts.

| Trial | Completed | Unissued | ≥400 µs | Outcome |
| --- | ---: | ---: | ---: | --- |
| 3e6057e30dda6c64 | 50,399,992 | 8 | 290,035 | NO-GO |
| 36f5f999f2c91da3 | 50,400,000 | 0 | 297,794 | PASS |
| 7c215a3e12052a0a | 50,399,998 | 2 | 263,490 | NO-GO |
| 5230193017831950 | 50,399,402 | 598 | 275,290 | NO-GO |
| a92c9ff1a1cd273e | 50,399,853 | 147 | 266,019 | NO-GO |
| f07f9771f80e701a | 50,400,000 | 0 | 253,753 | PASS |
| 7cc5227f785ffb71 | 50,399,996 | 4 | 252,692 | NO-GO |
| 31a249db046046f2 | 50,400,000 | 0 | 273,664 | PASS |
| c8d1364b05fc4a56 | 50,400,000 | 0 | 258,218 | PASS |
| 3e3b29a4463dd4a3 | 50,400,000 | 0 | 239,756 | PASS |

[Minute counters](evidence/minutes.csv) contain all 300 minutes.
[Series metadata](evidence/series.json) binds the measured binaries, controller
hashes, clock counts, placement coverage, closure results and per-trial record
digests. The original records were checked locally before export. These derived
files support independent accounting checks. They cannot replay private guest
observations or establish fresh authorization.

For each 10 ms interval the client reserves up to 280 offers partitioned over
12 streams. Unused reservations expire. Late responses remain attributed to
their original interval. A full minute must have 1,680,000 completions with
zero unissued, errors and timeouts. Nearest-rank P99 is strictly below 400 µs
when at most 16,800 of those completions took 400 µs or longer. The last
three trials had 771,638 such responses in total (0.5103%). Their worst
minute had 11,549 (0.6874%). These counts cannot recover an exact percentile.

## Measured implementation

- The Q9 client and Q10 server use 28,000 requests/s, 1,024-byte payloads,
  12 streams, depth one, one worker and 125 µs spin. The three-second warmup
  is excluded. Each trial keeps the same two Rust processes and one QUIC
  connection throughout 1,800 seconds. Each service retains a CPU ceiling
  of 100,000 µs per 100,000 µs and a 512 MiB memory limit.
- Nine 200-second channels use eight admitted successors. The workload keeps
  12 active lanes. Successor prefaces and first payloads have separate receive
  timestamps. Stream offsets and sequence checks survive rotation. The client
  bounds receive work before yielding. The patches retain Quinn instrumentation,
  scheduler wait samples, ownership counters and the lease checks in Rust.
- The experimental XDC profile checks 128 fresh paired clock rounds before
  release, then samples both guests throughout the run. Each of 90 grants
  is tied to the attempt and session. A heartbeat cannot renew an expired
  lease. Clock deviation must stay below 50 ms and the installation bound
  remains 250 ms. The measured profile uses active supervision. It does not
  establish a hypervisor guarantee during a simultaneous guest clock freeze.
- The guest controller staggers ordinary resource checks without postponing
  the watch deadline. Short manager windows on CPU 1 separate renewals from
  worker activity. Timer jobs use temporary placement. During final server
  drain the refresh interval drops from 500 to 125 ms after 1,800.650 s.
  The manager connection must confirm closure within 2 ms inside the existing
  snapshot budget. Private checks verified service and TLS closure, IRQ,
  PID 1, timer placement and original CPU masks after each trial.
- The first failure coincided with a firmware refresh and client worker waits.
  In trial 5230193017831950 the 5,238 µs client peak coincided with at most
  148 µs in the projected server processing windows. Different requests can
  set those maxima. The observations do not isolate network, kernel or host
  scheduling time or prove a single cause for the misses.

## Offline review

Run from the repository root with provisioned Python, Git, cryptography and
pytest. Choose fresh output directories outside the checkout.

```powershell
python -B -m pytest -q -p no:cacheprovider benchmarks/stability28
python -B benchmarks/stability28/restore.py source ../review-30m-client
python -B benchmarks/stability28/restore.py destination ../review-30m-server
```

The [20-second baseline](../connected28k/README.md) remains separate.
The loader verifies the historical 206 files, omits unused Quinn examples
and their original manifest, applies a role-specific patch and verifies all
199 files under each output's `b` directory. Scan those trees to include
the complete Rust sources. Patched files use LF and documentation addresses.
Binary hashes identify the private measured builds. Offline reconstruction
does not compile them or authorize deployment.

The measured sources derive from the local security changes at
`19b36977c4aa9cf0283035d2016fb20cdeb836da` and the local authority record at
`c515de6e3f936b22504aad3738eb44885228f9ab`. The patches preserve the benchmark
versions of audit reservation, replay limits and peer checks. This archive
does not change the production crate, approved protocol registries or CI
authority. The nine embedded channel fixtures were reproduced with deterministic
development test material. They carry no site access.

`supervisor_renew.py` preserves the rotating channel checks. `supervisor.py`
retains the earlier synthetic comparison for the frame tests. The offline
timing and placement functions use injected data. `lab28.py` renders a
source-only Performance Lab preview. The diagnostic readers require separate
retained telemetry and can refuse truncated samples. No raw VM logs, site
bindings, private keys, live controllers, binaries or publication rights are
included here.
