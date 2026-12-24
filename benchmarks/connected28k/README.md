# SPHERE 28K repeatability check

Trials 239–241 used the same two native binaries, 12 streams, 28,000 requests/s,
20 seconds, 125 µs spin and a CPU quota of 100,000 µs per 100,000 µs on each VM.
Each trial had a fresh single-use authorization and 128 paired clock checks.
Both VMs passed cleanup and IRQ restoration after each trial.

| Trial | Completed | Unissued | Sampled P50 / P95 / P99 (µs) | At least 400 µs | Whole-run P99 <400 µs |
| --- | ---: | ---: | ---: | ---: | --- |
| 239 | 560,000 | 0 | 270.738 / 350.106 / 391.027 | 4,925 | Yes |
| 240 | 560,000 | 0 | 272.346 / 342.605 / 384.604 | 4,656 | Yes |
| 241 | 560,000 | 0 | 268.838 / 341.867 / 386.717 | 4,825 | Yes |

Each 10 ms interval contained 280 completions. Of 1,680,000 completions,
14,406 reached 400 µs. Each run independently met the nearest-rank P99
target. The full population supports the threshold comparison only.
Sampled P99 was below 400 µs in 44 of 60 individual seconds.
No aligned 10 ms interval showed both workers waiting at least 1 ms.
Time alignment is approximate. No measured quota throttling, QUIC path
losses, congestion events, errors or timeouts were reported.

Attempt 238 with the earlier monitor missed 59 requests and failed validation.
For 239 the client monitor retained CPU 1 across adjacent waits, the server
read task counters directly and both external observers recorded worker waits.
The server startup limit remained 300 ms. Both guests kept three fresh checks
per cycle. The original schedule placed 21 full client checks inside trial 240
and 20 in the other two. All measured cycles are included.
These short tests cannot establish sustained capacity or isolate a causal effect.

## Offline source review

This directory holds the public native source changes and derived evidence.
The live controller, site configuration, credentials, VM archives and binaries
remain private. The historical binary hashes identify the measured workloads.
The reconstructed inputs use documentation addresses. Source reconstruction
does not compile the binaries or authorize a live run.

From the repository root with Python and Git available, use fresh output
directories outside the checkout.

```powershell
python -B benchmarks/connected28k/test_connected28k.py
python -B benchmarks/connected28k/materialize.py source ../review-28k-client
python -B benchmarks/connected28k/materialize.py destination ../review-28k-server
```

The materializer uses the existing connected22k source inventory with server
peak tracing for the destination. It validates each of 206 files per role.
For a source scanner, review the reconstructed Rust inputs under each output's
`b` directory. A repository scan may skip patch files. Evidence checks verify
the published aggregates and consistency of the retained delivery and cleanup
records. They cannot independently replay the private VM observations.

The separate [30-minute stability series](../stability28/README.md) includes
the continuous profile, native source changes and all ten comparison trials.
