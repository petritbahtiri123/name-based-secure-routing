# Stream credit v1 benchmark

The default NBSR path remains legacy. Explicit credit-v1 uses the existing
nbsr-stream-credit-1 profile on both peers before channel activation. Credits
replace the serialized per-stream STREAM_OPEN control exchange. A new stream
still requires its own ACCEPT and a live application permit before payload.
The benchmark uses one outstanding transaction, checks the echoed 1024 bytes,
releases the stream and checks the replay count. At the low watermark it
performs an epoch-bound refill. Rejection, mismatched profile, refill failure
or the five-second operation deadline stops the shard. There is no retry or
fallback. To revert, select legacy on a fresh session.

This is a benchmark-harness experiment on loopback only. It changes neither
the transport adapter nor the frozen protocol or source registries. Local
profile selection does not establish production feature negotiation.

## Local check on the publication branch

Two paired Windows release runs with reversed order, 4000 scheduled requests/s,
two seconds per cell, one authorized channel, fresh temporary test PKI, IPv4
loopback and no injected loss. Both modes completed 16000 transactions each.
These are medians across the two runs per mode.

| Metric | Legacy | credit-v1 |
|---|---:|---:|
| Completed requests/s | 3506.38 | 3997.08 |
| Mean scheduled latency, ms | 176.716 | 1.090 |
| Scheduled p99, ms | 283.047 | 6.806 |
| Start-to-response p99, ms | 0.476 | 0.363 |

Scheduled time includes waiting to start. Most of the observed improvement
came from avoiding a backlog. Throughput counts completions through the last
response. These short checks do not establish capacity, WAN performance or
production readiness. The earlier four-arm study and later loss experiments
used different binaries. Their results are excluded here.

[Per-cell metrics and hashes](../../evidence/performance/stream-establishment-profile-p2c/credit-v1-branch-summary.json)
include the initial 16-request controls and 97-request refill check.
The base plus the listed dirty build inputs identifies the local source.
Raw logs, absolute paths, credentials and binaries stay local.

## Reproduction and verification

Run from the repository root using the existing cache and resource guards.
The offline command python -m scripts.run_p2c_profile prints a three-arm
design with all six orderings. The optional matrix(capacities) helper requires
independent sustained measurements for all arms.

With loopback and temporary PKI authorization on Windows, build the peers with
the command below under the repository supervisor. Run each cell with a fresh
output directory. Replace BINS with the absolute release directory and OUT
with a new directory. Use legacy or direct in place of credit-v1 for controls.

```powershell
cargo build --release --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --features benchmark-harness --jobs 2 --bin perf_rust_source --bin wp8_interop_server --bin perf_direct_peer
python -B -m scripts.run_p2c_profile --mode credit-v1 --rate 4000 --seconds 2 --binary-dir BINS --output OUT
```

The runner bounds cells to 30 seconds of offered traffic and 150000 requests,
with at most 8000 requests per NBSR shard. It records binary hashes and cannot
attest to an external build. Check cleanup.json and checksums.json in each cell.

Local selection and execution checks passed for the 20 Python tests in
tests/performance/test_p2c_profile.py, the two peer mode tests, the 15 Rust
stream_credit_integration tests and six stream_credit_vectors tests. These
include the in-memory revocation barrier, 97-operation refill case and bounded
preface mutations. CI selects the Python tests under python-core and Rust
tests under rust-transport and rust-p2c. The local checks do not establish
hosted CI status.
