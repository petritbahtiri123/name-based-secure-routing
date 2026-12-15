# Connected 16k source for trial 29

[Measured result and limits](../../evidence/performance/2026-12-15-connected16k/README.md)

This is an offline source snapshot. The published Python code uses example addresses,
nonexistent paths, synthetic identities and an unconfigured host fingerprint.
The XDC key size sentinel rejects real files. Private site inputs, approvals, key
material, SSH configuration, service receipts, live inventories, archives and
binaries stay outside Git. Historical digests and the public-key reuse denylist
remain intact. A redacted controller cannot reproduce the original signed package.

## Restore and check

Use Python 3.12 or 3.13 from the repository root. A Git checkout with the blobs
from `aff5d0534d85175359b2f2b4b89808c5e76723c4` available locally is required.
The default command verifies hashes, compiles Python in memory, checks both
native inventories and regenerates the diagnostic patch. It never runs a launcher.

```powershell
python -B benchmarks/connected16k/check_export.py
python -B benchmarks/connected16k/snapshot.py
```

For a separate source tree and focused offline tests, use a new destination.
Use the provisioned Python environment with cryptography and cbor2 5.9.0.

```powershell
$dest = Join-Path $env:TEMP ("connected16k-" + [guid]::NewGuid())
python -B benchmarks/connected16k/snapshot.py --export $dest
if ($LASTEXITCODE) { throw "Export failed" }
Push-Location $dest
try {
    python -B -c "import sys,unittest; sys.path.insert(0,'xdc-harmonized-20261212'); unittest.main(module=None)" test_finite16k_clock test_finite16k_deadline test_finite16k_guest_gate
} finally { Pop-Location }
```

The two isolated Linux cases skip on Windows. Other historical tests may depend
on private records, exact identities or Linux facilities. Never run discovery
over the exported private-workflow scripts on a live host.

## Source map after export

| Path | Purpose |
| --- | --- |
| `sphere16k_once.py`, `sphere16k_attempt.py` | Windows preflight, notification barrier and attempt accounting |
| `sphere16k_bundle.py`, `sphere16k_worker.py` | Package checks and XDC coordination |
| `xdc-harmonized-20261212/finite16k_*.py` | Signed release, 128 clock rounds, 75-second TLS supervision, admission, traffic and ownership |
| `sphere16k_post_twentyninth.py`, `sphere16k_observe.py` | Historical collection and independent guest checks |
| `scripts/`, `nbsr/` | Controller runtime and validators |
| `collector/`, `exchange/` | Alternate files that differed inside the nested collector and exchange packages |
| `external/` | Source of separately staged helpers, without deployment inputs |
| `crates/`, `vectors/` | Runtime checkout identity, separate from the release build inputs |
| `native/a/`, `native/b/` | Offline build inputs including patched Quinn, Quinn Proto and their licenses |
| `native/build_step.py`, `native/inside.py` | Historical supervised build code, requiring the original build environment |

The Git directory `files/` contains unique source blobs. The exporter reuses
identical repository blobs from the pinned commit and restores original test
filenames from `.in` files. The manifest restores the original trailing
whitespace before digest verification. It reconstructs the exact LF patch from the two
native trees. Both trees already contain their respective changes. Do not
reapply the patch. The bundle reader takes the extracted route and clock
sources directly in place of the private rehearsal file. Identity-bound
checks still require reviewed private inputs and corresponding signatures.

The manifest records the historical Linux toolchain, binary digests and Cargo
arguments. The measured pair used `perf_rust_source` with
`benchmark-recv-errors` and `wp8_interop_server` with `benchmark-harness`.
The original mount points were `/input/crates/nbsr-transport` for
`application` and `/input/crates/vendor` for `vendor`. The retained
`release-build.sh` predates these commands. Source verification does not
rebuild binaries, supply the remaining Cargo cache or qualify a live run.

## Planning higher rates

Keep the measured 16k release immutable. With the same 10 ms pacing window,
20-second measurement, eight streams, depth one and 1,024-byte payloads:

| Requests/s | Offers per window | Expected total | Evidence |
| ---: | ---: | ---: | --- |
| 16,000 | 160 | 320,000 | Controlled finite pair passed |
| 18,000 | 180 | 360,000 | Planning only |
| 20,000 | 200 | 400,000 | Planning only |

A successor needs a separately reviewed workload, capacity bounds, expected
counts, release statement, fresh run identity and authorization. Check the
rate and count bindings in `finite16k_release.py`, `finite16k_selection.py`,
`finite16k_traffic.py` and the paired validators before a live run.
Preserve the zero-miss criteria, cleanup checks and timing profile.
