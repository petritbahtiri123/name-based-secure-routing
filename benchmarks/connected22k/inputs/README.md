# Retained historical input

`channel_streams.rs` is a byte-for-byte copy of
`crates/nbsr-transport/src/channel_streams.rs` at baseline
`252e7b07c6c970e4395e8bf3c8dc512e6c52fca2`.

Git blob: `d5b45a80b3f389e26d660342c6e19c0ae82e1e95`.
SHA-256: `fb90286068e4ddde905aeb6494d239d51f91857a6916b8a6663470585d00584b`.

These bytes match the existing connected22k inventory input and both role output
hashes. They are retained input data, not an alternate runtime implementation.
The materializer uses this copy only for `application/src/channel_streams.rs`
with base `transport`, and verifies the original inventory hash before copying.
No fallback to the active checkout is allowed. `.gitattributes` disables text
conversion so Windows checkout preserves these exact bytes.

The active crate acquired 164 test-only lines after this baseline. That changed
its file hash despite unchanged runtime code, breaking historical reconstruction
for connected22k and its connected28k successor. All other inputs retain their
existing resolution and hash checks. Historical inventories, patches, profiles,
thresholds and evidence are unchanged. This does not claim that reconstructed
binaries describe the current crate or establish any new performance result.

Offline validation: `python -B benchmarks/connected22k/test_connected22k.py`,
`python -B -m unittest discover -s benchmarks/connected22k -p test_peak199.py`, and
`python -B benchmarks/connected28k/test_connected28k.py`. These reconstruct files
in fresh temporary directories; they do not build binaries or run traffic.
