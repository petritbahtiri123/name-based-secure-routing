# Connected 22K benchmark snapshot

Run `python -B benchmarks/connected22k/test_connected22k.py` from the repository
root with the existing Git and Python installations. Keep this snapshot offline.
Use a fresh output path outside the checkout for each role. Preserve the
connected16k inputs and the transport sources. Never copy the benchmark patches
to the production transport or change a pinned input to make a check pass.

Keep site bindings, credentials, binaries and raw VM archives out of Git. Record
new results separately. A passing evidence test means the recorded classifications
are consistent. Evaluate delivery, whole-run latency and both VM cleanups separately.

The optional server-only peak trace has separate output pins. Preserve the
original trial inventory. Test both modes from this directory with
`python -B -m unittest test_connected22k test_peak199`. Interpret shares only
for the selected local maximum in a bin. Keep ambiguous, missing and partial
observations separate. Never use these diagnostics as admission criteria.
