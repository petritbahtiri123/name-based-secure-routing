# Connected 28K offline evidence

Run `python -B benchmarks/connected28k/test_connected28k.py` from the repository
root. Preserve the historical 16K and 22K inputs and production sources. Only
reconstruct in a fresh external directory. Keep site bindings, private VM data,
live controllers, binaries and keys out of the snapshot. Preserve failed trials
and evaluate delivery, latency and cleanup independently.
