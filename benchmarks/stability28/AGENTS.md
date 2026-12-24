# Continuous 28K offline evidence

From the repository root use
`python -B -m pytest -q -p no:cacheprovider benchmarks/stability28`.
For historical compatibility use
`python -B benchmarks/connected28k/test_connected28k.py`.
See README.md for reconstruction in a fresh external directory.

Keep the historical 20-second source inventory immutable. Preserve the full
trial order, rejected runs, separate delivery and latency gates and cleanup
evidence. Keep live controllers, private host configuration, credentials,
authorization artifacts and binaries outside this tree. Do not promote
synthetic signatures, a reconstructed tree or a Lab panel to live authority.
