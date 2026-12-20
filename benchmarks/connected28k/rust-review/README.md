# 28K Rust source review

This branch exposes the two measured roles for offline source analysis.
The base is commit 252e7b07c6c970e4395e8bf3c8dc512e6c52fca2.
Each directory contains 184 Rust files and the corresponding Quinn license
texts. Documentation addresses replace deployment addresses exactly as in
the parent materializer. No build manifests or runtime configuration are
activated here. The full 206-file input per role is reproducible using
the parent directory's offline commands. Tests compare these snapshots
byte for byte with the reconstructed inputs.

Scan both source and destination, including their separate Quinn modules.
Keep this review branch separate from development and deployment.
