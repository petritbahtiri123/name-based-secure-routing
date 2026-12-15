#!/bin/sh
set -eu
umask 077
exec > /out/build.log 2>&1
export CARGO_INCREMENTAL=0 CARGO_HOME=/scratch/cargo CARGO_TARGET_DIR=/scratch/target
export RUSTUP_HOME=/usr/local/rustup RUSTUP_TOOLCHAIN=1.97.1-x86_64-unknown-linux-gnu HOME=/scratch/home TMPDIR=/scratch/tmp
available=$(awk '/^MemAvailable:/ {print $2 * 1024}' /proc/meminfo)
awk -v n="$available" 'BEGIN {exit !(n >= 3489660928)}'
mkdir -p /scratch/cargo/registry /scratch/home /scratch/tmp /scratch/target
ln -s /usr/local/cargo/registry/cache /scratch/cargo/registry/cache
ln -s /usr/local/cargo/registry/index /scratch/cargo/registry/index
mkdir /scratch/cargo/registry/src
parent=$$
(while :; do
 available=$(awk '/^MemAvailable:/ {print $2 * 1024}' /proc/meminfo)
 current=$(cat /sys/fs/cgroup/memory.current)
 oom=$(awk '$1 == "oom" || $1 == "oom_kill" {v+=$2} END {print v+0}' /sys/fs/cgroup/memory.events)
 logbytes=$(stat -c %s /out/build.log 2>/dev/null || printf 0)
 printf '%s %s %s %s %s\n' "$(date +%s)" "$available" "$current" "$oom" "$logbytes" >> /out/telemetry.tsv
 if ! awk -v n="$available" 'BEGIN {exit !(n >= 2147483648)}' || test "$oom" -gt 0 || test "$logbytes" -gt 6291456; then echo RESOURCE_ABORT > /out/resource-abort.txt; kill -TERM "$parent"; exit 1; fi
 sleep 2
done) &
monitor=$!
cleanup() { kill "$monitor" 2>/dev/null || true; wait "$monitor" 2>/dev/null || true; }
trap cleanup EXIT
set +e
cargo build --release --locked --offline --jobs 1 --target x86_64-unknown-linux-gnu --features benchmark-recv-trace --manifest-path /input/crates/nbsr-transport/Cargo.toml --bin perf_rust_source
code=$?
set -e
printf '%s\n' "$code" > /out/cargo-exit.txt
test "$code" -eq 0 || exit "$code"
cp /scratch/target/x86_64-unknown-linux-gnu/release/perf_rust_source /out/perf_rust_source
test "$(stat -c %s /out/perf_rust_source)" -le 16777216
grep -aqF /input/crates/nbsr-transport /out/perf_rust_source
if grep -aqF /scratch/application /out/perf_rust_source; then echo BAD_EMBEDDED_SCRATCH_PATH; exit 1; fi
sha256sum /out/perf_rust_source > /out/binary.sha256
printf 'canonical embedded fixture path verified\n' > /out/embedded-path.txt
