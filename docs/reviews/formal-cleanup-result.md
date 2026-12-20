# Item 21: first completion outcome is retained

Base source: `1cb335110e2b75dfe45c2f2dcab3874b97e9eb08`.
This independent functional sub-contract uses the real
`connector_cleanup.rs::CleanupTicket::complete` control shape: acquire result
mutex; if an outcome exists return; otherwise store the incoming result, unlock
and notify. The source file is `cfg(test)` and explicitly synthetic: this is
not production cleanup, authenticated receipt or worker/transport proof.

The source-pinned `cleanup_result_model.rs` represents one serialized critical
section as `Option<T> -> Option<T>`, where T is an opaque exact outcome value.
No error string, identity, cryptographic primitive or outcome classification is
interpreted. Three obligations: the first callback records its value; later
callbacks preserve a recorded value; any repeated callback is idempotent after
completion. Initial state None and successful mutex serialization are premises
of the correspondence review, not theorems about mutex behavior or scheduling.

The model deliberately excludes notification delivery, poisoned-lock recovery,
wait-future cancellation, owner/attempt validation, gateway transitions, retry
identity, quota release, and eventual progress. `finish_cleanup` separately
requires the matching ticket and a successful outcome; retaining an error is
not permission to release an owner. A first-result invariant does not establish
exactly-once resource release. The complete item 21 remains open.

Negative control adds `result == Some(incoming)` unconditionally to the second
proof, preserving every positive postcondition and its body. An already stored
opaque value A followed by distinct B refutes it. The CI job must first accept
all three obligations, then reject that postcondition; parser/type failure is
not acceptable evidence. No assume/admit or vacuous precondition is introduced.

Existing real regression reused without modification:
`tests/connector_registration.rs::async_cleanup_wait_is_notified_and_duplicate_result_is_ignored`.
It completes with Ok, attempts a duplicate Err, observes Ok, checks retained
ownership before finish, then rejects double finish. The neighboring
`async_cleanup_failure_retry_and_stale_generation_cannot_release_successor`
remains a separate ownership/attempt regression, not covered by this model.

```sh
python3 -B tests/ci/test_formal_cleanup_result.py
python3 -B scripts/ci/formal_cleanup_result.py /tmp/cleanup.rs
python3 -B scripts/ci/formal_cleanup_result.py /tmp/cleanup-wrong.rs --negative-control
verus --crate-type=lib /tmp/cleanup.rs
verus --crate-type=lib /tmp/cleanup-wrong.rs
```

With the authorized pre-existing Rust cache the exact regression command is
`cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --test connector_registration --jobs 2 async_cleanup_wait_is_notified_and_duplicate_result_is_ignored -- --exact`.
This is an in-process fixture, not a live network trial.

Local generator tests run. New Verus positive/negative and real Rust regression
are NOT RUN: Verus/rustc/rustup/Cargo are absent. There is no verifier exit code
or verified-function result for this patch. The independent proposed CI retains
the existing pinned verifier/toolchain and negative-diagnostic requirement.
Apply after the clock patch only because both update the status inventory;
the mathematical obligations themselves are independent. No runtime changes,
new credentials, push/merge, benchmark, deployment or production claim.
