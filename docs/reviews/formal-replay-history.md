# Stream-ID history: abstract finite-set contract

Reviewed base: `fa65cfb38a0775909fb06180439c74d91c37710e`, draft PR #6.
Source: `crates/nbsr-transport/src/channel_streams.rs`, LF-normalized SHA-256
`f7880a27e6ddfc58d2d1e5be464bba19a0a34362654ecf1089ace166872c5311`.
The generator rejects any source drift. This pin identifies reviewed source;
it is not a compiler, extraction proof, or HashSet refinement theorem.

## Model and mathematical argument

`scripts/ci/replay_history_model.rs` uses finite `Set<u64>` values H (history)
and A (live IDs across channels), plus a fixed positive u32 limit L. IDs are
opaque equality keys; no cryptographic or numeric ID property is considered.
Invariant: `0 < L`, `|H| <= L`, and `A ⊆ H`. The finite-set library supplies
membership, extensional equality and insertion cardinality laws.

The initial sets are empty. A fresh commit requires `id ∉ H` and `|H| < L`;
its result is `(H ∪ {id}, A ∪ {id})`. Therefore old H is included, the ID is
present, `|H'| = |H| + 1 <= L`, and A' remains included in H'. Rejection
(duplicate, full history, or another failed check) returns exactly `(H,A)`.
Induction over these model transitions gives monotonic history and the bound.

Release removes an ID only from A. Revocation removes a chosen set from A;
choosing all of A models global live cleanup. Both retain H exactly and
preserve inclusion. Absent and repeated release are idempotent in the model;
the runtime may return an error instead. Retained IDs remain ineligible for
another fresh commit. This proves no channel-selection, byte accounting,
authorization, error precedence, or diagnostics property.

Six proof functions preserve their explicit pre/postconditions. The negative
input adds the false postcondition `|H'| == |H|` to fresh commit, leaving its
preconditions and body unchanged. A mathematical witness is empty H/A, L=1,
and any opaque ID. This is a false-contract control, not a traffic test.
Positive verification must pass first; the negative input must fail with
`postcondition not satisfied`, not a parsing/type error. No custom proof
escape or assumption of the result is used.

## Actual source correspondence and limits

| Actual path (same source file unless noted) | Observed history behavior | Remaining obligation |
| --- | --- | --- |
| `new`, `ReplayHistoryLimit::try_from` | Empty history; zero/out-of-u32 limits rejected. | Allocation and platform representation are not modeled. |
| `prepare_open`, `prepare_credited`, `preflight_credited_refill` | Immutable receiver; duplicate/cap checks; no insertion. Other checks can reject. | Exact guards, error precedence and authority are outside the model. |
| `commit_open` | Sole production insertion into `used_stream_ids`; no repeated cap check. | Fresh prepare and immediate serialized commit must be established for every caller. |
| `commit_credited_open` | Sets epoch then delegates to `commit_open`. | Credit/refill transaction and failure composition remain open. |
| `release_stream` | Removes a live entry; never removes history, including before a later byte-subtraction error. | Model live removal abstracts errors; byte-sum and cleanup correctness are separate. |
| `release_bytes`, `reserve_bytes`, `commit_transition` | No history mutation. | Their own functional contracts are separate. |
| `revoke_channel`, `revoke_all` | Remove live channel state; retain history. | Correct channel selection, asynchronous ownership and revocation policy are not proved. |
| `Drop` | Object and its history cease to exist. | No persistence/reconnect/restart claim. |

History is shared across channels of **one ChannelStreams object**, not across
fresh objects, processes, restarts, or reconnects. The limit is fixed during
that object's lifetime. The model combines preflight and commit into one step;
it does NOT add a runtime recheck or prove arbitrary retained prepared values,
interleavings, cancellation or reentrancy safe. These remain explicit refinement
obligations rather than presumed consequences of `&mut self`.

Reviewed caller anchors in `crates/nbsr-transport/src/session.rs`:
`authorize_stream_open` (prepare, audit, stream commit, source-control commit),
`authorize_credited_stream` (credit prepare/consume and stream commit),
`allocate_credited_stream` (prepare/allocation and stream commit), and
`prepare_credited_stream_open`. Revocation call sites include session expiry,
`revoke_channel`, drain/tick paths and channel removal. This inventory does not
verify transaction composition: e.g. failure after stream commit does not mean
all session state was unchanged. The model rejection claim concerns its own
pre-commit transition only. An unaudited caller/interleaving is not proved.

## Execution and reused tests

The existing reporting-only `formal-grant-time.yml` Rust job generates both
inputs with `formal_replay_history.py`, then uses the already pinned Verus.
Local generator/selection check: `python3 -B tests/ci/test_formal_replay_history.py`.
Generation and verifier entry points:

```sh
python3 -B scripts/ci/formal_replay_history.py /tmp/history.rs
python3 -B scripts/ci/formal_replay_history.py /tmp/history-wrong.rs --negative-control
verus --crate-type=lib /tmp/history.rs
verus --crate-type=lib /tmp/history-wrong.rs
```

Reuse these existing unit tests in `channel_streams.rs`; no runtime file changed:
`exact_replay_history_boundary_is_fail_closed_without_mutation`,
`duplicate_stream_ids_fail_across_channels_and_after_release`,
`rejected_and_uncommitted_opens_do_not_consume_shared_session_capacity`.
The third covers revocation without refunding history. Credited neighbors are
`credited_prepare_is_atomic_with_replay_capacity_and_creates_an_open_gate` and
`credited_capacity_and_sibling_isolation_match_legacy_streams`.
With the existing verified Cargo cache, run each exact test via
`cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --lib --jobs 2 channel_streams::tests::<name> -- --exact`.
No network test, soak or benchmark is needed for this change.

Local status: new Verus positive and negative inputs are **not run**: this cloud
has no Verus, rustc, rustup or Cargo. The real Rust tests are also **not run**.
Python checks exercise generation and CI selection, not formal validity. The
new set model is an unverified proof draft until both verifier outcomes are
observed. Runtime refinement remains open even after model verification.
The earlier byte-sum model is separately reported as 8 verified, 0 errors with
`sum-wrong.rs` rejected at its postcondition in run 50631979451; GitHub reports
that Formal Grant Time run successful. It is not a proof of all runtime code.
