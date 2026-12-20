# One credited-admission cleanup guard lifetime

Reviewed base: `61613a86004496108c45ed931aec37d31a5a869e`. Item 5 stays open.
Status: **unverified model draft**. No runtime ownership or cancellation proof.

## Source and exact boundary

`crates/nbsr-transport/src/quinn_adapter.rs::CreditedAdmissionCleanup` stores
one session, channel ID, stream ID and `armed` boolean. `new` sets `armed=true`,
`disarm` sets it false, and `Drop` calls `release_credited_stream_terminal`
only when armed. It does not itself confirm a successful removal.

Two reviewed production call sites:
- `open_credited_session_stream`: allocation and tracking occur in the session
  update; the guard is constructed before encoding and the exchange await.
  Errors after construction drop it armed. After response/permit checks,
  `disarm` precedes `Ok(stream)` without an intervening await.
- `accept_credited_session_stream_guarded`: authorization/tracking precede guard
  construction; the guard spans the credited-accept write await. Failure drops
  it armed; success disarms before return.

The handwritten model records `(alive, armed, attempts)`. `alive` is a ghost
lifetime marker, not a Rust field. Its invariant is attempts <= 1 and an alive
guard has made zero attempts. The three obligations establish the initial state,
disarming suppresses an attempt, and consuming a guard preserves the bound;
a second modeled consumption is inert. An attempt is NOT successful cleanup.

The negative adds `alive && armed ==> attempts_after_drop == 0` with the same
premises/body/positive contracts. Fresh `(true,true,0)` falsifies it. CI must
reject it at a postcondition; parser/type failure is insufficient.

## Assumptions and remaining refinement

One non-duplicated guard identity, ordinary Rust destruction/move semantics,
serialized model steps and at most one destructor invocation are correspondence
premises, not conclusions about the async runtime. A second modeled drop is a
consumed-token operation, not a claim Rust executes Drop twice. Explicit public
construction can create other guard values: the theorem is per guard only.
Panics/abort, future destruction order, session mutex semantics, aliasing,
multiple guards for one stream, and the terminal-release implementation remain
unproved. There is no proven handoff of session-registry cleanup ownership to
`ApplicationStream`: its Drop records diagnostics, so such a claim would need
additional caller/lifecycle refinement. Credit, replay history and registry
removal are intentionally absent from this model.

This differs from item 21's serialized cleanup-result fixture, which preserves
a first stored callback result. No callback-result proof is duplicated here.

Existing real tests in `src/session_tests.rs` remain unchanged:
`dropping_destination_admission_before_accept_releases_live_but_retains_credit_and_p1f`
and `aborting_destination_future_blocked_before_accept_releases_committed_live_entry`.
They exercise QUIC connection fixtures and were not executed or newly scheduled
by this patch. The model-only workflow does not imply those tests ran.

## Execution

```
python3 -B tests/ci/test_formal_admission_guard.py
python3 -B scripts/ci/formal_admission_guard.py positive.rs
python3 -B scripts/ci/formal_admission_guard.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
```

The renderer pins the normalized source; this detects drift, not refinement.
Local harness checks run. New Verus positives/negatives and Rust fixtures are
**NOT RUN**, because Rust/Verus toolchains are absent. Three positive obligations
are a proposed CI expectation, not observed evidence. Exact logs/hashes accompany
the patch; no item is closed.
