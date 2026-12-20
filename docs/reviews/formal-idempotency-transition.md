# Retained idempotency record: bounded transition model

Reviewed base: `cbc68b7682c186c1c41b13f55f4c544a5fff3bf6`. Item 20 remains open.
Status: **unverified model draft**, not a proof of Go, storage or exactly-once effects.

## Source correspondence and scope

`client/nbsr-go-client/internal/authority/idempotency_store.go`:
- `FileIdempotencyStore.Begin`, existing `candidate[recordID]` branch: a different
  digest returns conflict; a terminal record returns a copy of terminal bytes;
  otherwise it returns pending. This branch never returns owner.
- `Complete`, existing record: digest mismatch, oversize or empty bytes reject;
  an already terminal record accepts equal bytes without mutation and rejects
  unequal bytes. A pending record is changed to terminal in a cloned candidate,
  and published only after `withinBounds` and `persist` succeed.

The handwritten Verus model represents one retained, valid record with a boolean
terminal state, a byte sequence, and an opaque digest-equality boolean. `fits`
represents the evaluated length bound, not a durability oracle. A pending-to-terminal
transition models only a successful publication after the real checks. Neither
persistence success nor lock correctness is proved or assumed as a theorem.
The renderer pins the whole LF-normalized source; this detects drift, but does
not mechanically establish Go-to-model refinement.

Four obligations cover retained retry classification, preservation of terminal
bytes, unchanged state on modeled rejection, and completion idempotence. Digest
and result bytes are opaque: no hashing or signature property is analyzed.
The negative inserts `!complete(...).0` into the idempotence postconditions,
without changing the premises, body or positive contracts. It is false for a
pending record completed with `[1]`; the positive result must be terminal.
CI must reject it specifically for a postcondition failure, not parsing/type errors.

## Lifetime and unproved obligations

This is a serialized, existing-record model. `Begin` may durably clean OTHER
expired records before classifying the selected record, so unchanged global
state is deliberately not claimed. Expiry, sweep, deletion/recreation, absent-key
owner insertion, same-key concurrent owners, cancellation, interrupted writes,
crash/restart, and process locks are outside the proof. A retained pending fence
is not proof of at most one committed external effect. Manager-level
`idempotency.go` and every caller still need separate refinement.

## Real tests and execution

Reuse `TestFileIdempotencyStoreReplaysExactTerminalBytesAndRejectsConflict`:
its existing fixture now also retries `Complete` with identical and different
terminal bytes before the existing replay assertion. This fills a specific
completion-retry gap without a second fixture or runtime edit. Reuse
`TestFileIdempotencyStorePersistsTerminalAndPendingFenceAcrossRestart` unchanged.
These are native local-files fixtures, not network or crash-injection experiments.

Entry points:

```
python3 -B tests/ci/test_formal_idempotency_transition.py
python3 -B scripts/ci/formal_idempotency_transition.py positive.rs
python3 -B scripts/ci/formal_idempotency_transition.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
# From client/nbsr-go-client:
go test -v -count=1 ./internal/authority -run '^TestFileIdempotencyStore(ReplaysExactTerminalBytesAndRejectsConflict|PersistsTerminalAndPendingFenceAcrossRestart)$'
```

Local generator/selection checks execute; new Verus positive/negative and Go
regressions are **NOT RUN** (toolchains unavailable). Four positive obligations
are the CI expectation, not an observed count. CI keeps model and native Go jobs
separate. The evidence bundle records executed commands, exits and hashes.
