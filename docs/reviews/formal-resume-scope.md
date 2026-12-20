# Resume consume: exact three-field scope comparison

Reviewed base: `d2b98df1b58cd59cc9405eb6bf26ede5f2dd7d40`. Item 15 remains open.
Status: **unverified source-linked scalar draft**, not complete resumption proof.

The renderer extracts the final mismatch guard in
`crates/nbsr-transport/src/resumption.rs::SameEdgeResumeManager::consume` comparing
old/new service ID, policy hash and client-session-key thumbprint. Each actual
inequality maps to the negation of a corresponding opaque equality boolean.
The resulting predicate rejects iff at least one of the three values differs;
passing it requires all three to match exactly. All booleans are unconstrained.
There is no assumption about hash collision resistance, signatures, key recovery,
identity provenance, or the internal meaning of a policy hash.

The negative adds `!rejected ==> !service_equal` without changing the function,
inputs, positive contracts or premises. All three equalities true falsify it.
CI requires a postcondition rejection, not a syntax/type error.

## Preconditions of the real path and limits

Before this comparison, consume validates the preflight, admitted channel,
record existence, fresh bound resume context, grant expiry, and a separate guard
requiring fresh session/channel/route/nonces/connection capability plus the same
role and authenticated peer. Those checks are outside this scalar theorem.
After passing, audit must succeed before removal of the old record/preflights
and return of correlation IDs. Error precedence, audit side effects, retry,
rollback, cancellation, handle ownership and removal are also not proved here.

Matching these three opaque values is a necessary local condition only. It is
not a proof that all permissions/scopes cannot widen: semantic policy meaning,
all authority fields and independent fresh authorization still need separate
contracts. No old/new state copying or complete runtime simulation is claimed.
The body is source-extracted with a full normalized-source pin; the boolean value
abstraction and Rust/caller correspondence remain explicit refinement obligations.

## Existing tests and execution

Reuse the existing `tests/resumption.rs` coverage:
`stale_authority_fields_and_unbound_channels_fail_without_consuming_the_handle`
and `consume_does_not_copy_old_state_or_disturb_a_fresh_sibling`. These are broad
connection fixtures, NOT direct proof of the projection or every failure path.
They remain unchanged and NOT RUN; no network fixture is newly scheduled.

```
python3 -B tests/ci/test_formal_resume_scope.py
python3 -B scripts/ci/formal_resume_scope.py positive.rs
python3 -B scripts/ci/formal_resume_scope.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
```

Local extraction/selection checks execute. Verus positive/negative and native
Rust fixtures are **NOT RUN** locally (toolchains absent). The expected positive
count of one is not an observed result. Whole item 15 remains open.
