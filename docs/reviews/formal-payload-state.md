# Payload state predicates: limited source-linked contract

Reviewed base: `ce6fdff6f5b6a317ead6c6682bbe9e78f8b16e79`. Item 10 remains open.
Status: **unverified source-linked scalar draft**, not a full payload path proof.

## Real expressions and mapping

`crates/nbsr-transport/src/channel_streams.rs` supplies three extracted expressions:
- `validate_application_stream`: credit epoch present OR gate Accepted OR Opened.
- `reserve_bytes`: reject if credit epoch absent AND gate not Opened.
- `validate_credited_application_stream`: credit epoch present.

The Verus return tuple is `(permit_state_ok, reserve_state_ok, credited_state_ok)`.
Only the field queries are renamed to `credited`, `accepted`, `opened`; the reserve
rejection is negated to express passing that state check. These three booleans
are evaluated on one coherent existing entry. They do not establish map lookup,
session identity, channel binding or cryptographic validity. The contract needs
no mutual-exclusion assumption about Accepted/Opened and holds for all booleans.

The one executable function establishes each exact predicate and implications:
passing the reserve state gate implies the general permit state gate; a credited
entry passes all three state gates; an uncredited non-Opened entry cannot pass
the reserve state gate. An uncredited Accepted entry passes the permit state
check but not the reserve state check. This source distinction is preserved.
The negative asserts those two outcomes are always equal, false for
`credited=false, accepted=true, opened=false`, with all positive contracts/body
unchanged. CI must reject it specifically for a postcondition failure.

## Callers and what is not proved

`stream_gate.rs::authorize_application_stream` transitions Accepted to Opened
only for the matching stream ID. `channel_streams.rs::prepare_application_stream`
clones and checks the gate; `commit_transition` installs it. The session wrapper
first checks active/bound state, rejects the legacy path for V1, and audits before
commit. `ControlSession::application_stream_permit` selects credited versus
legacy validation. Those transitions and caller checks are reviewed context,
NOT established by the scalar proof.

The three functions first look up the channel/stream. `reserve_bytes` additionally
checks both additions/caps before mutation; existing byte proofs have a different
scope and are not replaced or repeated. No accepted boolean tuple alone permits
real payload, no direct code-to-binary refinement is claimed, and no assumption
about standardized cryptographic primitives is analyzed.

## Existing tests, proposed CI and local evidence

Unchanged unit fixtures in `channel_streams.rs`:
- `pre_accept_payload_failure_is_scoped_to_only_that_stream`
- `credited_permit_validation_rejects_a_legacy_live_entry`
- `credited_prepare_is_atomic_with_replay_capacity_and_creates_an_open_gate`

The first checks prepare rejection and sibling isolation; it is not a direct
exhaustive test of every reserve predicate row. No duplicate fixture is added.
The separate Rust CI job uses `--lib`, collects each exact fully-qualified name,
then requires exactly one passed test per invocation. These are in-memory
functional fixtures; no QUIC/network session tests are selected.

```
python3 -B tests/ci/test_formal_payload_state.py
python3 -B scripts/ci/formal_payload_state.py positive.rs
python3 -B scripts/ci/formal_payload_state.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
# Full exact native selections are in .github/workflows/formal-payload-state.yml.
```

Local harness/selection checks execute; Verus positive/negative and Cargo tests
are **NOT RUN** locally (Rust/Verus absent). One positive obligation is expected
by CI, not observed. Source hash checks detect drift but do not prove full runtime
correspondence. All item-10 identity, transition and adapter obligations stay open.
