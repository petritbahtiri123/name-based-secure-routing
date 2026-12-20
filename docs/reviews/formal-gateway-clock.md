# Serialized gateway clock scalar projection

Reviewed base: `ce6fdff6f5b6a317ead6c6682bbe9e78f8b16e79`. Item 16 remains open.
Status: **unverified source-linked scalar draft**, not full readiness or authority.

## Source correspondence

`crates/nbsr-transport/src/connector_registration.rs::Gateway::observe_time`
rejects an already-failed clock, `now > 253402300799`, or a present last time
greater than now. On rejection it sets clock_failed and does not update last_time.
On success it stores Some(now). The renderer extracts the guard, failure value
and success assignment from the complete hash-pinned source, renames fields,
and expands `Option::is_some_and` to a match.

The Verus function returns `(failed_after, last_after, accepted)` for this scalar
projection. It omits owner eligibility and per-connection terminal mutations,
which the actual error branch also performs. The positive contract establishes
exact scalar acceptance, a sticky failure flag, unchanged last time on rejection,
and nondecreasing last time on accepted observations bounded by the calendar cap.
No premise is required; None, zero, equal times and all u64 endpoints are covered.
The failure-side clock update is extracted; retaining last_time there follows
from the reviewed absence of its assignment in that branch, not a whole-AST
refinement proof. The success projection keeps the prior failure flag, which the
guard proves false on that branch.

The negative adds strictly increasing time on every accepted observation.
`failed=false, last=Some(100), now=100` falsifies it; equality is intentionally
valid. All positive contracts, inputs and body remain unchanged. CI requires a
postcondition diagnostic, never a parser/type error.

## Distinct scope and remaining work

This is the serialized fixture gateway's observation latch, not the earlier
clock interval enclosure (#8), grant interval admission (#7), or durable generation
guard (#19). No source qualification, time authenticity, revocation delivery,
readiness conjunction, lifetime/concurrency proof or cryptographic hardness
claim follows. The provider's `registration_ready()` currently returns false;
this scalar projection does not promote it to production readiness.

`attach` invokes observe_time before connection admission. Existing handle/poll
paths and owner/connection effects still require full correspondence. An invalid
sample withdraws admission but does not confirm cleanup or release resources.

## Reused tests and execution

Unchanged, non-network `tests/connector_registration.rs` fixtures:
- `clock_rollback_cannot_commit_pending_proof`
- `clock_rollback_with_owner_retains_async_cleanup_identity`
- `clock_invalid_sample_cannot_restore_eligibility`
- `clock_rollback_at_attach_latches_before_new_connection`

The independent Rust CI job selects `--test connector_registration`, checks exact
test collection, and requires one passed test for each name. These fake transport
and authority fixtures are finite functional evidence, not proof of the complete
gateway or opaque authority interfaces.

```
python3 -B tests/ci/test_formal_gateway_clock.py
python3 -B scripts/ci/formal_gateway_clock.py positive.rs
python3 -B scripts/ci/formal_gateway_clock.py negative.rs --negative-control
verus --crate-type=lib positive.rs
verus --crate-type=lib negative.rs
# Native commands and exact test names: .github/workflows/formal-gateway-clock.yml.
```

Local harness/selection checks execute. Verus positives/negatives and Cargo tests
are **NOT RUN** locally because toolchains are absent. One expected obligation
is a proposed CI gate only. The evidence bundle retains actual commands/exits.
