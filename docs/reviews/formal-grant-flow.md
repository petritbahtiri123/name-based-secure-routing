# Bounded grant -> credited open -> local revocation/expiry

Base: `f524d8577358bb9a1df856b8c5922fec936e5e85`.
Status: **unverified composition-model draft**, not runtime refinement. The
22-item inventory remains unchanged: its verified slices do not imply this new
composition theorem. Reuses items 1 (count boundary), 7 (extracted grant-time
predicate), 9 (expiry distinctions), 17 (revocation boundary discipline), and
22 (explicitly bounded composition). Existing tests are selected, not duplicated.

## Effective point and scope

For one installed, bound channel in one destination `ControlSession`, revocation
becomes locally effective at the successful `self.active.remove(channel_id)` in
`ChannelRegistry::revoke` (`crates/nbsr-transport/src/channel_registry.rs`).
It is **not** the issuer's timestamp, message transmission, receipt, or an audit
attempt. `RouteAdmission::revoke_channel` (`src/admission.rs`) records the audit
first; audit failure returns without that removal. The premise is that the
validated transition actually reaches removal and completes normally, not that
receiving a message automatically revokes anything. IDs and verification APIs
are opaque. Allocation failures/panics and crash recovery are outside the model.

`ControlSession::accept_route_revoke` (`src/session.rs`) validates session,
sequence and lifecycle binding before calling `revoke_channel`. The latter also
removes stream/credit/profile state. `AuthenticatedConnection::accept_route_revoke`
(`src/quinn_adapter.rs`) subsequently resets tracked streams. Control bookkeeping
and resets occur after removal: a later returned error must not be interpreted as
rollback of that removal. The source contract is manually reviewed, not a
machine-checked proof of collections, locking, callbacks or all callers.

Claim: after that local removal, a **subsequent serialized credited admission
for the same channel** cannot pass its authority checks. `bound_channel` requires
an active bound entry; the revoked terminal state produces `InvalidChannelState`.
`require_credited_channel_authority` also requires the real extracted
`credit_grant_is_live` predicate. `authorize_credited_stream` checks authority
before prepare and again after auditing, before credit/stream commit.
`SharedControlSession::update` holds its mutex through its synchronous closure;
the adapter re-enters this closure after asynchronous preface parsing. Caller
coverage and a concurrency refinement proof remain open.

This does not assert issuer-global revocation of every channel sharing a grant,
other sessions, fresh channel creation, reconnection or reinstallation. Mapping
one revocation event to all affected channels requires a separate proved binding
and propagation contract. No such universal grant claim is inferred here.

## Transition correspondence and remaining boundaries

| Transition | Real source | Evidence boundary |
| --- | --- | --- |
| Grant validation -> installed authority | Go `interop/nbsr-go-peer/internal/authority/authority.go::VerifyRouteGrant`; Rust `src/admission.rs::validate_request_at`, registry `confirm_active` | Existing item 7 extracts time predicates. This model reuses the Rust extractor, not crypto validation, grant decoding or cross-language installation. The Go peer verifier and production client are distinct paths. |
| Go request -> channel attempt | `client/nbsr-go-client/internal/session/manager.go`: `manager.opener.Open` with exact grant material and mapping-owned fields | Item 22's projection slice is useful context; no proved Go-to-Rust state simulation or grant-global revocation mapping. |
| Installed authority -> credited stream commit | Rust `src/session.rs::require_credited_channel_authority`, `authorize_credited_stream`; `src/quinn_adapter.rs` update after preface read | Extracted expiry expression plus abstract bounded-count attempt. Credit, replay, audit, map mutation and every adapter caller are not formally composed. |
| Revocation -> subsequent rejection | Registry `revoke`, session `bound_channel` and `inactive_channel_reject` | Model assigns `None` for successful removal. Full-file pins detect drift; they do not prove `HashMap` correspondence. |
| Expiry -> subsequent rejection | Registry `credit_grant_is_live`, session authority check | `now <= expiry` remains inclusive; only `now > expiry` rejects for expiry. Physical-clock provenance/rollback and scheduling are separate. |

## Model contract

`formal_grant_flow.py` reuses the existing `rust_harness` unchanged, including its
positive postcondition. `attempt_open` composes that result with the abstract
64-entry bound: acceptance increments once, refusal preserves the count.
`open_revoke_open` starts with an admissible opening, executes local removal as
`None`, and makes two later attempts at arbitrary times; neither is admitted.
The model has no reinstallation transition. `expired_open` rejects after expiry
without arithmetic on the timestamp, including machine-integer boundaries.
The preconditions (`count <= 64`, fresh model attempt, valid initial timestamp)
are explicit abstraction premises; no `assume`, `admit`, or hidden oracle is used.

The count records successful modeled admissions, **not current active streams**.
Keeping it after revocation makes no assertion that runtime stream entries survive
cleanup. The negative input adds `result.1 == true` to the revoke sequence's existing
`!result.1` postcondition without weakening any premise or positive contract.
CI must reject it at a postcondition, not merely fail parsing. Expected positive
result: four verified functions. These are expected results, not local passes.

## Active streams and bytes already sent

`ControlSession::revoke_channel` removes stream state; the adapter's
`tracked_streams.reset_channel` requests resets after successful session handling.
These effects are outside this model. An already admitted stream is not a new
opening; proving no future application delivery requires auditing all read/write
permits, reset ordering and races. Neither registry deletion nor a QUIC reset
recalls bytes already queued, transmitted, received or delivered. This patch makes
no zero-post-revocation-byte or instantaneous network cutoff claim. Expiry's
admission predicate also does not prove immediate teardown of existing streams.

## Execution and existing tests

Entry point: `.github/workflows/formal-grant-flow.yml`, with separate model and
Rust-regression jobs. The existing pinned Verus version, SHA-256 download check,
Rust toolchain and positive/negative checks are preserved. Pure registry tests:

- `channel_registry::tests::active_channel_owns_nonzero_credit_and_revocation_generations`
- `channel_registry::tests::revocation_is_terminal_and_retains_saturating_tombstone_and_replay_keys`

CI requires exact collection and one passing test per invocation. Existing
`session_tests::revocation_after_preface_parse_before_commit_is_rechecked` covers
that concrete ordering with a connection fixture.
`session_tests::credited_admission_commits_slot_and_replay_together_under_live_authority`
already covers successful opening, expiry at both checks, refusal without slot
consumption, and revocation rejection. These tests are not duplicated or run
by this new pure-registry job. Broader fixtures and their network scheduling remain
separate evidence. No network fixture or benchmark is run locally.

Local CI entry commands:
`python3 -B scripts/ci/check.py validate` and
`python3 -B tests/ci/test_formal_grant_flow.py`.
Verus, Cargo, rustc and Rustup are absent in this cloud. No toolchain installation
is attempted. New formal positive/negative verification and native regressions
remain **NOT RUN** until hosted CI or an authorized provisioned environment runs
these jobs. Local harness success checks rendering, source pins and selection;
it does not verify the theorem. No whole backlog item is closed.
