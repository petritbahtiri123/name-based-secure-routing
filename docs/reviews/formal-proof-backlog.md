# Ordered defensive and functional proof backlog

Inventory at `8b21f819e3efb08d73fb4fa155ec4c06bb9e2659`, 2026-12-20.
This is a scoped obligation inventory for the implemented components, not a claim
that a finite checklist proves all of NBSR. Item 1 has a verified count model
and a separate concrete-contract follow-up; its runtime refinement remains open.
Every later row is a proposed proof target requiring a focused source and
contract review before formalization. Existing test paths below are regression
anchors, not claims that every stated property is already tested or proved.

Notation: `T/` = `crates/nbsr-transport/`; `G/` =
`client/nbsr-go-client/internal/`; `I/` = `interop/nbsr-go-peer/internal/`.
Expand these prefixes literally. All paths were checked in the reviewed tree.
Priorities follow dependencies: bounded state, transactions, time, lifecycle,
identity composition, then persistence and end-to-end refinement.

| Order | Actual code and exact obligation | Assumptions | Method | Existing test anchor | Missing evidence |
| --- | --- | --- | --- | --- | --- |
| 1 | `T/src/channel_streams.rs`: for each channel, live map cardinality is at most 64; rejected/uncommitted prepare leaves it unchanged; removing a present ID decrements once; a distinct sibling and replay history survive release. | Serialized fresh prepare/commit; standard collections; consistent byte sums for successful release. | Induction on source operations plus source-pinned Verus count model. | Same file: `sixty_four_streams_are_allowed_but_the_sixty_fifth_is_scoped`, `credited_capacity_and_sibling_isolation_match_legacy_streams`. | Count-model 3/3 and negative control passed at `0baaec3558df1cb13952e9b13cf3053454a961bf` (run 50627196954). Concrete legacy open/zero-byte release contract and real Rust tests are prepared in `formal-stream-entry-contract.md`; Rust execution and formal runtime refinement remain open. |
| 2 | `T/src/channel_streams.rs`: channel buffered count equals sum of its stream counts; each stream <= 1,048,576 and channel <= 8,388,608; failed reserve/release-bytes changes neither count; successful stream removal subtracts exactly its bytes. | Initial zero sums; valid map membership; checked integer operations; serialized mutation. | Simultaneous induction on maps and sums; machine-integer overflow obligations. | Same file: `byte_limits_are_exact_and_failed_reservations_do_not_mutate_counts`, `releasing_a_stream_frees_all_bytes_without_mutating_a_sibling`. | Scalar reservation passed at `3870680afd8ea889e7e90a8d373707ab522f81c5` (run 50630522405). Collection model: 8 verified, 0 errors; `sum-wrong.rs` rejected at its postcondition (run 50631979451). See `formal-byte-sum.md`; actual-code refinement remains open. Revocation/global cleanup is deferred. |
| 3 | `T/src/channel_streams.rs`: used IDs are monotone for the object's lifetime, size never exceeds configured replay limit, and released/revoked IDs cannot be reused. | Same fresh serialized prepare/commit contract as item 1; positive validated `ReplayHistoryLimit`. | Set monotonicity and cardinality induction. | Same file: `exact_replay_history_boundary_is_fail_closed_without_mutation`, `duplicate_stream_ids_fail_across_channels_and_after_release`. | Source-pinned set draft in `formal-replay-history.md`: fresh insertion, bound, rejection identity and history retention under release/revocation. New Verus execution is not run (missing local tools). Verified HashSet correspondence and all caller contracts remain open; object lifetime and serialized freshness limit the claim. |
| 4 | `T/src/stream_credit.rs`: each epoch has 64 slots; a slot commits once; assigned counts cannot underflow; at most current plus draining epoch; epoch identifiers never wrap into reuse. | Exact session/channel/generation binding; serialized commit; initial valid window. | Finite bitset invariant plus arithmetic contracts and epoch-state induction. | Same file: `exact_sixty_four_slots_exhaust_without_wrapping_or_allocation`, `same_slot_race_commits_once_and_epoch_never_wraps`, `draining_and_current_accept_old_new_reordering_but_never_a_third_epoch`. | Linked proof of bitsets, assignments and refill/retirement; do not confuse 64 credits with 64 active stream entries. |
| 5 | `T/src/session.rs`, `T/src/quinn_adapter.rs`: admission's stream/credit/replay updates have a stated commit point; failed pre-commit checks reserve none; cancellation retains exactly one cleanup owner and terminal cleanup removes the live entry at most once without refunding consumed replay/credit. | Single session lock, no reentrant guard, reliable ownership transfer; explicit failure/crash model. | Linearizability and ownership-state proof, then source refinement. | `T/src/session_tests.rs`: `audit_full_rejection_leaves_credit_and_replay_uncommitted`, `dropping_destination_admission_before_accept_releases_live_but_retains_credit_and_p1f`, `aborting_destination_future_blocked_before_accept_releases_committed_live_entry`. | All await/cancellation paths and partial post-commit errors; concurrency proof rather than example schedules. |
| 6 | `T/src/channel_registry.rs`: pending+active never exceed session or per-service configured limits; commit/removal preserve counts, replay keys and generation monotonicity. | Reservation freshness and checked/saturating generation policy. | Map cardinality, disjoint-state and generation induction. | Same file: `enforces_lab_session_and_per_service_bounds`, `retains_channel_and_nonce_replay_history_after_removal`, `revocation_is_terminal_and_retains_saturating_tombstone_and_replay_keys`. | Universal reservation/rollback correspondence; configured bounds are not performance capacity guarantees. |
| 7 | `T/src/channel_registry.rs::credit_grant_is_live`, `I/authority/authority.go::VerifyRouteGrant`: absent Rust grant is false and inclusive expiry is exact; Go admits iff typed endpoints satisfy `nb < exp`, `exp-nb <= 600`, `nb <= opened <= exp`. | Supplied integer times; authority/signature checks outside the extracted predicates. | Reuse PR #6 source-extracted arithmetic contracts. | `tests/ci/test_formal_grant_time.py`; `I/authority/authority_test.go`. | Whole verifier/caller refinement and authentic clock provenance; old Verus/Gobra success covers only the extracted predicates. |
| 8 | `T/src/connector_clock.rs`: interval encloses supplied initial uncertainty plus elapsed age/drift/read latency; outward rounding never narrows it; stale, rollback, overflow or excessive-width input fails. | Qualified observations, drift bound and latency guarantee supplied by caller; original measurement instant retained. | Rational inequalities plus checked-integer rounding proof. | Same file via `T/tests/connector_authority.rs`: `slow_clock_uses_rate_error_denominator`, `outward_rounding_cannot_hide_a_three_second_window`, `read_latency_and_age_expand_instead_of_resetting`. | Universal enclosure and refinement proof; no NTS/source qualification follows from arithmetic. |
| 9 | `T/src/channel_lifecycle.rs`, `T/src/session.rs`: terminal revocation cannot return to active; drain rejects new work, never extends an earlier deadline, and cleanup affects only its scope. | Monotonic time; scheduler fairness only for eventual enforcement; explicit audit failure semantics. | Safety induction plus separately conditional temporal/liveness proof. | `T/tests/channel_lifecycle.rs`, `T/tests/drain.rs`. | All timer/close interleavings, clock assumptions and failure-mode enforcement proof. |
| 10 | `T/src/stream_gate.rs`, `T/src/session.rs`: payload is permitted only for an admitted matching stream/session/channel and allowed gate state; credited and legacy paths obey their separate version policy. | Authenticated immutable session context; correct parser; serialized gate transition. | State-machine refinement and field-equality invariants. | `T/tests/stream_gate.rs`, `T/tests/application_stream.rs`; `T/src/session_tests.rs::v1_rejects_legacy_stream_paths_without_mutation_then_accepts_credited_retry`. | Whole adapter entry-point coverage and proof that every payload path uses the correct gate. |
| 11 | `T/src/datagram_gate.rs`, `T/src/udp_socket.rs`: accepted sequence advances monotonically without reuse, queue <=64, payload respects encoded/peer limits, token accounting stays bounded and failed admission preserves scoped state. | Monotonic rate clock; correct peer limit; no implicit authority from receipt. | Checked arithmetic and queue/token transition invariants. | `T/tests/datagram.rs`; unit tests in `T/src/datagram_gate.rs`. | Machine-integer/frame-size proof and asynchronous socket correspondence. |
| 12 | `T/src/lib.rs`, `T/src/stream_credit.rs`, `nbsr/protocol/cbor.py`: accepted wire input is within length/depth limits and unambiguous under the selected canonical profile; decoding successful canonical encoding preserves modeled fields; incomplete/trailing input cannot become a valid different message. | Exact frozen schema, explicit supported CBOR subset; bounded input buffers. | Parser totality/round-trip and canonical representation proof. | `T/tests/control.rs`, `T/tests/core_v02_vectors.rs`, `T/tests/stream_credit_vectors.rs`, `tests/protocol/test_cbor.py`. | Cross-language universal codec correspondence; vector agreement is finite evidence. |
| 13 | `G/resolution/canonical.go`, `G/resolution/registry.go`, `G/resolution/router.go`, `nbsr/resolution_state.py`: canonicalization is idempotent on accepted names; mapping-owned name/service/authority/port remains unchanged through routing; stale or ambiguous synthetic mappings cannot admit a new context. | Frozen name rules and mapping lifetime; trusted digest API treated as an opaque interface. | String-normalization proof plus mapping ownership/state invariants. | `G/resolution/canonical_test.go`, `G/resolution/registry_test.go`, `G/resolution/router_test.go`, `tests/test_resolution_state.py`. | Normalizer equivalence across implementations, all cache/handoff lifetimes, and proof beyond finite name vectors. |
| 14 | `T/src/channel_binding.rs`, `T/src/admission.rs`, `T/src/connector_gateway_admission.rs`: accepted binding matches every required immutable session/channel/route/service/port/policy/nonce field and independent destination admission; no sibling binding can substitute. | Established cryptographic library verification/exporter guarantees and authenticated inputs are assumed; no cryptographic hardness claim. | Typed binding/equality and authorization-composition proof using opaque library contracts. | `T/tests/channel_binding.rs`, `T/tests/admission.rs`, `T/tests/route_context.rs`; `T/src/channel_registry.rs::a_binding_derived_for_one_channel_cannot_bind_a_sibling`. | Verified composition through runtime entry points and complete trust/provenance assumptions. |
| 15 | `T/src/resumption.rs`, `T/src/session.rs`: resumption cannot widen the prior authority scope or revive expired/revoked state; failed install leaves no usable orphan credit authority. | Explicit resumed-session trust and immutable scope; current expiry/revocation state. | State simulation with a non-expansion relation and rollback invariants. | `T/tests/resumption.rs`; `T/src/session_tests.rs::audit_unavailable_resume_rollback_always_clears_credit_authority`. | All reconnect/resume interleavings and scoped rollback proof. |
| 16 | `T/src/connector_authority.rs`, `T/src/connector_currentness.rs`, `T/src/connector_registration.rs`: readiness requires every applicable dependency/currentness/time gate; epoch/generation/denial floors never regress; loss of one required condition blocks new work. | Qualified time and authenticated supplied authority evidence; selected development/runtime constructor boundary explicit. | Conjunctive authority predicate, monotone floor and state-machine proofs. | `T/tests/connector_authority.rs`, `T/tests/connector_registration.rs`. | Runtime provenance, commissioned authority and all-source composition remain separate from fixture proofs. |
| 17 | `nbsr/federation/authorization.py`, `nbsr/federation/revocation.py`, `nbsr/federation/state.py`: bilateral admission requires complete matching dependencies; each typed revocation mode latches the affected scope; ordinary outage does not erase prior denial or invent revocation. | Authenticated records, configured mode/threshold policy, supplied currentness and complete dependency inventory. | Set closure and temporal-state proof; cryptographic verification is an assumed library contract. | `tests/federation/test_authorization.py`, `tests/federation/test_revocation.py`, `tests/federation/test_outage.py`. | Universal dependency closure, authenticated event delivery and mode-preserving runtime refinement. |
| 18 | `G/session/registration_work_development.go`, `G/session/registration_admission.go`: no new work after registration or application authority expiry/revocation; pending/active owners remain within configured limits and are retained until cleanup confirmation. | Development binding explicitly selected; clock and event delivery; no callbacks reenter locks. | Ownership/liveness model followed by Go concurrency refinement. | `G/session/registration_work_development_test.go`, `G/session/registration_revocation_development_test.go`. | Every timer/open/close interleaving; development worker does not establish a production constructor gate. |
| 19 | `T/src/connector_storage.rs`, `G/authority/floor.go`, `G/authority/single_scope_floor_file.go`, `G/authority/enrollment_state.go`: committed authority/denial floors cannot decrease after restart; uncertain persistence cannot publish a successful transition; recovery selects a consistent committed generation. | Explicit fsync/rename/SQLite/platform failure model and trusted storage identity. | Crash-state refinement and monotone durable-state invariants. | `tests/federation/test_inclusion_persistence.py` (related persistence conformance); `G/authority/floor_test.go`, `G/authority/single_scope_floor_file_test.go`, `G/authority/enrollment_state_test.go` (direct Go coverage). | Direct native storage target coverage, real filesystem guarantees and complete crash points; related persistence tests are not a proof of this native backend. |
| 20 | `G/authority/idempotency.go`, `G/authority/idempotency_store.go`: identical operation identity cannot produce two committed effects; conflicting reuse is rejected; pending/uncertain ownership survives retry/restart until a defined terminal outcome. | Stable identity, durable store semantics, lock discipline. | Transaction state-machine/linearizability proof. | `G/authority/idempotency_test.go`, `G/authority/idempotency_store_test.go`. | Crash/retry/concurrent-process refinement and exact supported platform assumptions. |
| 21 | `T/src/audit.rs`, `T/src/connector_cleanup.rs`, `T/src/owned_send.rs`: required audit reservation precedes protected admission; audit failure cannot invent success; terminal cleanup retains responsibility until confirmed and releases an owner at most once. | Explicit audit durability/error contract, resource identity, scheduler fairness for liveness. | Linear resource and failure-state invariants; separate safety from eventual cleanup. | `T/tests/diagnostics.rs`, `T/src/session_tests.rs` audit/cancellation tests. | Diagnostics are observations, not owner proofs; enumerate all I/O failure and cleanup call paths. |
| 22 | `T/src/quinn_adapter.rs`, `G/session/manager.go`, `G/resolution/router.go`: composition preserves the verified immutable service identity, independent source/destination authority and channel scope from name resolution through application delivery; every admitted effect has a valid current owner. | All preceding contracts plus explicit network, scheduler and external trust assumptions. | Assume/guarantee composition, trace refinement and separately conditional progress proof. | `T/tests/multi_channel.rs`, `T/tests/multi_stream.rs`, `T/tests/stream_credit_integration.rs`, `G/session/manager_test.go`, `G/resolution/integration_test.go`. | End-to-end runtime refinement; local fixtures and finite network tests cannot establish arbitrary deployment behavior. |

Every future result must retain exact commit plus dirty patch, source/model hash,
verifier/version/options, positive obligations, an independently false contract
control, test collection/results and unproved assumptions. The statuses are:
**source proof**, **model proof**, **test**, or **not run**; never interchange them.

Existing standardized crypto primitives, their hardness, cryptanalysis and new
attack research are outside this backlog. Integration uses established library
contracts. VM/benchmark execution, deployment/protocol changes and branch rules
are outside this patch. Performance capacity and availability under arbitrary
network failure cannot be inferred from a safety invariant.


## Item 1a follow-up status

See [concrete entry contract](formal-stream-entry-contract.md), reviewed against
`0baaec3558df1cb13952e9b13cf3053454a961bf`. This adds the source observation
`N(c) = channels[c].streams.len()` and a manual trace through real insertion and
removal, plus normal Rust tests. Zero-byte release needs no global byte-sum
invariant. The tests have not executed in the current cloud, which has no Rust
toolchain/cache. No direct machine-checked source proof or full item-1 closure
is claimed. Credited/refill, revocation, cancellation and interference are
explicitly still open. No second count model was introduced.


## Item 2a reservation-only scope

The [byte-reservation follow-up](formal-byte-reservation.md) reuses the existing
Rust boundary test and extracts the two checked additions and cap guard from
unchanged source at `9933c1d319a9065f3332f8ae8457a209b458e051`. Positive/negative
Verus inputs are prepared; execution is pending. This does not close release,
global sum accounting or compiled-code refinement. The earlier registry tests'
Linux/Windows successes and run 50628432025 remain evidence for their original
scope. Deferred historical benchmark and Windows recovery CI issues are untouched.


## Item 2b abstract collection successor

The scalar reservation positive/control passed in run 50630522405; the pending
status in the older 2a record is historical. See [collection byte-sum draft](formal-byte-sum.md)
for inductive replacement, safe subtraction derived from the sum invariant,
reservation and release preservation, absent/double-removal cases, and the complete
reviewed source mutation inventory. New Verus execution is blocked by missing
tools. No claim of a verified collection theorem or actual runtime sum invariant
is made yet; outer revocation/global cleanup and refinement remain open.


## Items 2b and 3 successor status

The pending 2b execution record above is historical. At base
`fa65cfb38a0775909fb06180439c74d91c37710e`, run
[50631979451](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50631979451)
reports the collection byte-sum model as **8 verified, 0 errors** and rejects
`sum-wrong.rs` at its postcondition. This is model evidence, not full runtime
refinement. Item 3 now has the [set-history draft](formal-replay-history.md),
with one-object lifetime and fresh serialized commit assumptions explicit.
Its new positive/negative Verus execution is **not run** locally. No item is
closed by Python harness tests, and no runtime or protocol file is changed.
