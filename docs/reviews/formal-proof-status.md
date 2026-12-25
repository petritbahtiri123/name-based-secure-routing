# Full 22-obligation status at the reviewed PR head

Base: `fa65cfb38a0775909fb06180439c74d91c37710e` (draft PR #6).
This is a successor evidence inventory for `formal-proof-backlog.md`, retaining
all 22 rows and their assumptions. **No full row is closed.** Earlier positive
proofs are reused only within their original scopes. The machine-readable
companion `formal-proof-status.json` records exact source/test paths, normalized
SHA-256 pins, each original assumption and the remaining obligation.

Status key: **prior model** = retained verifier evidence for an abstract model;
**prior extracted** = retained verifier evidence for extracted predicates;
**draft model/extracted** = new inputs, verifier not run; **tests present** =
existing tests located, not executed here. None means full runtime proof.
The local inventory checker verifies files/status consistency only; its green
CI job explicitly says it ran no theorem or runtime test. Prior run 50631979451
is reported successful by GitHub; detailed 8/0 sum and negative-postcondition
results were supplied by the coordinating task, not fabricated as local logs.

| Item | Status | Source observation / evidence | Remaining step |
| --- | --- | --- | --- |
| 1 | prior model | Count model 3/3 and negative contract: run 50627196954. Concrete tests reported Linux/Windows by coordinating task; no local Rust execution. | Count-to-HashMap and every prepared-value caller refinement remain open. |
| 2 | prior model | Scalar reservation run 50630522405; collection sum 8 verified, 0 errors and sum-wrong postcondition failure run 50631979451. | Prove correspondence to actual map mutation and outer cleanup, not just sum replacement. |
| 3 | prior model | History model: 6 verified, 0 errors; false contract 5 verified, 1 errors with postcondition not satisfied. Run 50635716995 job 156244373520, observed logs at c925260. | Establish fresh serialized callers and one-object HashSet correspondence; no full row closure. |
| 4 | prior extracted | Epoch and assignment scalar jobs completed during review: each 1 verified, 0 errors; negative 0 verified, 1 errors at postcondition. Run 50635717011 jobs 156244373311 and 156244373408. | Prove assigned/popcount, slot, two-epoch and caller/transaction invariants; scalar results do not close item 4. |
| 5 | tests present; blocked | Session legacy prepare/audit/commit and credited consume/commit reviewed; post-commit errors are outside rejection identity. SharedControlSession and adapter own serialization. | Enumerate commit points, guards, await boundaries and cleanup ownership; prove every cancellation/error trace. |
| 6 | draft extracted; not run | New formal_channel_capacity.py extracts both real capacity guards with explicit 64-bit sum-representability premises; generator tests only, verifier not run. | Run positive/strict-bound negative; then prove map counts, representability, freshness, pending-to-active transitions and all caller correspondence. |
| 7 | prior extracted | Existing Rust/Go grant-time extraction is reused; parent prior Verus/Gobra successes and successful Formal Grant Time run 50631979451. Four local extractor tests passed. | Extracted predicates only: connect real expiry fields, supplied time and whole authority caller; no crypto-hardness claim. |
| 8 | draft model; not run | Source-pinned clock_enclosure_model.rs drafts six conditional integer lemmas: ceiling, scaled elapsed-error bound, containment, numerator fit, outward rounding and accepted-output limits. Verus not run. | Run positive/false-rounding control; establish physical qualification, integer/continuous-time boundary and refinement for div_ceil, all checked operations, error paths and callers. |
| 9 | prior extracted | Deadline/due each 1 verified, 0 errors; negatives 0 verified, 1 errors at postcondition. Run 50635717011 jobs 156244373535 and 156244373576. | Prove terminal states, session/channel drain composition and scheduling; verified scalar min/due are insufficient. |
| 10 | tests present; blocked | StreamGate accept checks request/session/stream/channel/route before Accepted; application authorization requires Accepted then Opened. | Prove all adapter payload paths and credited/legacy profile branches preserve immutable binding and gate discipline. |
| 11 | prior extracted | Sequence scalar 1 verified, 0 errors; negative 0 verified, 1 errors at postcondition. Run 50635717011 job 156244373529. | Prove queue/rate/frame bounds and transaction failure ordering; sequence increment alone does not close item 11. |
| 12 | tests present; blocked | Python deterministic CBOR uses cbor2 and explicit byte/depth/collection limits. Rust codec and credit-preface tests are distinct. lib.rs re-exports decode_control_envelope from core_v02.rs; the actual decoder is now included in the inventory. Rust CoreV02Limits defaults to 128 array items; Python CborLimits to 256: keep profile-specific limits distinct. | State supported schema and machine-check parser progress, unique consumption and round-trip; vector tests alone do not close it. |
| 13 | tests present; blocked | Go canonicalization uses idna.Lookup, lowercasing and label constraints. Router copies mapping-owned intent/key fields; digest API stays opaque. | Prove normalization under exact IDNA profile and immutable mapping lifetimes; do not infer Unicode idempotence from ASCII examples. |
| 14 | tests present; blocked | channel_binding explicitly separates fixture from live TLS derivation. connector_gateway_admission is cfg(test), supplied development composition. | Prove field equality and independent authority through actual live entry points with library contracts; fixture success is not production constructor proof. |
| 15 | tests present; blocked | Resume preflight uses manager identity and admission ownership; commit expects immediate validation; failed admission retires preflight. | Prove fresh authority/non-expansion and all rollback/reconnect interleavings, including audit failures after commits. |
| 16 | tests present; blocked | connector_authority/currentness/registration are cfg(test), supplied-trust or in-memory development modules. | Separate fixture invariants from runtime commissioning and prove monotone floors plus all readiness dependencies in the chosen constructor. |
| 17 | tests present; blocked | Federation state tracks terminal tombstones and cached-event/outage policy; authorization and typed revocation have separate records. | Prove dependency closure and terminal-latch preservation per authenticated event/mode; cryptographic APIs remain opaque. |
| 18 | tests present; blocked | registration_work_development.go requires connector_development; registration_admission explicitly allows nil for production channels without fixture. | Prove timer/work/cleanup ownership for the development gate, then separately qualify a production constructor; no fixture-to-production leap. |
| 19 | tests present; blocked | connector_storage is cfg(test); MemoryGenerationFloorStore declares fixture-only. Single-scope StoreHigher checks generation before persistence. | Define platform-specific commit/crash model and prove durable floor/recovery. Historical Windows crash-recovery investigation remains deferred. |
| 20 | tests present; blocked | Idempotency request key includes device/generation/operation/id; file store validates bounded snapshots and delegates persistence. | Prove effect linearization and pending/uncertain retry ownership through actual write/rename/sync path; leave digest as opaque binding. |
| 21 | draft model; not run | Source-pinned cleanup_result_model.rs drafts first-record, existing-result preservation and repeated-callback idempotence for the cfg(test) serialized ticket fixture. Verus not run. | Run positive/false-overwrite control; prove Mutex/notification/cancellation correspondence and actual audit/owned-send cleanup separately. This fixture model cannot close production ownership. |
| 22 | tests present; blocked | End-to-end anchors cover transport/session/resolution composition; no network tests executed and no deployment conclusions drawn. | Compose only verified premises with an explicit trace simulation. Rows 1-21 are partial, so full end-to-end proof remains blocked. |

## Assumptions and coverage

The original assumptions are preserved verbatim per row in the JSON inventory:
1-6 need valid initial collections, serialized mutation and explicit ownership;
7-9 need correctly supplied integer/monotonic time, and qualified physical-clock
bounds for item 8; 10-16 need the exact profile/schema, authenticated immutable
context, and separate fixture versus runtime constructors; 17-18 need typed,
authenticated event delivery and explicit scheduling/cleanup ownership;
19-20 need named persistence/crash and concurrency semantics; 21 needs audit
failure and cleanup semantics; 22 needs composition of all preceding contracts.
IDs, digests and standard cryptographic APIs remain opaque interfaces. There
is no analysis of cryptographic hardness, weakness, attacks or bypasses.

Read-only source review identified narrower scopes than the row titles alone:
`connector_authority.rs`, `connector_currentness.rs`, `connector_registration.rs`,
`connector_gateway_admission.rs`, `connector_storage.rs` and
`connector_cleanup.rs` are `cfg(test)` components. Go registration work has a
`connector_development` build tag; the optional registration admission hook
explicitly accepts nil on production channels. Memory floor storage is a
fixture. These facts prevent fixture proofs from being promoted to a complete
production/runtime claim. Hash pins do not prove compiler or library behavior.

## Additional manual arguments, not machine-checked proofs

Item 4, one epoch: assume `0 <= assigned <= popcount(used) <= 64`, valid
slot <64, and a fresh unset bit. Setting it by OR preserves every old used bit
and increases popcount by exactly one. Incrementing assigned therefore remains
<= popcount and <=64, so its u8 checked addition succeeds under the invariant.
Successful assignment release decrements assigned and never clears used; a
zero count yields a checked-sub error without assignment. Refill moves the
old pair into the sole optional draining slot and initializes the new current
pair to zero; the representation holds at most two epochs. `checked_add(1)`
rejects epoch-number exhaustion. This argument still requires initialization,
all callers, slot-validation provenance and exact transition/error composition
to be formally connected. It does not claim an already verified bitset theorem.

Item 8, arithmetic enclosure: with age A >=0, rate 0<r<S=10^9 and qualified
latency L>=0, `ceil(A*r/(S-r)) + L >= A*r/(S-r) + L`. Subtracting that integer
bound from the earliest supplied endpoint plus A and adding it to the latest
endpoint plus A gives conservative endpoints, conditional on the qualified
physical-clock premise. The successful checked-operation path establishes
representability; invalid/overflow paths return errors. Dividing the lower
endpoint by 10^6 with floor and the upper with ceiling rounds outward again.
The 2-second output-width rejection only removes intervals; it cannot tighten
an accepted interval. Remaining work includes a machine-checked proof for each
checked operation, the accepted-width path and actual source refinement. This
is not proof that an external clock source is synchronized or qualified.

## Bounded execution and independent groups

Group A (item 3): separate replay-history patch, six finite-set proof functions,
positive/negative inputs and 4 focused generator tests; 21 formal harness tests
passed at that checkpoint. New Verus/Rust execution blocked.

Group B (items 9/11): separate scalar patch for deadline minimum, exact due
predicate and checked sequence increment; 3 new generator tests and 24 combined
formal harness tests passed at its checkpoint. Separate proposed CI matrix jobs
report each positive/control outcome. All new Verus inputs remain not run.

Group C (this patch): all 22 source/test/evidence records, manual arguments and
an independent inventory check. Existing runtime tests were reused as anchors;
no duplicate functional tests or alternate runtime implementation was added.

Blockers checked rather than hidden: no Cargo/rustc/rustup/Verus; no Gobra;
`/usr/bin/go version` returns `Go: Unknown option: version`, so that executable
is not a usable Go compiler for the module requiring Go 1.26.5. Python lacks
pytest/cbor2; the system Python also lacks both. No toolchain/dependency install
was silently attempted. The dependency-free unittest harnesses do execute.
There are no local passes for Rust/Go/Python runtime targets or new formal proofs.

For the next equipped environment, use the existing pinned workflow entry
points for groups A/B, retaining positive-first and mathematical negative
postcondition checks. For runtime regression use the original focused targets,
existing caches and declared features; do not execute every anchored integration
test blindly (some involve network/async fixtures). This patch executes none of
them. Platform crash semantics, historical Windows recovery and the 28K benchmark
remain deferred as requested. No live network test, VM or benchmark was run.

Run the independently labelled inventory checks from repository root:

```sh
python3 -B tests/ci/test_formal_inventory.py
python3 -B scripts/ci/check_formal_inventory.py
python3 -B scripts/ci/check.py validate
```

The manifest is frozen to this source review: a source/test change requires a
new review and evidence update, not blindly replacing a hash. Proposed workflows
exist only in the local patches; no PR, development branch, protection rule,
runtime file, protocol or AGENTS.md was changed remotely.

## Verified CI successor at c925260

The historical pending statuses below the table describe their original local
checkpoints. The updated rows cite observed CI logs: [history](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50635716995/job/156244373520),
[scalar jobs](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/50635717011).
Rows 3/4/9/11 remain open beyond these verified subcontracts. Item 6 now has
a [source-linked capacity guard draft](formal-channel-capacity.md), with sum
representability explicit and new verifier execution still NOT RUN. All
original source/test pins and per-row assumptions are retained.

## Scoped test-pin successor, 25 December 2026

At source head `61798a0`, row 20 differs only in the existing
`idempotency_store_test.go` fixture helper introduced by `2b6f7c8`.
The new POSIX test-owned directory mode is 0700; aliases are still canonicalized
only for test-owned paths. The production implementation, negative assertions and
prior model evidence are unchanged. The former pin and review remain recorded
in the manifest alongside the new scoped test-pin review.

Existing Windows file-store/idempotency anchors passed with a short-path TEMP
alias (2.659 s). The Linux isolated protected live and independent gateway
pair regression passed in both directions (104.516 s and 105.641 s);
the separate fresh Linux row-20 invocation was not run because SSH was
unavailable. No formal verifier was rerun; all 22 obligations remain OPEN.
