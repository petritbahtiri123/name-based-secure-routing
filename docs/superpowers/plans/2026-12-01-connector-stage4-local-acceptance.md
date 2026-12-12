# Connector Stage 4 local acceptance plan

**Current decision: CLOSED for the Connector development profile.** See the [final two-VM closure review](#final-two-vm-closure-review). Earlier entries retain their status at the time of each trial.

> Execute sequentially in the existing worktree using `superpowers:executing-plans`.
> Approved for local implementation; local reconnect results are recorded below.
> Local development conformance is complete; authenticated runtime application-work integration remains outside this receipt.

**Goal:** Compose the existing Connector lifecycle and native test-authority provider
into a deterministic expiry/reconnect regression, then account for every Stage 4 gate.

**Architecture:** Reuse the Go development coordinator, Rust registration owner,
native commissioned fixture and real Go/Quinn loopback harness. Keep trusted
supervisor IPC distinct from wire authority. Advance injected logical time for
lease/retry tests; retain real bounded watchdogs for sockets and process cleanup.

**Tech stack:** Existing Go/Rust/Python test packages and provisioned caches only.

**Spec:** [Existing roadmap, Stage 4](2026-10-10-single-instance-operator-package.md#4-prove-reconnect-leases-revocation-and-resource-bounds).
Authority constraints remain in [the existing Stage 3 contract/evidence record](../../reviews/2026-11-14-authenticated-registration-runtime-gate.md).

## Baseline and constraints

- Inspected worktree: `C:/Users/bajra/Documents/Codex/2026-11-28/nbsr-connector-stage3`.
- Inspected branch/base: `codex/nbsr-v3-wp0-wp1`, `ae778a2608bbbd50a38723e608908880b16f432c`.
- Local work only. No SSH, VM/SPHERE, deployment, Lab 8765 or benchmark 20k actions.
- Preserve local changes and frozen contracts, manifests, original vectors and old evidence.
- No new dependencies, runtime protocol allocations or production authority fallback.
- Native conformance remains in `crates/nbsr-connector-stage3`; do not add SQLite
  or its feature to the frozen transport manifest.
- Keep gateway trace IDs local. Public output contains phase/result and resource
  counts, never credentials, private destinations or raw private handoff input.
- Reuse the existing supervisor: work ends by 95 seconds, total including cleanup
  at most 120 seconds; at least 8 GiB free at build start, abort below 6 GiB or
  2 GiB growth; at most two build jobs. No real waiting for registration expiry.
- Commit/push is a separate publication step, not part of this proposed local plan.

## Approach and existing coverage

Recommended: compose the existing native authority and real loopback transport.
A model-only test would miss session/exporter binding; a new runtime reconnect
service would duplicate existing owners and introduce unapproved policy.

| Existing component | Reuse | Limit |
| --- | --- | --- |
| `interop/nbsr-go-peer/connector/coordinator.go`, `coordinator_test.go` | Injected clock, owner expiry, bounded connect attempts, explicit close | Component fixtures do not prove a composed reconnect |
| `docker_reconnect_test.go` in the same directory | `reconnectAllowed`, fresh session and prior-cleanup gate | Docker worker uses parent-only receipts and synthetic authority |
| `crates/nbsr-transport/tests/support/connector_commissioned_fixture.rs` | Native signed fixture governance, SQLite/currentness/anchor | Refresh test evidence explicitly; never reset the verifier's time floor |
| `connector_stage3_live.rs` in that support directory and Go `stage3_test.go` | Real TLS/exporter control, private worker input, owned socket/child cleanup | Existing seven cases have one connection, not lease-expiry reconnect |
| `tests/test_connector_control_model.py`, `tests/test_connector_federation_model.py` | Revocation, active-work bounds, outage and retained failed-cleanup expectations | Model results remain model evidence |

## Review focus

1. Exact lease boundary: deny at expiry, including a silent peer; never renew an expired acceptance.
2. Fresh connection without fresh authority: remain ineligible; handshake alone is insufficient.
3. Late old proof/ACCEPT/cleanup: cannot authorize or release the successor owner.
4. Failed cleanup or ambiguous delivery: retain ownership; no takeover or automatic work replay.
5. Fresh time observation: elapsed outage must not be hidden by resetting clock state or reusing stale signed evidence.

## Task 1 â€” Freeze the acceptance checklist

- [x] Inspect current branch, lifecycle owner, reconnect gate, live harness and exact roadmap section.
- [x] Identify the missing composition and distinguish historical Docker evidence from native-provider evidence.
- [x] Record coverage for each gate below with exact test name, evidence kind and retained result.
- [x] Confirm the development-only closure boundary before claiming completion of the whole stage.

The following baseline table is historical; see the final local receipt below.

| Gate | Required observation | Baseline state |
| --- | --- | --- |
| S4-01 | Register, disconnect, cross lease expiry, reconnect, obtain fresh verified registration | PASS native + real loopback two-session regression |
| S4-02 | Old owner/proof/ACCEPT/session cannot authorize new use; no ambiguous replay | PASS Go old ACCEPT / native old proof and session rejection |
| S4-03 | Exact retry/backoff budget and deadline, no sleeps, no overlapping owners | PASS `TestConnectBudgetPinsAndCleanup` and new reconnect regression |
| S4-04 | Revocation while idle/connecting/credit-blocked/active preserves each enforcement mode | PARTIAL: three native R2 denial modes retained across cleanup/time refresh; active-work/credit remains model-only |
| S4-05 | Queue/quota saturation rejects at the existing configured bound | PARTIAL: one-owner/cleanup bound native; queue/active-slot saturation model-only |
| S4-06 | Control-source outage/staleness denies new eligibility and retains independent work deadlines | PASS native clock-gap, subsecond rollback and stale-publication denial; work deadlines model-only |
| S4-07 | Exact cleanup success releases ownership; failure retains it and blocks replacement | PASS real worker/socket cleanup plus native exact-ticket/impostor rejection |

## Task 2 â€” Deterministic expiry and fresh-registration regression

**Files:** Go `coordinator_test.go`, `docker_reconnect_test.go`; Rust
`crates/nbsr-connector-stage3/tests/connector_storage.rs` and existing commissioned fixture.
Modify coordinator/provider implementation only for a demonstrated failure.

- [x] Add a regression named `TestReconnectAfterRegistrationExpiry` and native
  `native_reconnect_after_registration_expiry_requires_fresh_authority`.
- [x] Capture accepted lease deadline `E`; use the same monotonic fixture timeline
  at `E-1`, `E`, and after `E`, without changing original validity rules.
- [x] Assert acceptance before loss; loss makes the old connection unusable;
  observing `E` makes its registration ineligible even without a peer message.
- [x] Assert cleanup failure blocks replacement and retains the exact old owner;
  exact successful cleanup permits a distinct session, never automatic eligibility.
- [x] Reject old proof/ACCEPT and stale authority after reconnect. Verify a new
  request/challenge/proof with fresh authenticated fixture evidence before eligibility.
- [x] Retain failing-before/passing-after output. If behavior already passes, record
  this as newly composed coverage, not a newly fixed implementation bug.

## Task 3 â€” Real local two-session control scenario

**Files:** Existing Rust `tests/support/connector_stage3_live.rs`, shared commissioned
fixture and Go `stage3_test.go`; explicit case selection and adjacent harness tests.
Reuse `reconnectAllowed(previous, next, receipt, locallyClean)` rather than inventing
a new cleanup token or wire message.

- [x] Add opt-in `reconnect-after-expiry` to the local live harness. Reject remote
  selection for this new case; no extension of the VM runner in this task.
- [x] Keep the same Connector process and Gateway owner across two real TLS sessions.
  Close only the test-owned connection to inject loss; no host network changes.
- [x] Extend bounded private worker IPC only as needed to synchronize logical time,
  cleanup and the next fresh session. IPC coordinates the test; it grants no authority.
- [x] Record phases `REGISTERED`, `DISCONNECTED`, `EXPIRED`, `RECONNECTED_UNREGISTERED`,
  `OLD_REGISTRATION_REJECTED`, `FRESH_REGISTRATION_VERIFIED`, `CLEANED`.
- [x] Require native verifier rejection of stale requests and renewed eligibility
  only after the fresh proof. This tests control admission, not private-origin relay.
- [x] Verify distinct session/exporter context, no duplicate owner, both socket
  releases, worker exit and exact cleanup ticket confirmation.

## Task 4 â€” Complete the remaining local lifecycle checks

- [x] Reuse existing backoff, retry, clock rollback, stale cleanup, saturation and
  revocation tests; add only missing boundary compositions from S4-02 through S4-07.
- [x] Test fresh-source unavailability during reconnect and revocation before fresh
  acceptance: neither reconnect nor a clock update clears a retained denial.
- [x] Keep registration lease, authority lifetime and application-work deadline
  separate. Do not introduce a new grace period or reinterpret revocation enums.
- [x] For credit-blocked/active application work, locate the existing actual owner
  before proposing native integration. If only the model exists, leave that native
  gate OPEN and surface the Stage 4/Stage 5 boundary; do not claim model PASS as wire proof.

## Task 5 â€” Verification, demo and evidence

- [x] Run exact new regressions, affected Go/Rust targets and existing seven local
  live cases; then the applicable Python neighbors. Avoid repeated full suites
  when source/coverage has not changed.
- [x] Use complete isolated test materialization if sparse input is missing, with
  original Git bytes and current edits; use a separate Git index for isolated checks.
- [x] Wire the deterministic regression into the existing CI profile and test its
  selection. Keep live sockets opt-in under the existing runner resource limits.
- [x] Extend existing README/presentation facilities with an English phase summary
  and raw JSON evidence; do not build another dashboard or runner.
- [x] Record commands/cwd, base SHA plus dirty source hashes, binary hashes, fixture
  identity, assertion counts, failed attempts and independent cleanup results.
- [x] Perform one focused correctness/security review; fix demonstrated defects,
  rerun affected checks and record the final matrix in the existing evidence record.

## Acceptance and stopping rule

The reconnect increment is complete only when S4-01/02/03/06/07 pass at their
declared native/live boundaries and the demo reproduces them without real lease waits.
The whole Stage 4 is complete only when every roadmap gate has applicable evidence;
unimplemented native active-work or credit handling cannot be replaced by a model
result. No production/B2B readiness, real commissioning, VM evidence or Stage 5
private-service relay is implied. A genuine missing runtime/contract boundary is
reported for a decision rather than silently expanding implementation scope.


## Local execution receipt â€” 2026-12-01

This completes the approved **local control reconnect increment**, not the entire
Stage 4 or an application-traffic demo. No VM, benchmark, commit or push was used.
Base: `ae778a2608bbbd50a38723e608908880b16f432c` plus the uncommitted patch.
Evidence root: `C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local`.
`manifest.json` binds final source/binary hashes, complete diff and retained runs.
`checkout-verification.json` compares relevant test materialization against current
source or original Git blobs; original counter vectors were not regenerated.

| Check | Result | Retained record |
| --- | --- | --- |
| Go exact new regression; tagged connector + CBOR neighbors | PASS | `go-expiry-component`, `go-component-neighbors` |
| Native storage / authority after focused review fixes | 86 / 56 PASS | `review-regressions-green` |
| Existing seven real loopback cases + new reconnect | 8 PASS | `live-eight-case-final` |
| JSON reconnect presentation | PASS, seven phase objects | `live-json-final`, `trace.jsonl` |
| Python model/federation/timer neighbors | 161 PASS | `python-lifecycle-neighbors` |
| Existing native CI selection / frozen Cargo pins | 2 PASS | `ci-selection` |

Each named run has `.json` command/limits/exit/cleanup metadata and `.log` output.
Both test-owned connection sockets and the gateway UDP endpoint are released;
the Go worker exits, native owner count is zero and supervisor container removal
is independently confirmed. No lease-duration sleeps are used. A bounded socket
release probe waits for Quinn's background endpoint driver, not for lease expiry.

Retained negative evidence: `native-reconnect-red` lacked the new APIs;
`live-build-1` exposed a missing trait import; `live-reconnect-first` exposed an
existing socket-release receipt that had to be consumed; `live-eight-case-matrix`
exposed asynchronous endpoint release. `review-regressions-red` reproduced wrong-
gateway cleanup and subsecond signed-clock rollback. These failures were not
removed or converted into skips. Exact gateway-instance binding and an unrounded
microsecond lower-bound check fix the two review defects; the scoped re-review
found no remaining important issue. Time gaps and revocation remain latched.

Existing automatic CI selection already collects the new Go/native tests; no
extra profile or dependency is needed. Local selection checks do not claim a
hosted CI run. All live sockets remain explicitly opt-in.

**Remaining boundary:** S4-04/S4-05 still need the explicit binding between
Connector registration and existing application-stream/credit ownership. Stage 5
depends on Stage 4; implementing the private-origin relay is not a prerequisite
for these lifecycle checks. Existing model tests such as
`test_c11_no_pending_queue_when_slot_occupied`, `test_one_active_slot_and_early_completion`
and `test_deny_blocks_new_use_but_keeps_authorized_active_work` passed, but are not
native traffic evidence. Do not mark the entire Stage 4 complete. The next scoped
plan must compose these gates with existing stream/credit ownership through an
explicit local bridge, rather than create a second owner or treat registration
as application authorization. VM work remains
outside this authorization.


## Focused review and next local step â€” 2026-12-01

**Review outcome:** No additional confirmed code defect in the reconnect diff.
Reviewed both gateway authority call sites, exact cleanup retirement, retained
scope/session binding, signed-time replacement, the Go lifecycle test and both
sides of the local worker exchange. Earlier review fixes and original negative
runs remain intact. This review assumes the existing one-service, serial,
development-only harness, not multi-tenant/runtime readiness. No source-code
change or repeated full native run was warranted.

**Concrete correction:** The earlier follow-up wording made Stage 4 depend on
Stage 5, although the roadmap explicitly orders Stage 5 after Stage 4. The
remaining prerequisite is the registration-to-work binding, not private-origin
forwarding. Only this local plan is corrected; the roadmap contract is unchanged.

### Existing pieces verified before new implementation

| Component | Reuse | What it does not establish |
| --- | --- | --- |
| `client/nbsr-go-client/internal/session/credit.go` | Existing 64-slot, one-use credit window, generation binding, exhaustion and refill | Connector-registration ownership or its typed revocation mapping |
| `client/nbsr-go-client/internal/session/application_stream.go` | Existing pending/accepted/closed stream owner, P2D admission and cancellation | An approved conversion from registration eligibility to application permission |
| `crates/nbsr-transport/src/connector_registration.rs` and `connector_genesis_provider.rs` | Exact owner generation/session, signed fixture authority, expiry and retained cleanup | Application stream, work-grant or completion-grace authority |
| `nbsr/connector_control_model.py` | Existing independent admission/work/request deadlines and typed denial expectations | Native enforcement or cryptographic work grants |
| `deploy/isp-federation-poc/origin-connector/main.go` | Existing bounded legacy GET/CIDR forwarding adapter for later Stage 5 | CRP registration, TS/SC credit or an active-work owner |

The legacy adapter was inspected from `HEAD` because its files are sparse;
no sparse settings or protected checkout files were restored. Its fixed fixture
name/port and stdio entrypoint must not be described as a native Connector bridge.

New baseline command (provisioned host Go, offline, supervised):

```powershell
$env:GOTOOLCHAIN='local'; $env:GOPROXY='off'; $env:GOSUMDB='off'; $env:GOMAXPROCS='2'
go -C C:/Users/bajra/Documents/Codex/2026-11-28/nbsr-connector-stage3/client/nbsr-go-client test ./internal/session -run 'Test(StreamCredit|ConcurrentStreamCredit|ApplicationStream)' -count=1
```

Result: **PASS**. The saved `review-existing-session-credit.json/.log` in the
existing evidence root records the actual bounded invocation and exit. These
component tests prove reuse candidates, not the missing composition. No native
reconnect or live matrix was rerun: implementation bytes still match the prior
verified source manifest.

### Proposed next increment: local registration-to-work binding

**Recommended, not yet a new approved authority contract:** Add a narrowly scoped
local conformance bridge alongside the existing owners. Reuse the Go session
manager for stream/credit accounting and the existing native registration test
provider for registration observations. Keep any cross-process test coordination
explicitly private fixture IPC; it must not become an authenticated wire permit.
Do not alter the frozen transport implementation or assign new protocol fields.

Alternatives rejected for this increment: using the Python model alone would not
exercise native ownership; implementing the Stage 5 origin relay first reverses
the roadmap dependency and adds unrelated HTTP/network behavior.

The bridge contract must specify these checks before implementation:

1. New work requires both a currently eligible exact registration owner and an
   independent application permission. Registration ACCEPT alone grants no work.
   Bind the service and registration session/generation to the exact existing
   TS/SC generation, service handle, authority generation and credit reservation;
   stale callbacks cannot target a successor.
2. Keep registration admission expiry separate from original application/request
   deadlines. Any completion grace must be an explicit named fixture profile,
   never a new global default inferred from the lease. Existing tests remain the
   semantic oracle; a fixture work permission is labelled as such.
3. Deny-new-use prevents fresh work, refill/selection/renewal where applicable;
   existing independently authorized work remains within its original bounds.
   Terminate-active-use cancels the exact affected owner. No numeric conversion
   between Core and federation enforcement values is allowed.
4. Reuse the real configured credit and quota limits; do not substitute a new
   single-slot counter for the 64-credit session window. Saturation must reject
   without hidden queues or duplicated ownership.
5. Release registration/session resources only after all exact dependent work
   and cancellation cleanup is confirmed. Injected cleanup failure retains visible
   ownership and blocks successor takeover. No ambiguous work replay.

Concrete proposed fixture: reuse `lifetime_rig` / `fixture-profile` from
`tests/test_connector_control_model.py`: admission expiry 16, independent work
expiry 40, requested deadline 50 and six-second completion grace. Expiry at 16
withdraws new use; the admitted work deadline becomes `min(50, 40, 16+6) = 22`.
A late poll cannot move 22. These are logical fixture values, not runtime policy.
The separate native registration fixture keeps its own accepted lease bounds.

The current session manager closes a service channel when its application
authority becomes invalid (`reserveApplicationAdmission` and `CreditSnapshot`).
Therefore registration-only deny-new-use must not be implemented by invalidating
that application authority: doing so would also close still-authorized work.
The proposed bridge adds the registration admission gate before credit reservation
and retains the independent application-authority checks unchanged. Termination
uses existing exact-owner cancellation/close paths and their cleanup result.

Execution order after that mapping is reviewed:

- [ ] Pin the exact binding and independent work-permission fixture in tests.
- [ ] Exercise idle, connecting, credit-exhausted and accepted work against both
  enforcement modes, using deterministic clocks and existing cancellation APIs.
- [ ] Add only the missing bridge behavior; keep the native provider, stream
  owner and credit ledger as their respective sources of truth.
- [ ] Run the exact regressions, affected session/connector checks, then the local
  two-session scenario where the bridge is actually exercised. Preserve component
  versus real-wire evidence and independent cleanup counters.

**Decision boundary at proposal time (subsequently approved below):** Approve the local bridge and independent named work-
permission/grace fixture mapping above before introducing that new cross-owner
security boundary. This is not a need for credentials or VM access. Until then,
S4-04/S4-05 remain OPEN; no Stage 5 dependency, production readiness or whole-stage
closure is claimed. Commit/push and VM work remain outside this task.


## Approved bridge implementation tasks

User approved the local binding proposal. Implement sequentially in the current
worktree, with existing offline caches and bounded supervision. No publication.

- [x] Add failing `TestDevelopmentRegistration*` tests in the existing session
  package using its real Manager and fixture wire/authority helpers.
- [x] Add a private optional channel admission gate at reservation, credit refill
  and final commit. Ordinary channels retain their existing behavior.
- [x] Add the explicitly build-tagged `connector_development` registration/work
  bridge. Pin exact channel identity, registration generation/session and service;
  keep independent work permission and deadlines; retain failed cleanup ownership.
- [x] Exercise deny/terminate, pending admission, saturation, stale callbacks,
  clock rollback, exact expiry and cleanup retry. Run focused tests then session
  neighbors and race/vet where provisioned.
- [x] Record source scope, test evidence, CI selection and complete diff. Keep
  fixture observations distinct from a cryptographic cross-process binding.


## Local bridge implementation receipt â€” 2026-12-01

The approved **local conformance binding** is implemented in
`client/nbsr-go-client/internal/session/registration_work_development.go`, selected
only by `connector_development`. Registration and independent work permission are
explicitly named `DevelopmentRegistrationFixture` and
`DevelopmentWorkPermissionFixture`. They are supplied fixture observations, not
an authenticated registration-to-stream wire permit. No production constructor
installs the private optional channel gate.

The existing session Manager remains the stream/pending/credit owner. The gate
checks before reservation, explicit credit allocation/refill, and final admission
commit. It pins the exact SC snapshot (service, TS/SC/authority generations and
handle) and registration session/generation. One fixture service/registration
owner is allowed per manager; its generation, denial and observed-time floor
survive channel cleanup. No second quota ledger was introduced.

Registration-only expiry/deny withdraws new admission without invalidating the
application authority. The six-second named fixture grace is anchored to the
actual expiry/effective denial, cannot restart on repeated polls, and is capped
by original work/request deadlines. Termination, failed time confidence or
application-authority invalidity marks **all** affected streams failed before any
external cleanup can block. Explicit polling remains required for timed effects.

Failed stream or channel close retains ownership and denies replacement. An
allocated stream returned together with an opener error still reaches its
ownership callback. In-flight opening retains the pending record until its
caller returns; a failed close then remains retryable. Direct TS teardown cannot
bypass a guarded channel's cleanup. The unchanged unguarded channel paths remain
covered by their normal tests.

### Verification and retained failures

Evidence: `C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local`.
Each run below has `.json` command/limits/exit/cleanup metadata and `.log` output.
The bridge manifest and complete diff are new artifacts; earlier manifests,
patches and failed outcomes remain unchanged.

| Check | Result | Run |
| --- | --- | --- |
| New binding/lifecycle regressions | 15 top-level component tests PASS, with negative binding subcases | `bridge-mapped-race-final` |
| Complete tagged session package, race detector | PASS | `bridge-mapped-race-final` |
| Default session and proxy neighbors | PASS | `bridge-default-and-proxy` |
| Tagged session vet | PASS | `bridge-vet-final` |
| Explicit CI selection and neighboring profile contracts | 3 PASS | `bridge-ci-selection` |
| Two native TLS sessions composed with Go work ownership via private fixture IPC | PASS, both workers exit and owned=0 | `bridge-native-mapped-final` |
| Existing seven cases plus composed reconnect/work case | 8 PASS | `bridge-eight-case-final` |

The new tests cover exact expiry, finite grace, late denial, final-admission races,
64-credit exhaustion, refill denial, independent application authority, rollback,
old callbacks, duplicate/replayed owners, pending cancellation and failed cleanup.
`bridge-red` retained the absent-API failure; `bridge-green-first` a type mismatch.
`bridge-boundaries-red` proved duplicate-owner and failed-open cleanup gaps;
`bridge-inflight-red` proved early release of a still-running opener.
`bridge-review-red` proved the blocking-cleanup sibling-I/O defect and successor
bypasses of explicit denial/time floor. Each was corrected and rerun. One focused
review and scoped fix review found no remaining Important/Critical issue in the
reviewed changes. No existing test expectation was weakened. CI's expected
module/tag set adds the new explicitly approved tagged client-session command.

Reproduction from repository root, with provisioned offline toolchain/cache and
the existing bounded supervisor (no sockets or VM needed for these commands):

```powershell
$env:GOTOOLCHAIN='local'; $env:GOPROXY='off'; $env:GOSUMDB='off'; $env:GOMAXPROCS='2'
go -C client/nbsr-go-client test -tags connector_development ./internal/session -run TestDevelopmentRegistration -count=1
go -C client/nbsr-go-client test -race -tags connector_development ./internal/session -count=1
go -C client/nbsr-go-client test ./internal/session ./internal/adapter/proxy -count=1
go -C client/nbsr-go-client vet -tags connector_development ./internal/session
python -B -m pytest -q -p no:cacheprovider tests/ci/test_ci.py -k 'quick_profiles or connector_offline_suites or local_registration_work'
```

**Evidence boundary:** These tests exercise the actual Go ownership/credit code
with fixture application wire and application-authority helpers. The existing
real two-session Rust/Go loopback harness now optionally starts the client-session
work fixture via `NBSR_STAGE4_WORK_TEST`. It sends the exact verified native owner
(service/session/generation/expiry) over private IPC, waits for work admission,
and withholds native cleanup confirmation until work cleanup completes. At first
lease expiry, new credit is denied while independently authorized work remains
bounded; observed transport loss then explicitly closes that work. The second
native registration binds a fresh work owner in the same work-worker process.

This is composed native-registration evidence with a local work fixture, NOT a
cryptographically authenticated stream permit or real application traffic through
QUIC. S4-04/S4-05 now have local component conformance; the native R2 revocation-
to-work-event wire path and actual application data plane are still outside this
receipt. Private-origin delivery remains Stage 5. No new VM trial, frozen wire
allocation, authority contract, commit/push or benchmark action occurred.

Additional retained failures: `bridge-native-build` rejected CRLF shell input;
its LF correction built successfully in `bridge-native-build-lf`.
`bridge-native-two-session` rejected a mismatched synthetic application grant.
The worker now reuses the existing test authority's exact grant convention and
selects the current SC wire instead of the first (retired) fixture wire. The old
worker binary is preserved as `binaries/go/work-bridge-first`. The corrected
composition and the complete eight-case matrix passed. Original control-only
binaries/manifests were not overwritten.

To include the work bridge in the existing local reconnect command, first build
an additional test worker for the same platform as Rust, under the existing
supervisor/cache limits:

```powershell
# Set NBSR_STAGE4_WORK_TEST to a task-owned absolute output path first.
go -C client/nbsr-go-client test -tags connector_development -c -o $env:NBSR_STAGE4_WORK_TEST ./internal/session
# Keep NBSR_CONNECTOR_GO_TEST pointing to the existing interop worker.
$env:NBSR_STAGE3_CASE='reconnect-after-expiry'
$env:NBSR_STAGE4_OUTPUT='json'
cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1 --test connector_stage3_live -- --ignored --exact native_go_rust_commissioned_control --nocapture --test-threads=1
```

On this host the worker was cross-compiled with existing cached Go dependencies:
`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`.
The native binary ran in the existing pinned Linux image with `--network none`;
only container-local IPv4 loopback was used. Exact commands and image digest are
in the retained run JSON. Successful runs verify both child exits, gateway socket
release, bridge work/session counters and independent supervisor removal.


Final service-mapping check: registration service identity and Core ServiceDigest
remain separate fields. `DevelopmentWorkPermissionFixture` explicitly maps
`RegisteredService` to `ServiceDigest`; the gate verifies both against the native
observation and SC snapshot respectively. The regression accepts a deliberate
non-identical pair and rejects either mismatched side. This is a named fixture
mapping, not a production authorization derivation or a 32-byte identity cast.
The native IPC worker keeps its existing Core service/grant fixture unchanged.
`bridge-service-mapping-red` retained the missing explicit-mapping API failure;
`bridge-mapped-race-final`, `bridge-native-mapped-final`, and `bridge-vet-final`
verify the final mapping. The eight-case matrix's seven unchanged cases do not
start the work worker; its reconnect case was rerun with the final worker. The
pre-mapping worker is retained as `binaries/go/work-bridge-pre-mapping`.

Final artifacts: `stage4-registration-work.diff` (complete uncommitted patch),
`bridge-manifest.json` (base/source/binary/patch hashes and command outcomes), and
`bridge-native-mapped-final.log` (public fixture trace). Earlier evidence remains
unchanged. No broad suite or hosted CI success is inferred from these runs.


## Stage 4 final local revocation composition

User authorized continued local tests and remaining Stage 4 work. Reuse the
existing R2 verifier and the same optional work-worker IPC, without new signed
fixtures, wire allocations, VM work or publication.

- [x] Recheck current session/credit regressions and race behavior.
- [x] Add semantic deny/terminate work-event dispatcher tests; reject numeric or
  unknown effects without mutation. Exercise idle, connecting, credit-blocked,
  active and failed-active-close states using the existing manager/fixtures.
- [x] Forward only the result of native verified R2 application to that worker;
  reject tampered evidence first and retain native ownership until work cleanup.
- [x] Run the 3 R2 modes across 5 states on real local control TLS, then existing
  cases, affected package checks, one focused review and final gate accounting.
- [x] Keep native signed source verification, private fixture event handoff and
  simulated application transport distinct in the closure decision.


## Final local receipt (2026-12-01)

All applicable gates of the approved **local development conformance profile**
are satisfied. This does not close the roadmap's non-fixture runtime integration,
Stage 3 production commissioning, or B2B readiness. No runtime constructor installs
this development gate. Application QUIC delivery and authenticated registration/
revocation-to-application wiring remain unproven; private-origin relay is Stage 5.
Do not replace these boundaries with an unqualified whole-stage closure claim.

| Gate | Final local evidence and limit |
| --- | --- |
| S4-01 | Two real control TLS sessions, verified fresh native registration, same Go work owner manager via private fixture IPC; expiry denies new credit before reconnect. |
| S4-02 | Old proof/session/ACCEPT, stale callbacks and successor denial/time-floor regressions pass; no ambiguous application replay. |
| S4-03 | Existing tagged connector retry/backoff budget and reconnect suite passes, using logical clocks and exact retained cleanup. |
| S4-04 | 3 native signed R2 fixtures x 5 work states = 15 PASS. States: idle, application admission connecting, credit-blocked, active, failed active close. Earlier connection phases retain component/model coverage; this is not native pre-registration transport-revocation evidence. |
| S4-05 | Actual Go manager saturates 64 credits, configured 4 pending admissions and 8 streams; excess requests allocate neither hidden queue entries nor credits. |
| S4-06 | Native clock/currentness negatives plus temporary-source-outage work regression; original work deadline remains finite, a fresh successor is possible after temporary outage, and prior explicit revocation remains latched. |
| S4-07 | Child exits, socket release, native exact ticket and Go counters checked; failed close retains ownership until explicit successful retry. |

Only the result of successfully verified/applied native R2 evidence crosses the
private test IPC. A tampered signed copy rejects before the valid event, preserving
native ownership. Semantic event labels reject unknown/numeric values without
mutation. Existing fixture controller/normal records terminate active use;
emergency records deny new use. These are observed fixture effects, not a new
universal mapping of governance roles. Native cleanup confirmation follows work
cleanup. Temporary outage uses a separate withdrawal entrypoint and cannot clear
an already retained revocation.

Evidence root:
`C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local`.
Base is `ae778a2608bbbd50a38723e608908880b16f432c` plus the complete dirty-source
manifest and patch; the base SHA alone does not identify this implementation.

| Check | Result | Retained run prefix |
| --- | --- | --- |
| Full tagged client session, race | 72 top-level PASS; 2 opt-in worker entrypoints skipped here and exercised by live harness | `stage4-final-session-json` |
| Default session/proxy | PASS | `stage4-final-go-default` |
| Tagged connector/CBOR, complete isolated input copy | PASS | `stage4-final-go-interop-complete` |
| Tagged client session vet | PASS | `stage4-final-vet` |
| Native R2/work matrix and existing control cases | 15 + 8 PASS; cleanup confirmed | `stage4-final-23-cases` |
| Native storage / authority components | 86 / 56 PASS | `stage4-final-native-components` |
| Python lifecycle/authority neighbors | 163 PASS | `stage4-final-python` |
| Selected CI command contracts | 3 PASS | `stage4-final-ci` |

Formatting and `git diff --check` pass. One focused review and the scoped outage
follow-up found no remaining Important findings. No contract or test expectation
was weakened. This is local evidence, not hosted CI success.

Preserved negative attempts: `stage4-r2-dispatch-red` and `stage4-outage-red`
show absent APIs before implementation. `stage4-final-go-interop` failed because
the sparse worktree omitted committed CBOR input; the same suite passed from the
isolated complete copy. `stage4-complete-inputs.json` verifies 40 exact inputs,
including original Git counter vectors; vectors were not regenerated. An initial
formatting command used the wrong cwd; final gofmt and Cargo formatting checks
were subsequently run against the correct files and passed.

Exact executable commands, limits, elapsed times and cleanup are retained in each
run's `.json`; output is in its `.log`. For the complete 23-case local matrix,
replay `stage4-final-23-cases.json`'s command under the existing `bounded.py`
supervisor with a new task-owned container name. `run-stage4-final.sh` selects the
retained hash-verified binaries and uses the pinned cached image with network none.
`stage4-final-manifest.json` binds source, binaries, results and
`stage4-final.diff`; earlier manifests and failed attempts remain unchanged.
No SSH, VM, deployment, benchmark, commit or push occurred.


## Runtime handoff assessment (2026-12-01, local-only continuation)

User requested completion of local work and a stop before VM testing. Inspection
found a contract boundary, not a missing VM environment. Earlier conversational
wording that implied only runtime wiring/tests remained was incomplete: the
approved development binding cannot simply be promoted into runtime authority.
Current changed Go/Rust bytes still match `stage4-final-reviewed-manifest.json`;
`stage4-runtime-boundary-source-check.json` records that check. Existing passing
results are retained; no unchanged expensive suite was rerun.

### Exact reuse candidates and missing boundary

- `client/nbsr-go-client/internal/session/registration_work_development.go`:
  existing ownership gate, separate application authority, generation/session
  checks, expiry/drain, revocation and cleanup. Its public inputs explicitly say
  fixture; `DevelopmentWorkPermissionFixture` supplies the service mapping.
- `client/nbsr-go-client/streamclient/streamclient.go`: existing concrete-wire
  adapter exposing P2D ownership, but no verified Connector registration input.
  `NewOwnedChannel` uses supplied identities and a fixed clock/gate; it is not
  evidence of dynamically verified Connector authority. Inspected exact HEAD
  blob because this file is excluded by the sparse worktree; did not restore it.
- `client/nbsr-go-client/demo/internal/client/transport_wire.go`: existing
  `wirepeer` QUIC opener/refill adapter, also inspected from HEAD. Reuse this
  transport behavior in a future composition; do not build another stream ledger.
- `crates/nbsr-connector-stage3/Cargo.toml`: native verifier/registration consumers
  are integration-test targets, not an exported operator runtime library.
- `docs/protocol/registries/connector-registration-development-v1.json`:
  `runtime_authorized=false`, `live_trust_authorized=false`; CONNECTOR_REGISTER
  explicitly excludes application admission. README documents the separate
  development ALPN and absent production imports. Preserve these allocations.

### Recommended next contract, PROPOSED / NOT IMPLEMENTED

Prefer a gateway-local join of two independently verified results, avoiding a new
client-visible registration permit. Registration is an additional negative gate;
it never creates application authority. Keep the existing application authorization
and P2D protocol unchanged. A network-carried permit is the larger alternative
and would require its own authenticated encoding/replay/provenance specification.

Before runtime implementation, approve the gateway-local join boundary and identify
which authenticated configuration/authority record binds the registration service
identity to the application ServiceDigest and destination gateway. Equal byte
lengths, fixture mappings or unverified configuration are insufficient evidence.
Do not select or invent a signer purpose, record schema or transport allocation
in implementation. This missing authority mapping is the current decision blocker.

The proposed join would retain exact gateway/provider instance, registration
session/generation, service mapping revision, and application channel generation.
It would reject wrong binding, stale registration or invalid application authority
before credit reservation and again at final admission. Independently verified
application policy supplies request/authority bounds and finite completion grace;
registration does not invent them. Native R2 effects target this exact owner;
unknown effects reject. Actual disconnect/expiry withdraw new use, while only the
applicable verified terminate effect or independent work bounds terminate work.
Fresh registration cannot clear retained revocation or clock failure. Cleanup keeps
pending opens/streams and the exact native ticket until their owned resources have
confirmed closure. No registration/credit/stream authority survives by replay.

### Local work after that boundary is approved

1. Materialize only the necessary existing adapter sources in the isolated copy,
   including current dirty files; preserve sparse checkout and frozen source pins.
2. Connect the native owner to existing gateway application ownership under the
   approved mapping; keep fixture source selection explicit during development.
3. Replace simulated application wire in the composed scenario with the existing
   QUIC adapter. Use logical time and a bounded task-owned loopback sink; no private
   origin relay or VM is required. Keep source authenticity and test source identity
   separate from real socket evidence.
4. Prove no request/credit on expired or mismatched ownership; require a fresh
   verified registration after reconnect; rerun R2/outage/quota/cleanup cases on
   that path. Add negatives for mapping revision, channel replacement, stale event,
   and attempted application authorization from registration alone.
5. Run affected package/race checks and one focused review; retain exact source and
   binary hashes, commands, before/after outcomes and child/socket/owner receipts.

### VM gate, NOT AUTHORIZED / NOT READY

VM testing remains blocked by the local authenticated runtime binding above and
requires separate user authorization. Do not run the current local-only work IPC
worker remotely or remove its remote-mode rejection to obtain a pass.
After local runtime acceptance, use the existing pair runner with reviewed support
for that same path and verified binaries; no parallel replacement runner.

PASS requires: first verified registration permits independently authorized work;
expiry/disconnect denies new use with zero sink requests for denied attempts;
reconnect alone stays denied; fresh verified registration restores eligibility;
R2 modes, outage, stale events and saturation retain their exact policy and quota
semantics. Logical-time advancement must not become runtime clock bypass.
FAIL includes any premature admission, duplicate/ambiguous request replay, stale
owner acceptance, swallowed close error, or missing cleanup evidence.

Cleanup must verify both owned workers exited, task listeners released, native
owner/ticket and pending/stream/credit counts reconciled, and only task-owned
staging removed on both hosts. An injected failed close must first retain visible
ownership, followed by explicit successful retry; absence of a receipt is not zero.
Keep failures and source/binary manifests. No VM, benchmark, commit or push is
part of this local assessment; whole-stage closure remains open.


## Corrected binding plan (supersedes the missing-mapping decision blocker)

Documentation inspection found the existing F61/NOR binding and Tranche 6 digest
rule. No new identity scheme, signer purpose or client-visible permit is needed.
The previous assessment's claim that an authority mapping must first be invented
was too broad. Reuse the verified NOR canonical name and stable Service ID;
derive the Core digest from that canonical name, never from the Service ID.
References: connector-outbound-profile.md sections Recommended exact logical
binding and Keep route admission separate; wp8-federation-v0.1-schema-requiredness.md
Wire types and identifiers; tranche6-implementation-status.md Implemented scope.

Approved local next steps: retain the verified name/service association in the
native bootstrap result; pass it through the existing explicitly fixture IPC;
validate canonical-name/digest consistency using Go's existing resolution helper
before binding real Manager ownership. Preserve all currentness, exact owner,
independent application authority and cleanup checks. Add mismatch regressions,
then rerun affected components and the native composed matrix. This step removes
the arbitrary mapping from the composed development path; it does not convert
fixture IPC into an authenticated remote permit or install a production runtime.


### Verified-name binding implementation receipt

Implemented the corrected local plan. `VerifiedServiceName` is constructed only
AFTER existing native NOR/delegation/request verification; its fields are private.
The exact signed name and Service ID are retained, with SHA-256(name bytes) as
Core digest. This accessor deliberately does not mean current eligibility: native
owner/currentness checks and independent application authority remain mandatory.
No pinned signature/genesis helper or frozen registry was changed.

Both native reconnect and R2 work handoffs now carry that association. Go's
`BindDevelopmentNamedRegistration` uses the existing resolution canonicalizer and
digest derivation, requires exact already-canonical spelling, service/registration
identity, channel digest and permission digest, then calls the existing ownership
gate. The independent test application grant uses the derived digest; it remains
an explicit fixture rather than a signed production permission. Previous component
fixtures remain available, while the native R2 worker requires the new mapping.

The prior request for a newly invented mapping/issuer is withdrawn. Remaining
work is composition with authenticated application transport/runtime and its
existing admission evidence, not a new identity design. This receipt removes
arbitrary name/digest mapping from the composed local fixture only. Do not claim
real application QUIC delivery or Stage 4 runtime closure from these results.

Evidence root remains `C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local`:

| Check | Result | Run prefix |
| --- | --- | --- |
| Missing native/Go binding APIs before implementation | Expected FAIL, retained | `stage4-binding-native-red`, `stage4-binding-go-red` |
| Exact name-binding regression, positive + 6 mismatches | PASS | `stage4-binding-go-green-fixed` |
| Tagged session package with race | PASS | `stage4-binding-session-race` |
| Resolution/session/proxy neighbors | PASS | `stage4-binding-go-neighbors` |
| Tagged session vet | PASS | `stage4-binding-go-vet` |
| Exact native binding regression | 1 PASS | `stage4-binding-native-focused` |
| Complete native storage/authority-provider target | 87 PASS | `stage4-binding-native-storage` |
| Native three R2 modes x five states plus eight control cases | 23 PASS, cleanup confirmed | `stage4-binding-23-cases` |

`stage4-binding-go-green` retained a test teardown error: closing a transport
before its owned channel returned session error 25. The new regression was fixed
to close its exact channel first, then the transport; production cleanup was not
weakened. One focused review checked extraction-after-verification, immutable
identity vs eligibility, no implicit application grant, mismatches before ownership
mutation, and existing cleanup paths. No remaining Important issue identified in
this increment. Formatting and diff checks pass. Existing historical evidence and
unrelated dirty work were preserved.

Reproduction: use the existing repository-root commands above for tagged session
race/vet; add `go -C client/nbsr-go-client test ./internal/resolution ./internal/session ./internal/adapter/proxy -count=1`.
The exact cached native build and run commands, image digest, resource limits,
worker/binary hashes and cleanup results are in `stage4-binding-manifest.json`.
`run-stage4-binding.sh` replays the local matrix with its matching retained binaries.
`stage4-name-binding.diff` includes the complete uncommitted work for review.
No VM, SSH, deployment, benchmark, commit or push occurred.


## Real QUIC application-wire increment (local development only)

Reused `wirepeer.Dial/OpenApplication`, the existing `streamclient` owner and
session Manager, native registration provider, TLS fixture and original Rust
P2D preface decoder. No second credit ledger, wire allocation, dependency or
production authority path was added. `NewOwnedChannel` retains its prior defaults;
its small private construction helper allows the build-tagged development wrapper
to inject logical time. The wrapper uses one Manager across retire/reopen so
registration generation/time/denial floors remain retained. Unbound Open and
Reopen before cleanup fail closed; stale-owner rebinding is covered by regression.
This wrapper is a serialized harness API, not a new concurrent operator runtime.

The separate demo-module worker sends actual application bytes through Go QUIC to
Quinn over IPv4 loopback. Each of two native registration sessions has one real
application QUIC connection. After a matching P2D preface, the named echo fixture
returns the exact fixed payload. The client asserts no transport opener invocation
before registration or after lease expiry; Rust rejects an unexpected extra stream.
Existing work survives registration-only expiry within its independent bounds and
becomes unusable on explicit retirement. Fresh verified native registration is
required before the second request. Actual control/application sockets, owned
workers, temporary PKI and Manager stream/pending/channel/session counts are checked.

**Important scope:** application authority, Core TS/SC binding and the server's
one-request admission context are supplied fixtures. The receiver reuses the
actual P2D decoder but does not execute full destination RouteGrant/PoP admission.
The application QUIC connection is separate from the connector control connection;
no reverse-stream protocol is inferred. Native identity/registration observations
still cross private fixture IPC. These are real payload/TLS/cleanup results, not
production authority, private-origin relay, full runtime wiring or Stage 4 closure.
R2's 15-state matrix remains the earlier application-wire fixture evidence; it was
rerun unchanged, not relabelled as real application QUIC revocation coverage.

Tests, all through the existing bounded supervisor:

| Check | Result | Evidence prefix |
| --- | --- | --- |
| Development constructor absent | Expected build FAIL | `stage4-quic-owner-red` |
| Expiry/cleanup/reopen/stale-owner regressions plus tagged session | PASS with race | `stage4-quic-owner-final-race` |
| Default streamclient regressions | PASS | `stage4-quic-owner-default` |
| Tagged streamclient vet | PASS | `stage4-quic-owner-vet` |
| Native reconnect + real application QUIC | PASS, two payloads, all cleanup confirmed | `stage4-quic-live-cleanup` |
| Existing 15 R2 + eight control cases | 23 PASS | `stage4-quic-23-neighbors` |

Retained failures and specific corrections:
- `stage4-quic-live-first`/`stage4-quic-live-diagnostic`: existing MemoryRegistry
  checks synthetic credentials against wall time, which differed from native
  logical time. Only the development credentials now explicitly span both clocks;
  registration/application permission deadlines and production defaults are unchanged.
- `stage4-quic-live-fixed`: QUIC implicitly exposes reserved stream 0 before
  application stream 4. The fixture retains stream 0 and validates stream 4;
  it does not invent a control handshake or relax the P2D stream binding.
- `stage4-quic-live-final`: payload succeeded but immediate port rebind failed.
  Reused the existing bounded asynchronous socket-release probe; PASS now follows
  actual successful rebind. Earlier failures/binaries/scripts remain retained.

One focused review checked pre-bind refusal, retained Manager ownership, exact
name/digest association, separate application permission, default-constructor
behavior, bounded private IPC/PKI, QUIC/P2D reuse and cleanup. No remaining Important
finding in this scoped increment. No VM, SSH, deploy, commit, push, Lab or benchmark.

Reproduction uses the complete isolated source copy at
`C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/checkout`:

```powershell
# Provisioned offline environment and existing bounded supervisor remain required.
go -C client/nbsr-go-client test -race -tags connector_development ./streamclient ./internal/session -count=1
go -C client/nbsr-go-client test ./streamclient -count=1
go -C client/nbsr-go-client vet -tags connector_development ./streamclient
# Worker must match the native binary's platform; select a task-owned absolute path.
go -C client/nbsr-go-client/demo test -tags connector_development -c -o $env:NBSR_STAGE4_QUIC_WORK_TEST ./internal/client
# NBSR_CONNECTOR_GO_TEST is the original connector worker. Do not set NBSR_STAGE4_WORK_TEST simultaneously.
$env:NBSR_STAGE3_CASE='reconnect-after-expiry'
cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1 --test connector_stage3_live -- --ignored --exact native_go_rust_commissioned_control --nocapture --test-threads=1
```

The saved `run-stage4-quic-cleanup.sh` and `stage4-quic-live-cleanup.json` replay
exact verified Linux binaries in the existing pinned cached image with network
none. `stage4-quic-manifest.json` binds sources, original decoder/adapter inputs,
binaries, commands and `stage4-quic.diff`. No new dependencies were downloaded.
Next local composition must exercise independent destination admission/RouteGrant
and the applicable R2 effects over this real wire before any whole-stage claim.
VM validation remains a separate authorization and is not a substitute for that work.


## Direction review: compose admission, do not expand the echo fixture

Read-only code review confirms that the QUIC increment is a useful transport/
cleanup regression, but is not the right implementation root for full admission.
Its receiver decodes a P2D preface and writes ACCEPT under supplied channel context;
it does not verify RouteGrant or session proof. `streamclient.fixedGate` likewise
is supplied authority, not the ACP/RouteGrant verifier. Preserve these measured
results; do not promote either fixture into the runtime admission decision.

Reuse the existing integration instead:
- Go `demo/internal/client/secure_route.go`: mapped resolution -> AcquireRoute ->
  Transport Session -> verified Service Channel -> Application Stream.
- Go `demo/internal/client/transport_wire.go`: exact RouteGrant and actual TS proof
  through `wirepeer`, including service/grant-binding rejection.
- Rust `admission.rs` / `session.rs`: destination RouteGrant signature, exact PoP,
  identity, port/transport, lifetime and replay checks. Preserve federated-v2
  admission/attestations where selected; do not substitute the v1 route path.
- Rust `quinn_adapter.rs::accept_credited_session_stream`: authenticated connection
  match, P2D context, serialized authorization and tracked-stream ownership before
  ACCEPT. `tests/stream_credit_integration.rs` supplies its existing live harness.
- `demo/internal/client/full_e2e_test.go` supplies the client assembly; reuse the
  admission setup, not its private-origin/backend scope for this Stage 4 test.

The essential missing check is destination enforcement of the exact live Connector
owner, in addition to independently valid application authority. Source-only
refusal proves cooperative-client behavior; it cannot establish destination
rejection when a client attempts a credited stream after registration expiry.
The combined check must share the serialized admission decision with ownership
commit, including time/revocation changes during a pending admission. A one-time
preflight before an awaited network operation is insufficient. Determine the
smallest existing hook before editing transport sources; retain frozen source pins
and prepare a separately reviewed successor if a pinned implementation must change.

Recommended next implementation sequence:
1. Assemble existing signed test authority, real Core HELLO/ROUTE PoP and credited
   admission in the isolated local harness. Align service/name/digest and destination
   through existing verified records; do not mutate frozen vectors or cast IDs.
2. Join native registration ownership at destination selection/admission and retain
   the exact owner generation/connection through cleanup. Keep independent work
   authority and registration admission lifetimes separate.
3. On that same real wire, run positive/reconnect, bad signature/proof, wrong service/
   destination/channel, stale registration, and the three R2 fixture modes. Force
   expiry/revocation while admission is pending; count sink deliveries, not just
   local errors. Include a caller that attempts wire admission despite a local deny.
4. Verify old callbacks cannot affect a successor, denied attempts deliver zero
   payloads, failed cleanup retains ownership and successful cleanup leaves zero
   children/sockets/streams/credits. Retain source/binary hashes and negative runs.

All these integration checks can be developed locally. Two-host behavior remains
separate VM evidence and needs explicit authorization; it is not required to find
or fix the local admission gap. No new credentials or customer deployment data
are needed for the development profile. Keep Stage 4 runtime closure open until
this composed admission path and its applicable revocation tests pass. This review
changed documentation only; existing tests were not rerun or upgraded in scope.


### Gateway admission implementation plan

User approved local implementation of the destination registration + RouteGrant/PoP
join. Add an isolated native target with a local dev-dependency on the unchanged
transport crate; no frozen transport source/manifest change. Reuse the existing
signed native authority fixture and Core signed-grant/proof primitives. Gateway
admission must sample currentness/time and the exact owner at commit, after any
pending network read, with no await between final checks and mutation. Retain
negative runs, cover valid/wrong proof/wrong grant/wrong name, expiry and verified
R2 before commit; assert zero destination allocation/delivery on denial. Preserve
independent application validity and native cleanup ticket ownership. Review once,
run affected tests locally, and leave VM/production activation out of scope.


### Native destination admission slice — 2026-12-01

Implemented the synchronous registration/RouteGrant/PoP join in the isolated
`connector_gateway_admission` target. The adapter calls the unchanged transport
`DestinationAdmission::admit_route_open`; immediately before candidate reservation
it checks the exact native gateway instance/owner, eligibility, conservative
registration expiry, current authority, durable publication and trusted time.
The signed application name digest and canonical service must match the native
verified service identity. Invalid application proofs do not invalidate a valid
registration. Revocation, expiry and failed cleanup never imply released ownership.

This is explicitly Core-v1 component composition with supplied session/issuer and
destination mapping. The adapter is test-only. It does not yet connect authenticated
HELLO, federated-v2 admission, or Quinn credited P2D acceptance to the same decision;
zero candidate allocations are measured, not zero backend deliveries. The earlier
QUIC echo evidence remains separate. Stage 4 runtime closure remains open.

Validation in the complete isolated copy at
`C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/checkout`:
- `connector_gateway_admission --test-threads=1 gateway_admission::`: **9 PASS**.
- Full `connector_gateway_admission --test-threads=1`: **96 PASS**, no ignored tests.
- Named fixture generator `--check`: PASS; Ruff format/check: PASS.
- Source-copy equality, unchanged transport verifier/build files and lock review:
  PASS. Only the existing local transport package was added; no external dependency
  version/checksum changed. Compilation used `--locked --offline`.
- Reviewed signature/PoP rejection, exact owner/instance binding, uncertainty-window
  expiry, retained R2 denial, cleanup ownership and mutation ordering once.

Cases include valid grant/proof + replay, corrupt signature, corrupt PoP, validly
signed wrong name digest, registration expiry while a request is pending,
controller/normal/emergency signed R2, wrong gateway instance, cleanup in progress,
and clock loss. Logical clock advancement uses no real sleeps. Shared fixture
cleanup verifies unconfirmed cleanup cannot release ownership, then confirms the
exact ticket and checks the owner is absent.

Retained negative evidence: initial missing API compile, missing test imports/map
key mismatch, and a real **5 PASS / 1 FAIL** run exposed an exact-length byte helper
incorrectly applied to variable-size grants. The correction bounds grant bytes and
keeps the original cryptographic verifier. Final run artifacts and hashes are in
`stage4-gateway-manifest.json`; every owned test container reports cleanup confirmed.
The offline lock metadata attempt failed on an uncached irrelevant platform package;
no download occurred and the subsequent locked/offline target build succeeded.

Reproduce with the existing resource-supervised commands stored in
`stage4-gateway-reviewed-build.json`, `stage4-gateway-reviewed-focused.json` and
`stage4-gateway-neighbors.json` beside the manifest. The equivalent Cargo selection
is `cargo test --release --locked --offline --manifest-path
crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1
--test connector_gateway_admission -- --test-threads=1`; provisioned cache and
cleanup-inclusive limits remain required. No VM, benchmark, commit or push ran.


### HELLO/P2D integration boundary review — proposed, not implemented

The next step cannot safely be a wrapper that checks registration and then awaits
`AuthenticatedConnection::accept_credited_session_stream`. The existing method in
`crates/nbsr-transport/src/quinn_adapter.rs` awaits the stream and complete P2D
preface, then calls `SharedControlSession::update` to authorize credit and track the
stream before ACCEPT. That final update has no native-registration hook. Existing
`ControlSession::authorize_credited_stream` rechecks Core channel authority twice,
but neither check samples the Connector owner/provider. Native authority held only
by an external preflight can expire or be revoked during the preceding waits.

`begin_session_drain` is not an equivalent replacement: it drains the entire
transport session and deactivates its datagrams. Mapping every registration expiry
onto that operation would introduce session-wide policy and alter independent
application work semantics. Similarly, fabricated Core ROUTE_REVOKE messages must
not stand in for verified native R2 delivery.

Concrete recommended successor, pending boundary approval:
1. Add a narrowly scoped guarded destination P2D admission entry point in the
   existing Quinn adapter. Reuse the existing decoder, connection binding, Core
   authorization, credit consumption, stream tracking, rejection and cancellation
   cleanup. Core authorization remains mandatory regardless of the additional guard.
2. Acquire an exact-owner native admission guard after the complete preface arrives
   and inside serialized admission. Retain exclusive native ownership through the
   existing credit/stream commit; release it before any ACCEPT write awaits.
   Define and test one lock order. No lock spans network I/O. Rejection and panic/
   cancellation paths must retain the existing cleanup behavior.
3. Keep the existing unguarded entry point for its existing callers; the composed
   Connector path must exclusively select the guarded entry point. Do not advertise
   the old entry point as registration-enforcing. Preserve independent active-work
   authority/grace; registration expiry blocks new admissions, not automatic kills.
4. Extend the existing local harness with actual HELLO exchange and received
   RouteGrant/PoP, then credited P2D on that authenticated connection. Reuse original
   Core fixtures/test PKI primitives and the named native authority fixtures.
5. Tests: positive payload, pending preface crossing logical expiry, verified
   controller/normal/emergency R2 before commit, no payload for denied opens, exact
   cleanup, then a freshly verified registration/new connection succeeding after
   expiry. Assert stale owner/callbacks cannot affect the successor. Record actual
   sink payload counts and stream/credit/socket cleanup; no real-time expiry waits.

Authority boundary: `docs/protocol/registries/core-v0.2-receive-ack-drop-overlay.json`
currently pins this adapter to SHA-256
`088ce7bc101a5ab0f045fbc68d439e82c516d4cdef0644f92057a8297acb8806` at source commit
`2cc01bede62b43535ef5f69e241e8d9e79bc9b26`. AGENTS.md requires later pinned-source
changes to have their own reviewed versioned authority and forbids refreshing an
older overlay in place. Therefore the proposed hook must be developed/reviewed as
a successor; historical pins remain unchanged. No successor is activated here.

Decision needed: approve this additional serialized admission hook and preparation
of its separately reviewed source-authority successor, locally and without
commit/push or activation. This is approval of a transport-boundary design change,
not VM execution, federated-v2 semantics, runtime authority or Stage 4 closure.

This review changed documentation only. No new HELLO/P2D implementation or live
trial ran; the preceding 9/96 PASS results remain historical component evidence.


### Approved guarded HELLO/P2D implementation — local evidence

The user approved the final P2D guard and preparation of the source-authority
successor. Implemented the narrow guarded entry point in the original Quinn
adapter: after complete preface reception, acquire an additional guard under the
shared session lock, retain it through mandatory Core authorization and stream
tracking, and drop it before ACCEPT I/O. The original entry point delegates with
its original Core-only behavior. No benchmark caller or workload was changed.

The native composition holds the exact provider/gateway borrow across the commit;
its fixture has one serialized current-thread authority coordinator. There is no
await while holding the session/native guard. A live test checks the borrow is
released before payload I/O. The gateway mapping adapter now accepts the actually
received ROUTE_OPEN through ControlSession, reusing its signature/PoP validation;
it does not reserve a second standalone candidate in the composed path.

Actual loopback mTLS, HELLO/EDGE_HELLO, signed RouteGrant/PoP, ROUTE_ACCEPT and
credited P2D run on the same application connection. Commissioned authority,
issuer/session keys and Connector registration-control transport remain explicitly
named development fixtures. This does not combine the prior Go/Rust registration
wire trial into one new end-to-end run, nor establish federated-v2 or deployed
commissioning authority.

Measured scenarios: initial application delivery; receiver pending before P2D open
then logical registration expiry (zero delivery, unchanged destination credit and
no live stream); exact native cleanup; fresh registration on connection 2 with new
session/generation; new application TLS/HELLO/P2D connection delivering again.
Stale native owner and old cleanup ticket are rejected without altering the successor.
Controller, normal and emergency signed R2 each reject pending new P2D admissions
at the destination. These are pending stream-accept tests, not a claim of a separate
partial-preface delay test or an active-work grace/termination trial.

Final evidence at `C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local`:
- `stage4-p2d-reviewed-live`: **2 PASS**, six wire scenarios, **2 payloads delivered,
  4 denied opens with zero payloads**. All six listener sockets rebound after close.
- `stage4-p2d-all`: **98 PASS**, **0 ignored**, including both opt-in live tests.
- `stage4-p2d-transport-tests`: **12 PASS**, original transport suite included by
  path without copying its implementation or weakening its assertions.
- Each positive delivery waits for send ACK, explicitly releases both session stream
  owners and asserts no stream permit remains. Negative destination credit/replay
  snapshots remain unchanged. Shared native cleanup rejects unconfirmed completion,
  then releases only the exact successfully completed ticket. Every bounded run
  confirms its owned container is absent. Temporary PKI stays in memory.
- Fixture check, Ruff and Rust formatting, source-copy/draft hashes and diff whitespace
  checks pass. Builds use retained caches, `--locked --offline`, one build job,
  network-disabled local containers and the existing cleanup-inclusive supervisor.

Exact executed commands, source/binary hashes and cleanup are retained in
`stage4-p2d-manifest.json` and the named run JSON/log files. Run from the complete
checkout at `C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/checkout`
using the same supervisor and cache mounts. Cargo selections are:

```text
cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1 --test connector_gateway_admission -- connector_p2d:: --ignored --nocapture --test-threads=1
cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1 --test connector_gateway_admission -- --include-ignored --test-threads=1
cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1 --test connector_p2d_transport -- --test-threads=1
python -B -m scripts.check_connector_gateway_route_fixture --check
```

One focused review removed redundant standalone candidate admission from the live
path and added explicit stream-release assertions. No contract or historical
registry was weakened. The draft successor is
`docs/reviews/2026-12-01-connector-p2d-authority-successor.json`. It records the exact
new adapter bytes and inherited parent, now bound to immutable source commit
`469ee1153abeb4f8b55a288ce2c4d6a223cfd48d`; it is not active authority.
The candidate blob at that commit matches the retained 97,214-byte length and
SHA-256, and the parent overlay matches its retained hash and base-commit bytes.
Status is `PROPOSED_REQUIRES_FINAL_REVIEW`; `runtime_authority` remains `false`.
This source binding does not approve or install a new authority selector. The historical current-source pin intentionally does not cover
these new bytes. Activation needs its reviewed source commit/versioned authority
and selector change. No commit/push, VM, Lab 8765 or benchmark execution occurred.
Stage 4 closure and production readiness remain unclaimed.


### Local Go/Rust registration composed with guarded HELLO/P2D — 2026-12-01

This increment reuses `stage4::run` as `run_composed` and the existing P2D wire
helper. The new opt-in `native_go_rust_registered_p2d_reconnect` passes the exact
native provider and gateway populated by two actual Go/Rust registration TLS
sessions into the HELLO/RouteGrant/PoP/P2D receiver. It does not create a second
registered fixture and does not authorize application use through a boolean IPC
receipt. Test commissioning, issuer keys and the injected clock remain named
fixtures. Application TLS is Rust/Quinn on separate application connections;
this is not a Go application-wire or private-origin relay claim.

The test receives and rejects ROUTE_OPEN before registration on both control
sessions. After each verified ACCEPT it delivers one payload. In session 1 the
application receiver waits before P2D open; the control connection is closed,
then the logical lease clock advances. The final native guard refuses P2D with
zero delivered payload and unchanged destination credit. Cleanup has not yet
invalidated the owner, so that refusal is not supplied by a cleanup-only latch.
The existing cleanup ticket must reject unconfirmed completion, retain ownership,
and release only after confirmed Go exit/socket cleanup. Reconnection alone stays
unregistered; the second verified registration restores delivery. Listener rebind,
stream release and child exit checks remain mandatory.

CI wiring: the normal Rust profile now selects `connector_gateway_admission` and
`connector_p2d_transport`; the manual `connector-loopback` profile owns the Go
worker and runs the exact composed live regression. Its workflow fetches the
isolated crate's locked dependencies and verifies lock immutability. New hosted
execution is pending publication; local command selection is not hosted evidence.

The source authority is already active at `519586ade390b29cb6cb0bc23750e5ccd52f8fbf`.
That supersedes the earlier inactive-source-selector note, not the fixture/runtime
limitations. This increment changes no transport source authority or historical pin.

Evidence is retained under
`C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local`:
`stage4-composition.diff` is relative to the preserved pre-task local files;
`stage4-composition-manifest.json` binds final sources, binaries and run receipts.
The earlier dirty Stage 4 helpers are prerequisites and must be preserved when
reviewing/publicizing this increment. No commit/push or VM action is part of it.

Remaining: active-work revocation/grace, outage and saturation evidence is still
separate from this new application-wire lifecycle trial. The VM runner still needs
reviewed support and separate authorization. Stage 4 closure and production
readiness remain open; do not infer them from this local composition.


Final local checks for this increment: exact composed regression **1 PASS**;
whole composed target with `--include-ignored` **107 PASS, 0 ignored**; original
reconnect entry point **1 PASS**; selected CI contracts **7 PASS**. All three final
run receipts have exit 0, no abort and cleanup confirmed. Ruff, targeted Rust
formatting and workflow contracts pass. Retained CI RED shows the missing composed
command before wiring. No new dependency download or source-authority update ran.
Build logs retain pre-existing shared-module dead-code warnings; the unused import
in the touched P2D helper was removed. No hosted CI success is claimed for this diff.

Replay the final composed trial with the existing verified local image/binaries:
`python C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/replay-stage4-composition.py`.
The script validates both binary hashes, chooses a fresh owned container/evidence
name and invokes the existing bounded supervisor (network disabled). Its paths are
local evidence paths, not a portable deployment configuration.


### Local acceptance and publication gate — 2026-12-01

The composed control harness now applies controller, normal and emergency R2
records after actual Go/Rust registration while a real P2D receiver is pending.
Each case verifies the forged record fails first, the original registered owner
remains unchanged on that failure, the verified event denies new P2D use and no
denied payload is delivered. The same composed path checks loss of the trusted
time observation at renewal. Each of four cases first delivers one authorized
payload, then rejects P2D and completes exact native/worker/socket cleanup.

Final local verification: whole native composed target **108 PASS, 0 ignored**;
existing **15 R2/work states + 8 control cases PASS**; tagged Go session,
streamclient and proxy tests with `-race` PASS; neighboring `go vet` PASS;
**63 CI contracts PASS**. Exact commands and cleanup receipts are in
`stage4-completion-*.json/.log` under the existing evidence root. The source snapshot
and binary hashes are recorded in `stage4-completion-manifest.json`.

Preserved failures: the first tagged Go run in the sparse worktree could not find
committed `streamclient/mapped_test.go` helpers; the same test selection passed in
the complete input copy. The first historical work matrix used `work-r2-final`,
which did not accept the current observation; rebuilding the worker from the
current source as `work-completion` made the unchanged matrix pass. Earlier binary
receipts are not relabelled. The final worker build used cached dependencies,
GOOS=linux, GOARCH=amd64 and CGO_ENABLED=0, with GOPROXY disabled.

The existing extended workflow now also runs `connector-loopback` on scoped pushes
to the development branch, retaining manual selection for other extended suites.
It executes both exact composed regressions, uses a task-owned Go worker and has
no VM/SSH entrypoint. The ordinary Go profile also tests/vets tagged streamclient.
Hosted results must be recorded separately after publication.

Local S4-01/02/03/07 lifecycle checks are covered by the composed wire trial and
retained counter/owner/budget regressions. S4-04/05/06 retain the explicit layered
coverage: native verified-event/clock P2D admission plus Go work-state, outage,
credit/queue and failed-close tests. The active-work permission/grace bridge is
still development fixture policy, not a production runtime constructor or proof
that a Rust application stream has a native active-work termination binding.
This boundary is unchanged; do not turn a local conformance PASS into that claim.

Stop before VM work. The current remote runner's seven Stage 3 cases do not include
the Stage 4 two-session exchange, and the Stage 4 worker still rejects remote mode.
A reviewed remote-runner adaptation and separately authorized two-host trial are
required before any VM closure claim. Do not run the local IPC fixture remotely or
remove its remote rejection as a shortcut. Reuse the existing runner and retain
source/binary manifests, zero denied deliveries and exact cleanup criteria from
this plan. No VM readiness, whole Stage 4 closure or production readiness is claimed.


### 2026-12-11 two-host preparation: execution and process topology approved

Read-only SSH preflight verified both expected hostnames, eth1 addresses, uid 1001
and Linux x86_64. Available RAM was 3456 / 3485 MiB; /tmp filesystem free space
exceeded 25 GiB on both VMs. No staging, worker, privileged operation or benchmark
action ran. These are point-in-time observations, not trial/cleanup evidence.
Receipt: `C:/Users/bajra/Documents/Codex/2026-12-11/connector-stage4-vm-preflight/preflight.json`.

The user has authorized VM testing. The remaining prerequisite is implementation:
`vm_pair.py` still selects Stage 3 profiles; the Stage 4 Go worker rejects remote
mode, and `connector_p2d::pair` constructs both endpoints on loopback in one process.
Running those tests separately on each VM would prove platform conformance only.
The inspected source SHA is `e3aabdf8379ae9b7a7571cb6c649f325de6e1949`.

Two-host profile approved by the user on 2026-12-11:

1. Client VM: existing Go registration worker plus a Rust application-source worker
   reusing the existing HELLO/RouteGrant/PoP/P2D source path.
2. Server VM: Rust Gateway, one native provider/registered owner, destination guard
   and test payload sink. Both registration and application TLS cross the VM link.
   Do not substitute a second registered fixture or remote boolean authorization.
3. Extend the existing runner with an explicit versioned Stage 4 profile; preserve
   local-only and historical profiles. Define bounded phase-coordination messages,
   never authority messages, instead of forwarding local work-fixture IPC remotely.
   Keep credentials out of saved logs and retain only sanitized observations/hashes.
4. Pin source/binaries and exact role/test inventory; build locally from caches.
   Recheck resource headroom immediately before staging. Keep strict host verification,
   exclusive task directories, existing runtime limits and individual completion
   receipts for both client workers and the server worker. No global network/security
   changes, benchmark ports or unrelated process cleanup.
5. First test split workers locally with real sockets, including invalid/duplicate
   phases, stale session/owner receipts, timeouts and failed cleanup. Then test on
   both VMs: initial denial, verified registration/delivery, disconnect plus logical
   expiry/zero denied payload, reconnect still denied, fresh registration/delivery,
   three verified R2 negatives and trusted-time loss. Confirm every worker exit,
   listener release and native owner/ticket plus stream/credit accounting; failed
   cleanup retains ownership until successful retry. Preserve all failed attempts.

Supplied authority/time remain named development fixtures. The application source
is Rust, registration peer Go; this does not prove a Go private-origin relay or
native active-work termination/grace integration. Keep component-only work-state,
queue/saturation and outage evidence separate. The process topology is approved; VM test permission is already granted and is
not requested again. Status: preflight identity/resources PASS; two-host Stage 4 trial NOT STARTED.
Stage 4 closure and production readiness remain open.

### 2026-12-11 runner ownership change and transport prerequisite

Implemented locally: individual `registration` / `application` client receipts and
`gateway` server receipt in the existing runner. Historical callers retain the
`worker` receipt. Named roles are allowlisted, repeated named starts are rejected,
and cleanup requires every started worker's completion receipt before deleting
those receipt files. A failed check leaves cleanup unconfirmed. These unit tests
exercise orchestration contracts with mocked processes, not actual process reap.
No Stage 4 execution profile or split worker is enabled by this change.

A newly identified prerequisite blocks actual cross-host application traffic:
`crates/nbsr-transport/src/quinn_adapter.rs:1318` exposes `connect()` with a fixed
`127.0.0.1:0` local bind. `connect_at()` is private; the only exposed alternative
is `benchmark_connect_from()` behind `benchmark-harness` (line 1333). The isolated
connector crate deliberately does not enable that feature (`AGENTS.md`, lines 3-5).
The active `core-v0.2-connector-p2d-overlay.json` pins that adapter to SHA-256
`67705d73cc57a133ef5417a1ab04c1ba78150ec93cebb470398f7b92ed0b6a5c`
from source commit `469ee1153abeb4f8b55a288ce2c4d6a223cfd48d`.
This hash was checked against the current bytes; no adapter/registry edit was made.
Neither enabling benchmark helpers nor rewriting the existing pin is an approved
way to expose the Connector's cross-host source endpoint.

Recommended narrow follow-up for review:

- Introduce a separate opt-in Connector conformance entry point
  `connector_connect_from(config, remote, local: SocketAddrV4)` that delegates to
  the existing `connect_at`; keep `connect()` and all authentication/admission
  logic unchanged. Accept an explicit unicast local address only. The runner's
  profile must independently pin the approved client/server IPv4 addresses.
- Gate it behind a dedicated Connector conformance feature, not benchmark-harness.
  Review the isolated crate dependency/feature selection and its safety inventory.
- Prepare a new versioned source authority for the changed adapter/build inputs;
  preserve all historical overlays. Review before activation. This requirement is
  explicit in `docs/agents/AREA_GUIDANCE.md:79-80`.
- Then complete the already approved split-process runner, test it locally, and
  run the authorized five-case two-host matrix above with pinned artifacts and
  per-process cleanup. Do not report this prerequisite or the 34 runner unit tests
  as split-process/socket or VM evidence.

Decision still required: approve this dedicated Connector transport entry point
and preparation of its separate versioned authority for review. The topology and
VM test authorization do not need to be requested again. Stage 4 remains open.

### 2026-12-11 explicit-bind implementation, authority inactive

The user approved the dedicated Connector entry point and preparation of a
successor for review. `connector_connect_from` is implemented behind the opt-in
`connector-conformance` feature and delegates to existing `connect_at`, retaining
TLS authentication, ALPN, peer identity, exporter and application-admission paths.
Default `connect()` is unchanged. Non-unicast local IPv4 selections fail before
socket creation; an occupied address fails without fallback. No dependencies or
lock files changed. The isolated test crate forwards only the dedicated feature.

The new review draft is
`docs/reviews/2026-12-11-connector-connect-from-authority-successor.json`.
It identifies exact uncommitted source/build/test bytes and inherits the active
P2D authority. `source_commit` remains null, `runtime_authority` false. No registry,
selector or historical dependency-safety pin was updated. Their current-source
checks must continue rejecting these candidate bytes until separate activation.

Local tests use temporary PKI and loopback sockets, including explicit local
127.0.0.2 binding, wrong identity/CA, invalid local IPs, occupied-port rejection
and socket cleanup. Existing handshake tests run unchanged via a temporary test
target in the isolated build snapshot; this avoids unrelated auto-built binaries.
The first broader handshake command timed out during unrelated compilation;
that attempt and its successful container cleanup remain retained. This is not a
split-process or VM result. The approved split runner and two-host matrix remain
pending after source-authority review. Stage 4 is still open.

Evidence: `C:/Users/bajra/Documents/Codex/2026-12-11/connector-connect-from-review/`.
Original bounded build logs: `C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/connector-connect-01.log`
through `connector-connect-04.log`, with matching supervisor JSON receipts.

### 2026-12-11 activation approved, immutable source prerequisite pending

The user approved successor activation and continued local preparation, with
results required before commit. Approval is recorded in the existing review
package. This does not manufacture a source commit: the implementation remains
uncommitted, so the previously reviewed immutable-source activation requirement
is not yet satisfied. The draft keeps `source_commit: null` and
`runtime_authority: false`; existing authority registries and selectors are
unchanged. Do not use the base SHA as the new implementation's identity.

Next dependency: review this local result, then create the separately authorized
signed implementation commit, verify its canonical Git bytes, and bind the new
versioned authority to that SHA without refreshing historical pins. Publication
is separate from obtaining a local immutable commit. The runner's split-process
Stage 4 profile and actual cross-VM application flow are not implemented by the
explicit-bind API alone; their local tests and two-host evidence remain pending.
No VM trial, Stage 4 closure, commit or push occurred in this preparation step.

### 2026-12-11 signed source, successor and split-process local acceptance

Implementation commit `77033aafe1a7fbea92d97bc10f3878f6c8570209` was created with
SSH signing and DCO sign-off. `git verify-commit` succeeded with the independently
supplied local public key and expected signer identity. No push occurred.
The separately versioned connector-connect overlay now binds that commit's exact
Git bytes, inherits all historical authority, and explicitly replaces only the
adapter, public export, transport feature manifest and isolated build manifest.
The old registry files/hashes remain unchanged. The current source gate selects
`assert_connector_connect_core_overlay`; historical P2D validation still rejects
the new adapter. The original Stage 3 dependency pins remain recorded separately
from the explicit successor selection. No commissioning/runtime authority follows.

Local split-process trials reuse the existing runner with Go registration plus
Rust application source and Rust gateway processes. The gateway retains the single
native provider/registered owner. Actual TLS, HELLO, signed RouteGrant/PoP and final
P2D admission run across process boundaries. Private supervisor messages coordinate
phases only. Registered negative cases assert that the native final guard actually
ran, released its borrow before payload I/O, issued no stream permit and retained
credit accounting. Both application sockets are rebound after close. Registration
cleanup retains the exact ticket until confirmation; each worker must exit zero.

All five final cases passed: reconnect-after-expiry (two delivered payloads, one
expired P2D rejection, two unregistered-route denials), r2-controller, r2-normal,
r2-emergency and renew-clock-loss (each one positive delivery followed by zero
negative deliveries). Named authority/time fixtures remain explicit. Original
local composed regressions also passed. The first final build reached the 95-second
supervisor boundary during collection; it remains a failed attempt with verified
cleanup. Its repeated build completed within the same bounds and produced the same
native binary hash. Sparse-checkout missing-input failures remain recorded; exact
Git blobs were materialized in the isolated snapshot for successful reruns.

Evidence and before-commit diff:
`C:/Users/bajra/Documents/Codex/2026-12-11/connector-stage4-split-final/`.
Verified artifacts and per-case manifests:
`C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/split-artifacts/`.
The runner/activation follow-up remains uncommitted; manifests bind HEAD plus exact
current source hashes, not merely the source commit. No VM was contacted.

VM execution plan (requires fresh authorization; five separately bounded runs):

1. From this worktree, recheck each manifest with `vm_pair.py --repo . --artifacts
   <artifact-directory> --stage4-case <case>`. Do not record new hashes to hide drift.
2. Fresh read-only preflight verifies known client/server identities, addresses,
   unprivileged uid, x86_64 and required free RAM/disk. Stop on mismatch or pressure.
3. Add `--run-vm --evidence <new-directory>` for the selected case. Only exact
   task-owned /tmp staging is created; artifact SHA-256 is checked before execution.
4. PASS requires exact ordered phase/results, zero denied payload deliveries,
   fresh registration after reconnect, actual native guard checks, all three worker
   exits zero, source/listener socket release, owner/stream cleanup and removal of
   both task-owned staging roots. Any missing, stale, duplicate, timed-out or failed
   receipt is FAIL. Missing worker exit evidence or unexpected staging entries
   leaves cleanup explicitly unconfirmed; do not delete unrelated files/processes.
5. Preserve failures and full sanitized evidence. Do not alter Lab 8765, benchmark
   work, network configuration, host trust or credentials to obtain a pass.

Status: prepared local matrix passed; VM preflight/trials NOT RUN in this step.
Stage 4 is not closed. Rust application/Go registration fixture conformance does
not establish a Go private-origin relay, native active-work grace/termination
integration, real commissioned authority or production readiness.

### 2026-12-11 two-VM execution and formal closure review

**5/5 PASS on the development fixture profile.** The Go registration worker and Rust
application source ran on the client VM. The Rust Gateway on the server VM used the
same native registration owner for application admission. The Gateway verified the payload at the sink on each positive phase. A zero
records refusal at route or stream admission before payload delivery. The reconnect phases were initial unregistered
use, verified registration, expiry, reconnect alone, and fresh verified registration.
Each remaining case measured delivery before and after the named event.

| VM case and retained receipt | Payloads delivered per phase | Result |
|---|---|---|
| [reconnect-after-expiry](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/reconnect-after-expiry/result.json) | 0, 1, 0, 0, 1 | PASS |
| [r2-controller](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/r2-controller/result.json) | 1, 0 | PASS |
| [r2-normal](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/r2-normal/result.json) | 1, 0 | PASS |
| [r2-emergency](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/r2-emergency/result.json) | 1, 0 | PASS |
| [renew-clock-loss](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/renew-clock-loss/result.json) | 1, 0 | PASS |

The signed implementation base was `77033aafe1a7fbea92d97bc10f3878f6c8570209`.
Each result embeds the manifest for the tested working tree, including the
uncommitted runner changes. Both VMs verified their staged binaries by SHA-256.

| Binary | SHA-256 |
|---|---|
| `go-connector` | `da1fee302173835c209c484da884cee368be0be2eb4394fa98cb3892d3f2d25d` |
| `rust-stage3-live` | `8e8e9b4c6d320742c8969e6e07e74a2bf2d883120596fa6190828bba9222f0db` |

Across the five runs, all 15 worker exits were zero. Each run reported released
sockets and zero remaining native ownership. Both task staging directories were
removed and independently checked for absence after each run. For R2 emergency,
the first independent server check timed out during SSH banner exchange. The
runner's cleanup succeeded and the read-only retry confirmed absence on both hosts.
[Preflight](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/preflight.json) |
[Matrix summary](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/summary.json) |
[Emergency cleanup retry](C:/Users/bajra/Documents/Codex/2026-12-11/stage4-vm-954e5df8/r2-emergency/postflight-retry.json)

**Closure assessment.** The reconnect and fresh-registration VM gate has passed.
S4-02 replay, S4-03 retry bounds and S4-07 exact cleanup retain their existing
local regressions. The five VM runs add successful cleanup evidence for S4-07.
The whole-stage stopping rule above still requires evidence at the following
runtime boundaries:

- **S4-04 / S4-07:** Bind already-admitted application work to its native owner
  and verify each R2 mode on the credited stream, distinguishing denial of new
  use from termination of active use. Check the separate completion-grace bound
  for work already admitted when registration expires. Include failed close retaining ownership and explicit
  successful retry. The retained 15-case work-state matrix covers the fixture bridge.
- **S4-05:** Exercise queue, stream and credit saturation on that composed path.
  Reuse the tested Go limits (64 credits, 4 pending admissions, 8 streams)
  and verify excess work allocates nothing.
- **S4-06:** Verify independent deadlines for in-flight work through outage and
  recovery, including stale events and a retained explicit revocation. The VM
  clock-loss result establishes denial of new use.

Retain the existing S4-01 through S4-03 evidence. Attach the outstanding
integrated receipts to S4-04 through S4-07 before recording whole-stage closure.
The five successful VM cases already have retained evidence. Private-origin relay
belongs to Stage 5. **Stage 4 remains open.**

### S4-04 / S4-07 local credited-stream cleanup after `713c7ace`

The existing [active R2 loopback log](C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/active-r2-local-final.log)
covers the controller and normal signed fixtures terminating an active P2D
response and the emergency fixture denying new use while the response completes.
Those cases use the Rust native owner. The Go/Rust application worker receives
registration observations over private fixture IPC.

The local QUIC worker now also exercises a failed close at registration expiry
plus the six-second fixture grace. Run the existing QUIC reconnect case with
`NBSR_STAGE4_CLOSE_RETRY_FIXTURE=1` to inject one send-side close failure
before the underlying QUIC close. The timer interrupts the pending read.
The failed stream retains its accounting, release and reopen fail, and a later
clock advance does not retry. An explicit close on the same stream succeeds.
Both the ordinary close and injected failure case passed, with zero final
owners and both session sockets released in each run.
[Run log](C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/s407-close-retry.log) |
[Supervisor and cleanup](C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/s407-close-retry.json).

The local `registered_active_stream_r2_cleanup` run with
`NBSR_STAGE4_QUIC_WORK_TEST` covers the combined R2 case. The Go worker
reads the first reply byte on a credited QUIC stream before Rust verifies
the signed fixture event. The worker receives the resulting effect and exact
registration over private harness IPC while that response is outstanding.

Controller and normal termination each failed the first close through the
named fixture. One failed stream and its byte accounting remained. Release,
replacement and new admission were rejected. Advancing the clock left the
close count at one. An explicit close on that stream released ownership.
For the emergency deny-new-use fixture the response completed and new work
was rejected. Each case confirmed zero owners and socket release.
The two expiry controls also passed. The earlier five VM cases did not
exercise this composed boundary.
[Local run](C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/r2quic-local.log) |
[Command and cleanup](C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/r2quic-local.json).

A deterministic Go regression pauses an already-dispatched timer during
authority validation and resumes it after R2 termination has failed to close
the stream. The queued callback and a repeated termination must retain the
same stream object and its assigned credit. Explicit stream close releases
both. Manual cleanup polling retains its existing retry semantics.
[Pre-fix failure](C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/r2review-red.log) |
[Race regression](C:/Users/bajra/Documents/Codex/2026-12-01/connector-stage4-local/r2review-final-regression.json).

### Two-VM active application stream and peer disconnect

Base `00b18f3b3a7cc2b899e3506973575eab328a781c` plus the local runner changes. The Rust verifier and Go
application owner share the client VM. Signed development R2 fixture effects
reach the owner over private local IPC. The application stream uses real QUIC
and mutual TLS between the two VMs. The responder verifies the client address,
certificate, stream 4 and credit slot 0. The client reads one response byte
before the case-specific action.

| Case | Observed outcome |
| --- | --- |
| Controller and normal | R2 rejected new work. The injected first close failed, one failed stream remained owned, and release and replacement were refused. An explicit retry on the same stream closed it and released ownership. |
| Emergency | R2 rejected new work and the active response completed. |
| Disconnect | After the client acknowledged the first byte, the remote peer issued QUIC CONNECTION_CLOSE. The same stream reported remote application error 0x5344. One stream was still accounted for before explicit cleanup. No R2 event or injected Close failure was used. |

All four final runs passed with both supervised workers exiting zero. Both UDP
ports and staging directories were checked after each passing run. Independent
read-only checks confirmed the absence of the recorded ports and all six trial
roots. Two earlier attempts are retained: a staging timeout before the controller
test and an SSH postflight timeout after the normal-case functional receipt.
The successful retries used the original cleanup-inclusive runtime bound.

The matrix covers these S4-04/S4-07 cases. Stage 4 remains open for the other
acceptance boundaries, including S4-05 saturation and S4-06 outage/recovery.
[Results, binary hashes and independent cleanup](../../reviews/2026-12-11-stage4-two-vm-active-stream.json) |
[Artifacts and reproduction](C:/Users/bajra/Documents/Codex/2026-12-11/r2-quic-vm-00b18f3b/REPRODUCE.md).

### S4-05 and S4-06 local pair rehearsal

The same Stage 4 pair runner executed five cases over loopback in isolated
Linux containers. The native registration verifier, Go work owner and QUIC
application peer ran as separate processes with development authority.

| Case | Required and observed result |
| --- | --- |
| S4-05 saturation | While the first response was active, the fifth pending admission and ninth active stream were refused without another wire open or change in ownership. The peer verified slots 0 through 63 on distinct QUIC streams. Admission 65 was refused without a wire open. |
| S4-06 temporary outage | An injected source withdrawal before lease expiry refused new work. The first response completed. Fresh verified registration admitted work again. A stale withdrawal targeting the previous registration was rejected. On the second stream the last read blocked one tick before the outage grace deadline and was interrupted at the deadline. |
| Outage plus R2 controller, normal, emergency | The three native verified fixture effects retained their semantics during outage. After retirement, rebinding a named fresh-shaped candidate on the same manager was rejected in all three cases. |

All five rehearsals required both supervised workers to exit zero and checked
application UDP socket release. An initial saturation run exposed a responder
dropping receive handles early. The retained failure and successful rerun are
listed in the [local evidence record](../../reviews/2026-12-11-stage4-local-bounds.json).
The remaining two-host gate is these five cases with recorded preflight,
verified binaries, worker exits, UDP postflight and staging cleanup on both
hosts. Existing two-host reconnect and active-stream receipts remain applicable.
Stage 4 stays open pending the two-host results and formal evidence review.


### Final two-VM closure review

**Stage 4 is closed for the Connector development profile.** All five final cases passed with the same Go and Rust executables used in the local pair rehearsal. The source identity is base `d8f12bbeff73df363fb61c17f62a7991fc9a347c` plus the retained working-tree input inventory. The [closure record](../../reviews/2026-12-11-stage4-two-vm-closure.json) binds the executable hashes, manifests, individual results and independent postflight.

| Gate | Accepted evidence |
| --- | --- |
| S4-01 / S4-02 / S4-03 | Retained native and two-VM reconnect results cover expiry, fresh verified registration and refusal of old authority. The deterministic local regressions cover old proof/session/ACCEPT and the exact retry budget. |
| S4-04 / S4-07 | The earlier [active-stream pair runs](../../reviews/2026-12-11-stage4-two-vm-active-stream.json) cover peer disconnect and R2. In the final outage matrix, controller and normal termination retained the credited stream after an injected close failure until explicit retry. Emergency denied new work while the active response completed. All three rejected a replacement candidate after revocation. |
| S4-05 | The remote QUIC peer verified 64 distinct credit slots in one epoch. Attempts beyond four pending admissions, eight active streams and 64 credits were rejected. The owner checked for extra opens and accounting changes. |
| S4-06 | A named source withdrawal preceded lease expiry. The first response finished, fresh verified registration restored admission, and the prior session's stale withdrawal was rejected. The blocked read on the second stream ended at its exact logical deadline. |

One initial saturation attempt timed out during transfer before worker startup. Both staging directories were removed. The five successful runs reused verified compressed copies in a task-owned transfer directory on each VM. Each trial independently checked the unpacked binary hashes, both workers exited zero, and the runner checked the application UDP ports and staging cleanup. A final independent SSH check on each host confirmed absence of all six trial roots, task working directories and seven recorded UDP ports per host. Both transfer directories were also removed and independently checked.

The development profile uses signed fixture authority, private local IPC and an injected application-side source withdrawal. Production commissioning, B2B readiness and Stage 5 private-origin relay remain outside this decision.
