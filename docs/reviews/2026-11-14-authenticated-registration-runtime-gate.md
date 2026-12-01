# Authenticated registration: runtime decision gate, 2026-11-14

Status: recommendation only, no runtime or wire-contract authorization.

## Actual boundary after the new evidence work

| Available | Still not established for connector runtime |
| --- | --- |
| Native exact signature primitive; signed purpose14 KAR fixture; bounded signed NOR/direct-delegation verification | Provenance/currentness of the supplied signer roots and the complete governing dependency closure |
| Native normal-revocation verification and connected negative owner effects under supplied test trust | Positive admission with all applicable controller, normal3/5 and emergency2/5 paths authenticated and enforced |
| Offline registration verifier binds request/peer/session/dependencies and test revision | Real resolver, authenticated freshness producer and serialized runtime commit |
| Offline configuration validates logical reference names | Opening and authenticating trust_ref/registration_policy_ref/registration_authority_ref |
| Local persistence/reopen and injected clock checks | Independently trusted nonregressing restart floors, crash/power-loss scope, approved real clock uncertainty |

The new native chain checker is a real verification prerequisite, not evidence
that those runtime columns are closed. Historical matrix paragraphs saying signed
positive KAR is absent are stale; the underlying governance obligations remain.

## Source evidence

- `crates/nbsr-transport/src/connector_registration.rs:34-44`: test-compiled
  synthetic Decision and Authority seam; future runtime must supply sealed
  verified authority. Lines321-329 and404-412 check/recheck decisions, but do not
  themselves establish the authenticity of their provider.
- `crates/nbsr-transport/src/connector_authority.rs:369`: registration_ready returns
  false; verify_normal_event begins at394. The preceding provider setup uses
  supplied reference inventories, not independently provisioned genesis trust.
- `deploy/single-instance/README.md` at HEAD: CONFIG_VALID_OFFLINE, ready:false,
  references_verified:false; no references opened, no provider/store selected.
- `docs/reviews/2026-10-11-registration-provider-contract-proposal.md` at HEAD:
  controller-only superseded; complete governing closure/currentness and trusted
  nonregressing restart required; signature success alone cannot issue a permit.
- `docs/reviews/2026-10-11-registration-full-model-acceptance.md` at HEAD:
  threshold policies, time/retention/cleanup/replay obligations remain separate.
- `nbsr/connector_registration_authority_offline.py::_evaluate`: existing exact
  policy/peer/delegatee/session/counter/record inventory binding provides the
  reference behavior; it explicitly assumes fixture trust, revision and freshness.

Some docs/config files are sparse-checkout omissions and were inspected with
`git show HEAD:path`; they were not restored or edited.

## Reconciliation with the approved Go client ACP boundary

This reconciliation inspected tracked sources at
`d6376d8279763dd57daaad21ea8ca43de8a90367`, including sparse paths through
`git show`. It is source inspection, not a new execution of historical acceptance
checks. Client mechanisms and connector governance are distinct scopes.

### Already decided and reusable, not open architecture choices

- `docs/architecture/production-go-client/tranche2-identity-authority-control-plane.md`
  records the approved enrolled Source Operator ACP boundary, bounded freshness
  polling rather than per-stream checks, and durable signed ACP generation floors
  plus mandatory fresh enrolled-ACP validation after restart. No live authority
  is restored. TPM is optional defense-in-depth, not a universal requirement.
- `docs/protocol/tranche2b-acp-wire-semantics.md` freezes only RouteGrant Acquire,
  Renew and Freshness. It does not define connector registration. Authenticated
  outer results do not replace independent verification of inner artifacts.
- `client/nbsr-go-client/internal/authority/http_provider.go` implements the bounded
  enrolled-operator HTTP/2/TLS1.3 transport; `runtime.go` resets readiness and obtains
  fresh identity-bound validation before ready; `restart.go` loads the floor,
  rejects regressions, and calls StoreHigher before publishing freshness.
- `client/nbsr-go-client/internal/authority/source_operator_runtime.go` exposes
  explicit bootstrap, enrollment, authority, signer and transactional-idempotency
  seams. These are reusable mechanisms, not a connector authority backend.

### What completion evidence does and does not establish

`docs/protocol/tranche2b-implementation-status.md` records 3R-C completion within
its transport/enrollment/runtime scope, including real HTTP/2 lifecycle evidence.
Its durable enrollment-identity and idempotency storage evidence must not be
relabelled as durable ACP generation-floor storage or production freshness proof.

In `client/nbsr-go-client/internal/authority/types.go`, GenerationFloorStore.Load
requires distinguishing authenticated pristine absence from deletion, rollback or
uncertain loss after a floor existed. Its comment explicitly reserves durable
adapters for later. A whole-repository tracked Go search for StoreHigher found
only the non-test implementation in `internal/authority/floor.go`:
MemoryGenerationFloorStore, expressly fixture/test storage without production
durability. Searches for generation/durable-floor references in tracked Go, Rust
and Python found no separate implementation of that ACP floor. This is a scoped
source-search finding, not proof that no differently named persistence exists.

`internal/authority/runtime_test.go` uses that memory store with
runtimeCheckpointVerifier, which supplies fixture freshness claims. Real transport
and lifecycle orchestration therefore do not demonstrate a production signed
freshness verifier or durable floor surviving a real process/storage restart.

The separate `docs/reviews/2026-10-11-inclusion-persistence-design.md` does describe
local watermark/primary persistence and recovery. It requires an independently
supplied expected digest, does not fsync the parent directory, and does not turn
restoring two old valid files into independently detected rollback. It is not the
missing ACP generation-floor backend or a complete connector freshness source.

## Next substantive connector runtime gate

Do not reopen the approved client choices above. Define only their justified
applicability and the remaining connector-specific binding before implementing a
positive provider. Reuse existing reference names, signed objects, Option C and
approved governance mappings; do not allocate a replacement format by assumption.

The narrow unresolved questions are:

1. Which existing authenticated artifact and provisioned trust context supplies
   the complete connector governing dependency inventory, current revision and
   nonregressing denial/lineage floors? Bind the exact connector/service/operator/
   peer key/profile and preserve controller, normal3/5 and emergency2/5 semantics.
2. How does fresh startup/restart validation authenticate that connector inventory,
   including retained revocations and missing/corrupt/rollback-suspect state? The
   approved client freshness model is a reuse candidate, not an approved mapping
   from route-generation freshness to connector roster/revocation currentness.
3. Which approved clock/uncertainty and serialization boundaries bind verified
   changes to the final registration commit, event ownership and cleanup?

The frozen ACP operations do not establish this artifact mapping. Do not cast
DeviceIdentity or purpose15 ACP result authentication into connector governance,
turn client ready into connector READY, or substitute a single enrolled operator
for threshold authorization. Controller-only remains superseded, not a fallback.

Recommendation: review the exact artifact/currentness/floor binding first, reusing
approved client transport and startup patterns where the identities and scopes
actually match. If the existing wire contracts cannot carry the required evidence,
a scoped contract decision is needed before implementation. A separate durable
client floor adapter could be useful work, but would not itself close this
connector gate. Remain offline/fail-closed until the connector mapping and its
runtime composition are verified. No runtime or wire change is authorized here.

## Optional mechanical work while that decision is pending

A native exact REQUEST-to-KAR/ownership/delegation join can be useful if it closes
specific documented mix-and-match cases and is intended for reuse by the eventual
provider. It must bind the configured policy, actual peer key, service/operator/
gateway, delegatee, scope, complete canonical dependency inventory/digests and
session/request counter; reuse the Python offline checks above. It must NOT
implement Authority, construct Decision, claim freshness or change READY.

Do not call that additional test-only join a runtime milestone or build another
wrapper solely to show progress. The trust/currentness/restart decision is the
critical path, and was independently reviewed as such. No new code, keys,
dependencies, VM work, registry flags or publication are authorized by this note.

## Proposed trust and currentness decision — 2026-11-25

Status: direction approved by the user on 2026-11-25, limited to separating
provisioning, evidence distribution and Gateway verification, and preparing the
artifact mapping. No provider, wire amendment or runtime activation is approved.
The historical findings and full security model remain in force. The isolated
Docker lifecycle evidence does not close any trust/currentness gate below.

### Recommended source and division of responsibility

Use one explicitly configured registration-authority distribution service for the
connector's operator/profile, with independently authenticated governing evidence
verified at the destination Gateway. The service transports evidence; its TLS
identity or successful response alone cannot grant registration. One distribution
service does not mean one governance signer or controller-only authorization.
No concrete endpoint, operator key, accepted bootstrap or live service has been
selected or verified by this proposal.

| Existing reference | Proposed responsibility | Must not imply |
| --- | --- | --- |
| `trust_ref` | Independently provisioned, integrity-protected bootstrap: exact authority/profile identity, accepted roots and signer-purpose/governance policy versions, with authenticated provenance | Trust-on-first-use, roots learned solely from the endpoint being checked, or fixture signer inventories becoming real trust |
| `registration_policy_ref` | Exact connector/service/operator/Gateway/peer binding, allowed scope, governing dependency rules and applicable time/enforcement policy | Relaxed thresholds, broader delegation or a locally invented authority policy |
| `registration_authority_ref` | Explicit distribution endpoint identity and evidence-resolution policy bound to those same trust and scope references | Reusing a client RouteGrant endpoint/result as connector authority without an approved mapping |

These are responsibility assignments for existing logical references, not new
config fields or permission to open references now. Provisioning must authenticate
the bootstrap independently of the distribution response and retain its provenance.
Operational root/roster updates must follow their existing authorized lineage and
policy; a newer file or endpoint response is not authority to replace them.

Reuse the approved client transport/startup patterns where applicable: explicit
endpoint authentication, bounded requests, independently verified inner artifacts
and fresh validation after restart. Do not import Source Operator client enrollment,
DeviceIdentity or purpose15 result authentication as connector governance. The
transport mapping and any connector operations need their own reviewed contract.

### What a freshness result must establish

The resolver must assemble one authenticated, internally consistent view of the
complete governing dependency closure. It must verify identity/ownership/delegation,
current signer authorization, all applicable controller/normal3/5/emergency2/5
obligations, and applicable inclusion/witness evidence under the accepted policies.
A freshness publisher does not gain those governance powers by publishing a view.

Recommend independently signed, connector-scoped currentness evidence that binds:

- the configured authority/profile and exact connector/service/operator/Gateway
  scope, plus the canonical governing inventory or its authenticated digest;
- the relevant policy/roster/lineage identities, current revisions and retained
  denial/revocation state, including the authenticated coverage boundary proving
  that relevant updates were not omitted;
- an authenticated validity bound and the replay/order domain for that view.

These are semantic requirements, not allocated fields, a new signing purpose or
a claim that an existing checkpoint already carries them. Absence of a revocation
from an arbitrary fetched list proves nothing. Inclusion alone does not prove
complete coverage or currentness. Do not combine separately valid records from
inconsistent revisions into an admission view.

The first implementation prerequisite is an exact artifact mapping: for each
requirement, name the existing signed object, canonical binding, authorized signer
purpose/policy and verifier, or identify the specific missing contract. Preserve
existing Option C bytes and approved governance mappings. No existing connector
currentness object/publisher is established here; if the frozen objects cannot
express the required binding/coverage, propose a separately reviewed amendment.
Do not repurpose a route-generation checkpoint, purpose15 or global-trust-v1.

Propose bounded polling before verified freshness expires, with authenticated push
hints only to accelerate refresh. A hint, successful poll, retry or reconnect cannot
extend a signed validity bound or clear a retained denial. Unauthenticated input
cannot name an owner into revocation. Actual intervals and maximum offline trust
must be explicit approved profile limits, bounded by the earliest applicable
credential, governing evidence, policy and freshness expiry; no numeric default is
chosen here. Loss of freshness blocks new admission/renewal requiring that proof;
existing work follows its separate authority/drain policy, not invented termination.
Authenticated applicable termination still takes precedence over grace.

### Startup, restart and the final admission boundary

1. Authenticate the provisioned references and load scoped durable floors before
   accepting authority. Separate authority revision, lineage/denial state and
   request/session counters; never compare unrelated namespaces as one generation.
2. Distinguish authenticated first provisioning from missing, corrupt or uncertain
   previously established state. A local file pair, signature or MAC alone cannot
   detect restoration of an older valid snapshot. Require an independently trusted
   recovery anchor/currentness source and a reviewed durable storage contract.
3. Obtain fresh authenticated connector-currentness validation after every restart.
   Never restore live registration from disk. Reject regression, conflicting state
   at the same revision, incomplete coverage and replayed stale startup evidence.
   A newer number alone cannot clear an existing denial or authorize recovery.
4. Persist required higher floors before publishing the verified view. A write,
   ownership-release or crash outcome that is uncertain keeps admission blocked;
   recovery must reconcile it without lowering floors or silently reenrolling.
5. Use the approved bounded clock/uncertainty policy: expiry against latest
   plausible UTC, future enforcement only at earliest plausible UTC, with monotonic
   progress and invalid-clock latching. Neither local wall time alone nor transport
   reachability supplies authenticated freshness. The actual clock source and
   durable anti-rollback mechanism remain implementation decisions to review.
6. Only the verifier may issue an opaque authority result. At final serialized
   admission, recheck the current view, exact peer/service/operator/Gateway,
   connection/session/request counter and digest, dependencies and deadlines.
   A revision change between verification and commit invalidates stale acceptance.
   Apply authenticated events/timers through the same ownership boundary; failed
   cleanup retains quota and ownership until exact successful confirmation.

### Alternatives and scope of direction approval

| Approach | Assessment |
| --- | --- |
| Configured distribution service plus independent Gateway verification | Recommended: reuses transport patterns while retaining every applicable governance obligation and one serialized admission owner |
| Directly query each governing authority from the connector | Not selected: adds endpoint discovery, partial-view reconciliation and failure handling without removing completeness/currentness requirements |
| Reuse client ACP success, fixture authority or a Python IPC wrapper as a registration permit | Rejected: no established connector governance/currentness binding; a new IPC trust boundary would not solve it |

The user approved the recommended separation of provisioning, evidence
distribution and Gateway verification, and preparation of the artifact mapping.
That approval does not select an endpoint, signer-purpose allocation, storage backend,
clock policy, new wire message, production source overlay or live activation.

Before a positive provider implementation, the mapping must resolve: the actual
bootstrap provenance and authority identity; complete-currentness evidence and
publisher authorization; the independent restart anchor/durable-floor contract;
and clock/serialization limits. Each must identify an existing approved contract
or a specific amendment for review. No controller-only operational fallback.

### Acceptance evidence still required for Stage 3

After those decisions and separate implementation/runtime authorization, require:
real authenticated register/renew without reconnect; rejection of wrong-purpose,
wrong-scope, stale, incomplete and mixed-revision evidence; final-commit races;
all applicable authenticated enforcement paths and expiry/freshness-loss behavior;
restart with missing/corrupt/rolled-back state and interrupted floor writes; and
single ownership with failure/retry cleanup confirmed before replacement.
A future readiness consumer must derive eligibility from that current verified
registration, never TLS, offline config or fixture success. This draft creates no
READY path or Stage 3 closure. Final real-pilot security review remains a separate
gate; Docker lifecycle results are retained as supporting evidence only.

## Existing-artifact mapping — 2026-11-25

Status: mapping prepared for review under the approved direction above. Source
inspection at `82857ebb5f3b05c502eba05e34191c9ec3c948df`; no new runtime execution,
keys, signatures, reference resolution or activation. Historical test results are
not new passes. "Missing" below means not supplied by the cited artifact/path,
not a claim that every repository file or external service was audited.

### Trust, identity and registration inputs

| ID / requirement | Existing artifact and verifier | Exact reusable binding / signer role | Remaining gap |
| --- | --- | --- | --- |
| T1: provisioned trust and policy | [Offline config](../../deploy/single-instance/validate_config.py): `trust_ref`, `registration_policy_ref`, `registration_authority_ref`; [FederationTrustBundle](../../nbsr/federation/trust.py) | Config checks logical reference syntax only. Bundle semantics retain identity-root references, thresholds, validity and lineage; they must themselves be authenticated under the applicable trust-update policy | No authenticated opening of these references, selected real bootstrap/endpoint or independently established initial bundle provenance. A valid self-contained bundle cannot bootstrap trust in its own signer |
| T2: exact transport-key authorization | `KeyAuthorizationRecord` via [verify_federation_sign1](../../nbsr/federation/cose.py); native test-only [connector_kar.rs](../../crates/nbsr-transport/src/connector_kar.rs) | KAR is signed by `IDENTITY_ROOT` purpose 1; its authorized child key is `FEDERATION_TRANSPORT` purpose 14. Verify operator, key ID/public key, authorizer, lifecycle and validity; the two purposes are not interchangeable | Native gate is genesis-only under `SuppliedTestRoot`; real root provenance, current revocation/lineage and runtime composition are not supplied |
| T3: ownership and delegation | `NameOwnershipRecord`, `DelegationRecord`; [DelegationVerifier.verify](../../nbsr/federation/delegation.py); native [connector_genesis.rs](../../crates/nbsr-transport/tests/support/connector_genesis.rs) | NOR signer purpose 5, delegation signer purpose 6; signed ancestry, parent digest, delegatee and allowed scope. Native bounded chain reuses exact signed bytes | Supplied native signer contexts and three-object genesis fixtures do not establish the complete governing closure, rotation/recovery or independently current signer membership |
| T4: join registration to verified evidence | [OfflineRegistrationAuthority](../../nbsr/connector_registration_authority_offline.py), `_evaluate` / `validate`; [development REQUEST vector](../../vectors/connector-registration-development-v1/request.cbor) | Policy fields 2,3,4,5,6,7,8,12; SHA256 of actual peer key equals field 8; KAR digest field 9; canonical sorted typed dependency refs field 10 and their digest field 11. Also exact connection/session/request-counter correlation and raw-request digest | Exact inventory, signer inventory, positive revision, `freshness_ref` and expiry are constructor-supplied fixtures. Offline receipt identity is not a runtime/IPC trust boundary; fixture action 24576 is not a new production allocation |

The current native request/evidence join is narrower than T4: it returns a checked
request digest and inclusive evidence-expiry bound, not the freshness-limited
exclusive admission ceiling, session/counter verification or a permit. See the
[existing binding review](2026-11-14-native-request-evidence-binding.md). Reuse
those checks without treating their supplied inventory as authenticated provisioning.

The [Option C registry](../protocol/registries/federation-v0.1-threshold-container-proposal.json)
and its [literal-vector verifier](../../scripts/verify_federation_threshold_container_fixtures.py)
are the existing threshold-format references. They are not deployment approval.
The Python single-Sign1 verifier explicitly rejects FederationTrustBundle
packaging; T1 therefore cannot be implemented by passing a bundle to that verifier
and assuming it authenticates the governing quorum. Exact applicable named-policy,
signer-purpose and accepted-version selection must be retained in M1/M2.

### Governing changes and freshness

| ID / requirement | Existing artifact and verifier | What it establishes | Remaining gap / prohibited substitution |
| --- | --- | --- | --- |
| G1: applicable revocation governance | `TypedRevocationRecord` / `SemanticThresholdEvidence` in [revocation.py](../../nbsr/federation/revocation.py); existing Option C and [normal conformance amendment](../protocol/registries/federation-v0.1-normal-revocation-conformance-v1.json), checked by [normal_revocation_conformance.py](../../scripts/normal_revocation_conformance.py) | Explicit local normal 3/5 mapping (`normal-revocation-v1`, `normal-revocation`), typed enforcement, eligible signer and context checks; normal fixture revocation keys use purpose 12. Controller and emergency 2/5 obligations remain separately applicable | Local amendment is not runtime authorization or authentic roster provenance. `SemanticThresholdEvidence.from_transport` does not provide the live decoder. Do not substitute global-trust-v1, a bare Sign1 list, controller-only operation or the freshness publisher for required governance |
| G2: signed record inclusion and continuity | `TransparencyCheckpoint`, `InclusionProof`, `ConsistencyProof`, `WitnessStatement`; [TransparencyVerifier](../../nbsr/federation/transparency.py), [COSE witness authentication](../../nbsr/federation/cose.py); [local v2 inclusion amendment](../protocol/registries/revocation-inclusion-local-v2.json) and [verify_package](../../scripts/revocation_inclusion_v2.py) | Exact signed v2 record bytes, prior anchor and detached inclusion evidence, checkpoint continuity and applicable witness confirmation. Log purpose 8 and witness purpose 9 are distinct. Retained event bindings/denials prevent repeated application in the local state oracle | Inclusion of one record and append-only consistency do not prove complete relevant revocation coverage or freshness of the connector's entire dependency inventory. Governing log/witness provenance and independent restart anchors remain external; historical v1 is not silently reinterpreted |
| G3: verified negative effect on an owner | Test-only [LocalAuthorityProvider](../../crates/nbsr-transport/src/connector_authority.rs), `verify_normal_event` / `apply_verified_event` | Native normal-event verification, exact target/dependency binding, bounded time and confirmed-cleanup retention under supplied test trust; `registration_ready()` remains false | This is a negative enforcement bridge, not an all-mode positive registration provider. Supplied governing roots/rosters are not real bootstrap; normal-path success does not implement every controller/emergency path |
| F1: existing client freshness transport | [Frozen ACP wire semantics](../protocol/tranche2b-acp-wire-semantics.md); [HTTP provider](../../client/nbsr-go-client/internal/authority/http_provider.go), [ProviderFreshness / verifier interface](../../client/nbsr-go-client/internal/authority/types.go) | Client Acquire/Renew/Freshness transport and authenticated outer results; purpose 15 signs the outer ACP result only. Inner evidence is independently checked through `VerifyFreshnessEvidence`; client scope is SourceOperator/profile and its authority-generation context | No approved mapping to connector inventory completeness, governing roster/revocation coverage or connector restart validation. The interface and opaque evidence bytes do not define the missing signed connector artifact; transport success is not freshness |
| F2: complete connector-currentness evidence | No matching complete producer/consumer contract established by T1–F1. Offline authority takes injected `freshness_ref`, `freshness_expires`, `revision`; native negative provider uses supplied trust | Existing checks show where freshness and revision must bind; they do not authenticate the source of those values | Missing exact canonical object/version, authorized signer purpose/policy and provisioning, identity/inventory binding, coverage/completeness semantics, conflict/order domain, validity and startup anti-replay proof. No new field, purpose, endpoint or TTL is allocated by this mapping |

F2 is the critical artifact gap. The next decision must name the signed bytes and
verifier inputs proving both a current view and the completeness of all governing
updates for that scope. A log timestamp, higher counter, absence from a returned
list, transport-level nonce or fresh TLS connection alone is insufficient. A
request-correlated response can help prevent replay only if its approved signature
binding and governing coverage/currentness semantics actually establish that proof.

### Restart, time and serialized ownership

| ID / requirement | Existing artifact and verifier/coordinator | Reusable behavior | Remaining gap |
| --- | --- | --- | --- |
| R1: nonregressing startup gate | `SignedGenerationFloor`, `GenerationFloorStore` in [types.go](../../client/nbsr-go-client/internal/authority/types.go); [RestartGate.Load / AcceptFresh](../../client/nbsr-go-client/internal/authority/restart.go); [MemoryGenerationFloorStore](../../client/nbsr-go-client/internal/authority/floor.go) | Floor binds SourceOperator/profile, generation, checkpoint digest and signed evidence. Store higher verified state before publishing freshness; distinguish authenticated pristine absence from loss/rollback; require fresh startup validation | The named Go store is explicitly memory/test storage. The struct itself is not a signed object or proof of durable storage. Connector scope, independent trusted floor/recovery anchor, durable adapter and real signed freshness verifier are not established by this path |
| R2: local inclusion-state persistence | [Snapshot / Repository](../../scripts/inclusion_persistence.py), `load(expected)` / `apply`; [historical filesystem-trial record](2026-10-11-inclusion-filesystem-matching-module.md) and [persistence design](2026-10-11-inclusion-persistence-design.md) | Preserve exact record/event/denial state, context binding, transaction lineage and watermark-first replacement. Load requires an independently supplied expected digest; uncertain commit retains a latch | Storage-neutral coordinator and separately scoped filesystem trial are not the ACP floor backend or complete connector restart store. Restoring both old valid files is not detected without an independent anchor; process-crash/power-loss and recovery provenance remain separate gates |
| R3: clock and deadline enforcement | [OfflineAuthorityTimer](../../nbsr/connector_authority_timer_offline.py); native `TimeWindow`, `observe`, `fresh` in [connector_authority.rs](../../crates/nbsr-transport/src/connector_authority.rs) | Explicit polling, latest/earliest plausible bounds, monotonic observation and invalid-time behavior; preserve distinct authority/admission/work deadlines | Time inputs are supplied fixtures. Real clock source, uncertainty policy, suspend/resume behavior and scheduling guarantees need an approved contract and execution evidence; no polling interval or outage grace is invented here |
| R4: final owner commit and cleanup | Test-only [Gateway](../../crates/nbsr-transport/src/connector_registration.rs) and [CleanupTicket](../../crates/nbsr-transport/src/connector_cleanup.rs); [isolated Docker fixture](../../interop/nbsr-go-peer/connector/README.md) | Existing decision checks/rechecks, exact cleanup attempts, retained quota/ownership, explicit retry and no replacement before confirmation | `Authority`/`Decision` are synthetic test seams. Bind a sealed real verifier result, current revision and authenticated event dispatch to this serialized owner before positive admission; Docker supervisor receipts are not authority artifacts |

The exact `scripts/inclusion_filesystem_trial.py` path named by older guidance is
not tracked at this inspected commit. R2 links the retained historical trial
record, not a currently executable adapter; this mapping does not restore or
claim to rerun that old local harness.

Keep R1's authority-generation floor, R2's record/checkpoint history and R4's
session/operation counter domains distinct. Persistence of one is not persistence
of the others. No restore path may reconstruct live registration or clear retained
denials merely because a file is valid, a number increased or the endpoint replied.

### Missing decisions and the smallest next deliverable

| Gap | Required decision artifact before positive provider work | Existing material to reuse |
| --- | --- | --- |
| M1: real bootstrap/provisioning | Identify the operator/profile, accepted root/policy version and exact independently authenticated provisioning/rotation procedure for T1; keep real secret material out of this document | Existing reference names, KAR/ownership/delegation and bundle policies; no trust-on-first-use |
| M2: signed complete-currentness mapping | Produce the F2 field-by-field semantic mapping to existing canonical signed objects, with exact signer authorization, governing coverage and anti-replay/conflict semantics. If no existing object can carry them, submit one narrowly scoped versioned amendment for review | Existing canonical codecs, Option C and approved normal/inclusion amendments; existing client transport patterns only where identity/scope match |
| M3: restart provenance and durability | Specify the connector floor namespace, independent recovery anchor, authenticated first-provisioning distinction, write/publish ordering and recovery from missing/corrupt/rolled-back/interrupted state | R1 gate pattern and R2 persistence invariants, without claiming their current test backends solve the deployment problem |
| M4: time and runtime composition | Specify the real uncertainty source/limits, authenticated event delivery and final serialized verifier-to-owner handoff; maintain all applicable governance paths | R3 deadline rules and R4 ownership/cleanup invariants |

Prepare M1/M2 as the next reviewable contract decision, with M3/M4 dependencies
explicit. Until each artifact has an approved source, scope and verifier mapping,
positive provider implementation remains blocked; do not add another fixture
wrapper as a substitute. Review evidence must cover substituted roots/purposes,
incomplete and mixed-revision views, omitted valid revocations, same-revision
conflicts, stale startup responses, rollback of both retained files, interrupted
floor publication and revision changes before final commit. These are future
acceptance requirements, not tests executed by this documentation update.

No existing protocol registry, authority overlay, runtime/live flag or source
verifier changes in this mapping. It does not authorize new signatures, credentials,
a live endpoint, READY, deployment, commit or push. Stage 3 remains open.

## Proposed M1/M2 provisioning and currentness contract — 2026-11-25

Status: contract draft for review. The user approved the direction and preparation
of this contract, not these new semantics, publisher trust, wire encoding or runtime
implementation. Normative words below describe the proposed acceptance contract
only. No new format/purpose/action is allocated. Existing frozen objects and typed
governance rules remain unchanged; unresolved wire bindings are explicit blockers.

### Contract choice and security assumption

Recommend an explicit local bootstrap import plus a full-state currentness response
verified at the Gateway. Initially require a complete snapshot for the configured
scope, not deltas or a caller-selected subset. This is a proposed first supported
profile, not a change to existing object formats or an unbounded inventory limit.

Separate three roles: the provisioning authority approves the initial trust and
policy context; governing authorities sign the records and enforcement decisions;
an explicitly authorized currentness publisher attests the coverage/currentness
of the assembled view. The distribution endpoint may relay their signed bytes but
cannot create any of those roles merely by serving them. Publisher and endpoint
may be operated together only if each authorization is independently established.

Completeness is a trust-bearing assertion: membership proofs and valid individual
signatures cannot prove that a publisher withheld no applicable update. Approval
must identify the publisher's authoritative update sources and its obligation to
observe every governing domain in scope. Trust in this obligation is additional
to trust in record signers. Compromise of that publisher can hide newly issued
revocations until another trusted observation exposes the omission; signatures
alone do not eliminate that risk. A profile unwilling to accept that assumption
must define independently authenticated coverage attestations for every domain
before implementation. Do not imply that ordinary log witnesses already attest
this coverage or silently substitute a single operator for governance quorums.

### M1: authenticated bootstrap import

Recommended bootstrap path: an explicitly authorized local provisioning operation
imports one bounded package whose identity/digest is checked against an expected
value obtained through an independently authenticated commissioning channel. The
same untrusted download cannot supply both package and trusted expected value.
The actual commissioning authority, channel and verification procedure must be
selected before this path can be implemented or used; none is provisioned here.

The accepted package MUST bind the following semantic inputs as one context:

| Input | Required binding |
| --- | --- |
| Identity and scope | Provisioning instance/epoch, authority and profile, operator, connector identity/actual peer key, service and canonical Gateway identity; preserve existing ID types and scope semantics |
| Governing trust | Exact accepted root/roster/policy versions and authenticated provenance, including authorization for all applicable controller, normal3/5 and emergency2/5 paths |
| Publisher trust | Exact publisher identity/key authorization, permitted coverage domains and validity; this role attests currentness only, never record issuance, revocation override or root replacement |
| Distribution | Explicit endpoint and expected TLS identity, permitted operation/profile and independently verified inner-evidence policy; no discovery or trust-on-first-use fallback |
| State and time policy | Distinct authority/lineage/denial namespaces, authenticated initial/recovery anchors and required clock/freshness/resource limits; unknown required values prevent acceptance |
| Reference join | Exact content identities/digests for the three existing logical references, bound to the same provisioning context rather than independently swappable paths |

The reference join is resolver metadata, not permission to add config keys or
change the offline validator. Provisioning authenticates reference contents; it
does not grant registration. Secrets/private keys are not package evidence and
must never enter reports, patches or ordinary logs.

Import procedure: authenticate the commissioning decision and expected package;
parse bounded canonical evidence with the existing relevant validators; verify
identity/purpose/lineage and all cross-reference bindings; establish authenticated
first provisioning or validate a separately authorized successor; durably record
the accepted context and initial anchors together before exposing it to a resolver.
Any partial/uncertain write remains unavailable for new authority-dependent use.
A local operator's import permission is not authority to rewrite governing policy.

A missing prior context is not proof of first installation. Deletion, corruption
or rollback suspicion MUST enter explicit recovery with independently authenticated
state; never recreate a pristine context automatically. Successor packages MUST
follow existing governing replacement/rotation rules, retain required denial and
lineage floors, and invalidate in-flight checks tied to the replaced context.
Changing an endpoint cannot change roots or publisher authorization implicitly.
Reprovisioning must not become a route around revocation or failed cleanup.

### M2: signed full-state currentness response

The Gateway/verifier issues a fresh, bounded request correlation challenge for
one scope and provisioning context. The publisher response MUST authenticate that
challenge and the exact snapshot commitment. This is separate from registration
session IDs/operation counters. Challenge generation, encoding, domain separation
and limits require the wire contract below; no existing field is repurposed here.

The following labels are semantic slots, not allocated wire field names/numbers:

| Slot | Required signed meaning and verification |
| --- | --- |
| Context | Exact protocol/version, authority/profile, provisioning-context digest and configured subject/scope. Reject cross-profile, cross-operator, cross-Gateway or peer substitution |
| Correlation | This outstanding verifier request, its fresh challenge and context. A TLS session or unrelated client ACP RequestID cannot supply this binding |
| Inventory | Canonical complete typed dependency inventory, its digest, and exact immutable signed record bytes or authenticated references resolving to those bytes; every reference must resolve before acceptance |
| Governing coverage | Enumerated governing domains and accepted source identities; per-domain revision/checkpoint/watermark and authenticated completeness assertion for all applicable records, replacements and enforcement updates through that cut |
| Consistent view | A manifest committing all inventory and coverage components together, including roster/policy/lineage versions. Cross-domain cuts must satisfy explicit consistency/dependency rules; unrelated counters cannot be collapsed into one scalar order |
| Denial continuity | Applicable retained revocations/denials, future-effective events and authorized lineage transitions. Omission is never permission to erase a retained denial or cancel a scheduled authenticated event |
| Time | Authenticated observation/coverage time and absolute validity bound, constrained by the approved clock, publisher authorization and governing evidence limits; re-signing or retransmitting old coverage cannot reset its age |
| Publisher authorization | Exact authorized key identity, role, scope, policy/version and current validity, with a verification path to the accepted provisioning context; no purpose15 or self-authorizing signer substitution |

The complete governance view is distinct from the REQUEST field 10/11 dependency
inventory. Its exact join to that inventory must be specified without silently
adding request fields, changing existing digest rules or rewriting frozen vectors.

A complete view covers every governing dependency, including authorization of its
signers and the publisher itself. Resolve these through an accepted anchored
validation policy; the publisher cannot attest its own unrevoked status solely
through the response it signs. An unverifiable/circular authorization path fails
closed. Existing independent trust anchors terminate validation, not an invented
infinite chain or a fixture registry.

Coverage means all relevant updates accepted by each identified authoritative
source through its authenticated cut. It does not mean all updates issued anywhere
at the instant of admission. Approval must specify the bound on source ingestion
lag, maximum accepted coverage age and maximum offline use; otherwise the profile
cannot claim currentness or accept new registration. Inclusion/consistency proofs
and applicable witnesses support their existing claims only. A Merkle root with no
approved completeness semantics cannot satisfy the coverage slot.

Each governing signature, purpose, scope and threshold MUST still be independently
verified. The publisher cannot make invalid records valid, lower quorum, authorize
an unsupported mode, drop known denials or extend governing expiry. If any required
domain is unavailable, incomplete, stale, inconsistent or over its declared bounds,
there is no partial-view acceptance or controller-only fallback. Snapshot size,
dependency depth, pending attempts and retry work MUST have explicit bounded limits;
exhaustion cannot evict retained safety state to manufacture success.

### Verification, publication and failure behavior

1. Capture the accepted provisioning context, current scoped floors and one live
   request attempt. Resolve only the configured endpoint/evidence paths; enforce
   bounded parsing and authenticate outer correlation before considering a candidate.
   Outer authentication never replaces verification of inner signed evidence.
2. Authenticate publisher authorization from the anchored context. Verify the
   snapshot commitment, every required dependency and governing mode, complete
   coverage, cross-domain consistency, denial continuity and bounded time. A claimed
   higher revision with missing or invalid components is not a usable successor.
3. Compare the candidate to retained state in its exact namespaces. A lower floor
   is rejected. At the same revision/cut, the canonical state commitment must agree;
   a differently signed challenge wrapper may wrap the same state without creating
   new authority. Conflicting authenticated state blocks new use pending explicit
   reconciliation, without rewriting floors or fabricating terminal revocation.
4. Under serialized ownership, recheck context/revision/time, exact outstanding
   challenge and cancellation state. Persist required higher safety floors and
   retained events before publishing the view. Discard stale completions. Consume
   the request once for publication; duplicate responses cannot repeat mutation,
   extend freshness or create another owner. Uncertain persistence latches new-use
   admission off until reconciled; it never releases owned quota.
5. Return an opaque verified-view result, not a registration permit. The eventual
   registration provider still joins exact peer/service/operator/Gateway,
   connection/session/request counter and digest, then rechecks current authority
   at final commit. This draft does not implement that provider or a READY consumer.

On every process restart the view starts unavailable and pending challenges are
not restored. R1/R2 anchors must be authenticated and fresh M2 validation obtained;
a disk snapshot or a replayed response from a previous boot cannot restore live
authority. This contract depends on M3 durability/independent recovery and M4 clock/
serialization decisions; a successful in-memory test cannot discharge them.

Reject invalid/unrelated bytes without changing an existing owner's authority,
denials or current verified view. Independent expiry/loss of valid freshness closes
new admission and proof-dependent renewal; authenticated applicable termination
still applies to existing work. Otherwise existing work follows its separately
bounded authority/drain policy. Network failure, refresh retries and hints cannot
restart grace, clear a latch or confirm cleanup. A previously verified view may be
used only within all existing signed bounds and the approved offline-use limit;
startup has no cached-view fallback. Exact failed-cleanup ownership is retained.

### Wire and deployment decisions still required

The recommended full-state/challenge contract requires a narrow versioned binding
if existing signed objects cannot express it. Before implementation, submit the
exact canonical payload and signed transcript, approved signer role/purpose and
policy authorization, object/version/action/ALPN placement, coverage semantics and
limits, correlation/replay rules and independently checked vectors. Reuse existing
records and Option C unchanged; do not modify frozen registries to fit this draft.
No purpose number, new endpoint URL, key, threshold policy or TTL is selected here.

The deployment review must additionally identify the actual commissioning authority
and independent channel, accepted bootstrap provenance, publisher's authoritative
feeds and completeness responsibility, its non-circular authorization/revocation
path, and M3/M4 implementations. These are explicit unfilled deployment inputs, not
implicit defaults. Approval of the architecture direction is not approval of this
new publisher trust assumption, this contract or any later runtime activation.

### Contract acceptance cases (required, not executed)

| Case | Required outcome |
| --- | --- |
| Correct independently authenticated import, then full valid currentness | Accept provisioning context and verified view only; no registration/READY side effect |
| Package and expected digest supplied only by the same untrusted endpoint | Reject bootstrap; no trust-on-first-use |
| Swapped reference, root, publisher purpose, operator/profile/peer or Gateway | Reject; preserve established context and floors |
| Valid individual signatures but a detected omitted retained revocation/required domain, incomplete manifest or mixed cuts | Reject view; known denials and scheduled events remain retained |
| Fresh challenge around old/stale coverage, or coverage with unknown ingestion bound | Reject; no freshness extension |
| Self-authorizing/revoked publisher, or incomplete publisher authorization path | Reject; endpoint TLS and publisher signature cannot repair the path |
| Lower state, conflicting state at one revision, or older provisioning epoch | Reject; conflict requires reconciliation; no floor reset |
| Replayed previous-boot response, duplicate completion, cancellation or context change during verification | No new publication/owner; retry needs a valid current request and context |
| Missing/corrupt state, rollback of both files or interrupted durable publication | No restored authority; retain uncertainty and require independently anchored recovery |
| Freshness expires or an authenticated termination becomes effective during admission/cleanup | Final serialized checks enforce the applicable rule; no stale acceptance or premature ownership release |

The omission case covers gaps detectable against trusted coverage requirements,
provided proofs and retained state. It does not claim cryptographic detection of
a coherent false completeness assertion hiding an update never observed through
any trusted source. That residual publisher-trust assumption requires explicit
approval or an independently authenticated coverage design.

Only after review of these semantics and the exact artifact bindings may a bounded
implementation be proposed. Real registration, Stage 3 closure and any pilot need
their separate authorization and measured acceptance; none follows from this draft.

## Concrete wire, publisher authorization and freshness proposal — 2026-11-25

Status: the user approved `nbsr-connector-currentness-draft1`, version 1, as a
draft for offline positive/negative vectors on 2026-11-25. This is not a frozen
production allocation or authorization of runtime trust, deployment or READY.
All field numbers below are local to these proposed CBOR maps, never additions to
Core/Federation/registration registries. Earlier sections describe constraints;
this section proposes their concrete realization. No registry or executable changes.

### W1: transport, encoding and cryptographic framing

Propose a separately configured HTTPS POST path `/nbsr/connector/currentness`,
TLS 1.3 with HTTP/2 ALPN `h2`, exact pinned endpoint identity and mutually
authenticated Gateway transport identity. That identity only permits this query;
it is not a Connector registration credential or governance authorization.
Do not reuse `/acp/authority`, its operations, a registration message code or
`nbsr-connector-dev-1` for this exchange. No redirects, endpoint discovery,
compression, content negotiation fallback, cookies or cached HTTP responses.
Use `application/cbor`, `Cache-Control: no-store`; only HTTP 200 with a valid
body can yield a candidate view. Empty-body 400/403/409/413/503 are query failures,
not authenticated revocations. Network policy and actual endpoint remain unselected.

Use existing deterministic CBOR rules: minimal integers, canonical map order,
no duplicate/unknown keys, indefinite lengths, floats, trailing bytes or implicit
coercion. Every listed map key is required; only explicitly nullable slots accept
null. Use existing tagged COSE_Sign1 (tag 18), protected headers exactly
`{1: -8, 4: kid}`, empty unprotected map, Ed25519 signature of 64 bytes and
`kid` length 1–64 bytes. `external_aad` stays empty as in the existing primitive.
Domain separation is in the mandatory signed payload literal, version and context;
reject a mathematically valid signature with the wrong domain or authorized role.
No new global key-purpose integer is claimed.

Notation: `b32` = exactly 32 bytes; `u64` = unsigned integer at most 2^64-1;
`time` = integer UTC seconds in 0..253402300799. Epochs/revisions start at one,
never wrap and have independent namespaces. Sorted Ref arrays use lexicographic
order of their deterministic CBOR bytes; b32 domain IDs use bytewise order. `D(x)` is SHA256 of exact deterministic
CBOR encoding of x, not JSON, a parsed object's arbitrary re-encoding or its COSE
wrapper. Raw retained signed objects keep their original bytes and existing hashes.

### W2: scope and request

`Scope` is the exact map `{0: operator_id, 1: service_id, 2: gateway_id,
3: connector_peer_key_sha256, 4: registration_profile}`. Fields 0/1/3 are b32;
field 2 is the existing canonical Gateway text64, with no normalization or hashing;
field 4 is the exact configured registration profile, UTF-8 text of 1–64 bytes.
The peer digest binds the actual Connector transport key, not the querying Gateway
TLS key. Existing identifier derivations remain unchanged. Context digest is
`D(["NBSR-Connector-Provisioning-Context-draft1", 1, package_bytes])`, where
package_bytes are the exact independently authenticated canonical provisioning
package bytes. The package contains no copy of its own digest; external references
are committed by their exact authenticated content identities.

| Request key | Type / exact meaning |
| --- | --- |
| 0 | Literal `NBSR-Connector-Currentness-Request-draft1` |
| 1 | Integer 1 |
| 2 | b32 accepted provisioning-context digest |
| 3 | Scope |
| 4 | Fresh unpredictable b32 verifier challenge from a CSPRNG; also the query-attempt identifier |
| 5 | b32 current retained safety-state commitment |

Define field 5 as `D(["NBSR-Connector-Retained-State-draft1", 1, context_digest,
canonical_floor_vector, sorted_retained_denial_refs, sorted_pending_event_refs])`.
These inputs come from authenticated durable local state, never caller assertions.
The floor vector is sorted by domain ID and contains `[domain_id:b32, epoch:u64,
revision:u64, state_commitment:b32]`. A newly provisioned vector comes only from
the accepted bootstrap; missing local files cannot synthesize an empty first boot.
The commissioning context assigns distinct domain IDs for governing-source floors
and publisher-status floors; duplicate namespace assignments are invalid. This
digest binds the attempt; it does not disclose the floor contents or let the
publisher redefine them. Local component-wise comparison is still mandatory.

Request bytes are canonical CBOR, carried on the authenticated transport; no new
application request-signing purpose is introduced. Their digest and challenge must
be authenticated in both returned signatures. The server binds the requested
context/scope to the allowed Gateway transport identity; arbitrary scope queries
are refused. The verifier keeps one outstanding attempt per scope/context and
never reuses a challenge, including across retry or restart.

### W3: snapshot and coverage structures

`State` is a map with these exact keys:

| State key | Type / meaning |
| --- | --- |
| 0 | Scope, byte-for-byte semantically equal to the request's canonical Scope |
| 1 | Artifact array, sorted by canonical Ref encoding, unique by Ref |
| 2 | Coverage array, sorted by unique domain ID; exact domain set required by the accepted policy |
| 3 | Sorted unique Refs for retained applicable denials/revocations |
| 4 | Sorted unique Refs for future-effective authenticated events |
| 5 | Sorted unique Refs for the governing policy/roster/root lineage used to validate this view |

`Ref = [profile:text(1..64 bytes), object_type:uint, canonical_payload_sha256:b32]`.
The profile/object type must be in the provisioned allowlist of existing versions;
no generic decoder fallback or new record allocation. `Artifact = {0: Ref,
1: exact_signed_or_proof_bytes}`. The selected existing profile defines the exact
canonical payload extraction and signature/container verification. Recompute Ref
from those bytes; reject unresolved or ambiguous bindings. Each State reference
must resolve within this response. No URLs, lazy fetches, pagination or delta mode.
The full response remains bounded; a larger deployment requires a reviewed successor
profile, not truncation. Full governance State is distinct from REQUEST fields
10/11; preserve their existing digest rules and explicitly verify the required join.

`Coverage = {0: domain_id:b32, 1: source_id:b32, 2: epoch:u64,
3: revision:u64, 4: source_cut_commitment:b32, 5: covered_through:time,
6: required_evidence_refs:[Ref]}`. Domain/source IDs are exact opaque IDs from
the accepted provisioning policy. Each domain has one explicitly named source
contract defining its ordering, cutoff meaning and cross-domain dependencies;
zero or missing evidence references are allowed only if that approved contract
explicitly relies on the publisher's coverage assertion rather than independent
coverage proofs. The publisher signs both the cut and the claim that no applicable
update through it was omitted. A higher number alone does not establish coverage.

The tuple `(context, domain, epoch, revision)` denotes immutable semantic state,
including a coverage cut and its domain-state commitment. The provisioned source
contract must define how that commitment is obtained and how a later observation
of unchanged records advances the coverage revision/cut. Do not renew an old cut by
changing its timestamp, or compare unrelated source counters as a total order.
All present/future events and dependencies must be jointly consistent under that
contract. Per-domain epochs can change only through authenticated authorized
transitions; not because a source restarted or a counter exhausted.

`state_digest = D(["NBSR-Connector-Currentness-State-draft1", 1,
context_digest, State])`. This commits the whole view separately from request
correlation and response timestamps. For unchanged coverage revisions, state must
remain identical; same-cut contradictions require reconciliation, not last-writer-wins.
A differently correlated wrapper over the same State cannot create a newer cut.

### W4: two independently verified response signatures

The HTTP 200 body is the deterministic CBOR array `[publisher_sign1:bstr,
status_sign1:bstr]`, exactly two elements. Each is a complete tagged COSE_Sign1
byte string. Array packaging is not a governance threshold container; existing
inner Option C records retain their original bytes and quorum verification.

Publisher Sign1 payload:

| Key | Value |
| --- | --- |
| 0 | Literal `NBSR-Connector-Currentness-Response-draft1` |
| 1 | Integer 1 |
| 2 | Request provisioning-context digest, b32 |
| 3 | D(Request), b32 |
| 4 | Request challenge, b32 |
| 5 | PublisherGrant digest, b32 |
| 6 | State |
| 7 | state_digest, b32, recomputed from key 6 and context |
| 8 | issued_at, time |
| 9 | valid_until, time, exclusive upper bound |

Status Sign1 payload:

| Key | Value |
| --- | --- |
| 0 | Literal `NBSR-Connector-Publisher-Status-draft1` |
| 1 | Integer 1 |
| 2 | Same provisioning-context digest, b32 |
| 3 | Same D(Request), b32 |
| 4 | Same request challenge, b32 |
| 5 | Same PublisherGrant digest, b32 |
| 6 | Same state_digest, b32 |
| 7 | authorization_revision, positive u64, in the grant-status authority's own namespace |
| 8 | authorization_state_digest, b32, commitment under that authority's approved state contract |
| 9 | authorization_covered_through, time |
| 10 | issued_at, time |
| 11 | valid_until, time, exclusive upper bound |
| 12 | Literal `authorized` |

The status signer grants bounded use of this publisher key under this grant; it
does not certify State completeness, approve its governing records or change their
authorization. Its revision/state commitment joins the separately retained status
floor; freshness observations advance that revision under its approved source
contract. At one revision the authorization commitment must agree. Only the exact
literal is accepted; an unsigned HTTP refusal is not a signed revocation event.
A positively authenticated contradictory/withdrawn authorization from the separate
approved status-update path disables new use while retaining floors/owned work.
That update path's typed effects must be specified before runtime activation.

### W5: concrete publisher and status-authority authorization

Recommend two dedicated keys with disjoint roles: `connector-currentness-publisher`
and `connector-publisher-status`. The status-authority key is independently pinned
in the commissioning context, must differ from the publisher key, and must not
obtain its authorization/currentness solely from the publisher's snapshot. Key
separation alone does not establish organizational independence; the accepted
commissioning policy must identify operators/control domains and residual risks.
Neither key is reused as a governing-record, transport or client ACP signer in
this profile. Neither role is Federation purpose 14/15, a governance quorum or a
replacement for normal/controller/emergency verification. This is a proposed local role binding,
not permission to add an integer to the frozen purpose registry.

PublisherGrant is a local canonical map inside the independently authenticated
provisioning package, not an independently trusted self-signed wire certificate:
`{0: "NBSR-Connector-Publisher-Grant-draft1", 1: 1,
2: publisher_kid:bstr(1..64), 3: publisher_public_key:b32,
4: Scope, 5: sorted_unique_domain_ids:[b32],
6: not_before:time, 7: expires_at:time, 8: publisher_key_epoch:u64,
9: status_authority_kid:bstr(1..64)}`.
Its digest is `D(PublisherGrant)`. Its acceptance comes from the entire authenticated
commissioning package, not this digest alone. Do not put the enclosing package's
own digest inside the grant: that would create a self-reference cycle.

The bootstrap separately pins the status authority's exact public key, role,
scope/domain policy, validity and independent status-source contract. Its
rotation/removal follows the authenticated commissioning successor procedure;
no network-supplied new kid/key is automatically trusted. This anchor, like initial
root trust, remains an explicit commissioning trust assumption with bounded
validity and independent emergency update/recovery procedures to approve.

On every refresh/startup require the request-bound status signature, not merely
an unexpired long-lived grant. Reject missing, stale, wrong-grant, cross-scope,
revoked or unknown authorization, and preserve previously learned denials. A new
status signature cannot clear a retained withdrawal without the specific approved
recovery/rotation transition. Both signatures must bind the same snapshot and
attempt; a successful refresh cannot be assembled from two unrelated responses.
This separates leaf-key currentness from the leaf's own assertion, but does not
solve dishonest completeness publication or compromise of the commissioning anchor.

### W6: proposed numeric limits and exact freshness tests

All numbers in this table are proposed first-profile limits, not measurements or
claims about a deployed host. Approval must confirm the source/clock/service can
meet them; otherwise revise the draft, never relax limits at runtime to pass.

| Limit | Proposed value / rule |
| --- | --- |
| Entire HTTP request | At most 4096 bytes |
| Entire HTTP response, including both signed objects | At most 65,536 bytes; read/decode bound applies before verification |
| CBOR bounds | Existing maximum depth 16, array items 256, map pairs 128; narrower schema limits still apply; bound embedded-object decoding as part of the same operation |
| State artifacts / coverage domains | At most 64 artifacts and 16 domains in this profile; retained historical safety state has no eviction permission from these per-response limits |
| Concurrent requests / attempts | One outstanding request per scope/context; three attempts per refresh cycle, each with a new challenge |
| Per-attempt deadline | 3 seconds monotonic, including transport, parsing and verification; late completions cannot publish |
| Retry timing / whole cycle | Backoff 0.5 then 1 second; whole cycle at most 12 seconds monotonic; no reset on response/error/hint |
| Clock uncertainty | Verifier interval `[L,U]` must contain trusted UTC and have width at most 2 seconds; unknown/stale clock confidence blocks new use |
| Source ingestion lag | At most 2 seconds from an update's acceptance by its named authoritative source to inclusion at the publisher/status authority; this needs source-contract evidence, not a locally measurable TLS property |
| New response coverage age | `U - C <= 5 seconds`, where C is the minimum of every domain's covered_through and authorization_covered_through; require all cuts <= L |
| Hard coverage lifetime | No use at or after C + 30 seconds, independent of issued_at or re-signing |
| Signature validity window | Each signed valid_until is at most its issued_at + 30 seconds and at most its own minimum coverage cut + 30 seconds; issued_at must be >= its coverage cuts and <= U on verification |
| PublisherGrant lifetime | At most 24 hours; expiry and governing key validity always cap shorter currentness use. Renewal/rotation requires an authenticated successor, not endpoint auto-renewal |
| Regular refresh | Start 8–10 seconds after successful publication (bounded jitter), or earlier to start no later than 5 seconds before the current deadline; coalesce, never overlap |
| Push hints / recovery | Hint only; at most one immediate refresh per second per scope, coalesced. Restart, network recovery, wake or context change schedules validation; none extends the deadline |
| Offline use | Startup: zero. An already verified view: only the remainder of its absolute deadline, at most 30 seconds from C, never an additional 30 seconds after disconnect |

Let `E` be the minimum of both signed valid_until values, C+30, grant expiry,
status-anchor expiry and every applicable governing evidence/policy/key expiry.
New verification must satisfy the coverage-age check, both issuer timestamp rules,
all not-before checks against L and `U < E`. It must also pass a final monotonic
attempt deadline and all authority checks. Availability can be shorter than these
limits; there is no promise that all valid replies will be accepted near a boundary.

At publication save a monotonic deadline no later than `m_now + (E - U)` and the
original signed bounds. Later use requires both the trusted-time bounds and that
monotonic deadline, rechecked at final admission. A clock correction, fresh hint,
retry, unchanged snapshot or same-cut response cannot extend an installed view's
deadline. Extension requires a verified successor with advancing authenticated
coverage in every domain that determines the earliest deadline, plus current
publisher authorization. Still-fresh unchanged domains may be retained only under
their original cuts and limits. There is no scalar "new revision" shortcut.

The 2-second ingestion limit and 30-second coverage lifetime describe different
bounds; they are not proof of instantaneous revocation or a universal 30-second
end-to-end revocation SLA. Typed emergency/controller/normal effects and any
stricter governing expiry remain unchanged. A 300-second emergency ceiling is not
an extension of this freshness window or permission for emergency termination.
If clock/source coverage bounds cannot be established, the result is unavailable
for new registration, not a fabricated fresh observation.

### W7: review and vector gates before implementation

Review this whole profile, especially the added status-authority trust role and
numeric limits, as one proposal. Remaining named deployment decisions are the
actual commissioning/channel provenance, exact per-domain/status source contracts
and canonical commitments, endpoints/transport credentials, approved inner artifact
versions, M3 durable rollback protection and M4 clock implementation. No profile
is deployable with these supplied as unauthenticated placeholders.

Before code or registry changes, freeze a separately reviewed draft artifact and
independent vectors for: canonical request/State/grant/response digests and both
COSE signature domains; every field/type/unknown-key/boundary rejection; altered
scope/kid/grant/context; mismatched paired responses; missing/circular publisher
status; same-cut conflict and re-signing without coverage advance; stale/previous-
boot challenges; exact 5/30-second and L/U/monotonic boundaries; partial domain
coverage and known denial omission; limit exhaustion without eviction; and
interrupted persistence before publication. A reference fixture cannot claim that
an unseen dishonest omission or a real 2-second ingestion guarantee was tested.

No implementation, real credentials, signer generation, runtime/live-trust flags,
READY, Stage 3 closure, commit or push is authorized by this proposal.

### W8: offline literal vectors and measured scope — 2026-11-25

The approved draft now has [108 literal cases](../../vectors/connector-currentness-draft1/vectors.json),
produced by [the deterministic generator](../../scripts/generate_connector_currentness_vectors.py)
and consumed by [a separate fixture checker](../../scripts/verify_connector_currentness_vectors.py).
The generator shares fixture inputs and the existing CBOR/COSE primitives with the
checker, not its expected-outcome decision logic. A separate test directly verifies
both Signature1 transcripts with cryptography and rejects crossed public keys.
This is not a second-language implementation or a production authority verifier.

Observed: 9 positive and 99 negative cases pass; regeneration is byte-identical.
Cases cover malformed/noncanonical CBOR, unknown/missing fields, COSE headers and
signatures, disjoint publisher/status roles, exact scope/context/grant/request/view
bindings, pinned authorization substitution, rollback/conflict fixtures, and time
boundaries at age 5/6, uncertainty 2/3, request deadline 2999/3000 ms, exclusive
expiry and monotonic deadline, 24-hour grant lifetime, plus same-cut refresh without
extension. HTTP size, artifact/domain count and 64-byte kid boundaries have scoped
cases; this is not exhaustive coverage of every combination or all W7 obligations.

The selected test context is explicitly supplied trust. It uses already public
01*32 and 02*32 Ed25519 fixture seeds (also used in existing inclusion fixtures),
not random or real keys. Deterministic Q*32 challenges do not prove live CSPRNG or
pending-request/restart replay state. Nine positives mean `OFFLINE_VECTOR_VALID`,
never registration eligibility. The one inner artifact is the existing purpose-3
KAR positive fixture, independently checked under its retained public root; it is
not a purpose-14 Connector identity or complete governing closure. Fixed cut,
status/floor, clock, anchor/record validity and installed-deadline scenarios are
explicit oracle inputs. No arbitrary source contract or live publisher is verified.

Existing CBOR limits also cap each embedded byte string at 32,768 bytes. Keep this
narrower bound even when the whole HTTP response cap is 65,536; not every body below
the HTTP cap is structurally valid. No global decoder limit was changed.

From the isolated repository root:
```text
python -B -m scripts.generate_connector_currentness_vectors --check
python -B -m scripts.verify_connector_currentness_vectors --check
python -B -m pytest -q -p no:cacheprovider tests/protocol/test_connector_currentness_vectors.py
```
The generator's explicit no-argument mode rewrites only this draft vector file;
`--check` compares without writing. The checker uses public keys only. The
python-protocol CI profile selects the checker and already collects tests/protocol;
its focused selection/execution contract passed locally. No hosted CI was run.

No proof of real completeness/2-second source ingestion, actual clocks, transport,
challenge entropy, atomic persistence, restart recovery, denial retention or
runtime cleanup follows. Existing Docker/authority evidence remains separate.
The source-contract, M3/M4 and real-pilot gates above remain open; no runtime or
frozen registry/source authority is changed by these vector helpers.


## Proposed real-source responsibility and coverage decision — 2026-11-25

Status: proposal for review only. W1–W6 remain the approved draft for offline
vectors; this section selects no deployed operator, endpoint, key or trust anchor.
All real assignments below are **UNSELECTED / UNVERIFIED**. It does not allocate
wire actions or signer purposes, implement a provider, or authorize activation.
The existing artifact mapping remains the implementation inventory.

### S1: recommended real trust sources and role separation

Use independently authenticated commissioning for initial trust, authoritative
issuer feeds for governing records, one scoped publisher for aggregation, and a
separately controlled status authority for the publisher's eligibility. The
Gateway verifies each layer independently; transport success grants no authority.

| Role / real source to select | Required responsibility and evidence | Cannot authorize |
| --- | --- | --- |
| Commissioning custodian, accountable to the deployment's authorized operator | Authenticate the provisioning package and expected digest through a separately authenticated channel; record who approved exact roots, policies, scope, source contracts and status anchor. Identify the actual custodian and recovery authority before import. | A digest from the distribution endpoint cannot authenticate that same endpoint's trust package; commissioning cannot waive governing signatures or create missing delegation. |
| Identity-root and ownership/delegation authorities | Supply the authentic root lineage, purpose-specific KARs, name ownership and non-widening delegation, including revocation/status histories. Bind the actual Connector peer key, operator, service and canonical Gateway ID. | A local allowlist, purpose-3 fixture, DNS/TLS identity or ACP response cannot replace the required purpose-14 transport authorization and signed governing chain. |
| Governing controller / normal / emergency sources | Supply records, authorized rosters, policy versions and authenticated coverage cuts for every applicable authority domain; retain distinct authority modes. | One publisher or one controller cannot replace normal 3/5 or emergency 2/5 verification. |
| Currentness publisher and distribution operator | Operate the W1 endpoint; validate source ingestion, assemble the complete scoped view and sign with the W5 dedicated publisher key under the exact PublisherGrant. Record distribution operator separately even if hosted by the publisher. | Neither endpoint TLS nor the publisher signature creates governing authority or proves unseen updates were not withheld. |
| Publisher-status authority | Under the independently provisioned W5 anchor, maintain a separate grant/key-epoch eligibility ledger and sign request/view-bound status from that ledger. Its administration and withdrawal path must not depend on the publisher. | Status means publisher eligibility only, not complete revocation coverage, registration permission or a governance quorum. |
| Gateway verifier / local state custodian | Independently verify the full chain, source contracts, coverage, status, time and persisted safety state before admitting new use. Retain ownership until confirmed cleanup. | A valid snapshot cannot clear durable denials, bypass uncertain persistence or replace missing source evidence. |

Recommend separate administrative control for commissioning/recovery and online
publication, and for publisher-status administration and publication. Record actual
people/organizations, control domains, key custody and shared dependencies before
calling that separation independent. Different key IDs or containers alone are
insufficient. Existing governing roster independence requirements still apply;
these operational assignments add no new quorum or frozen-purpose allocation.

### S2: source coverage required for the real deployment

Commissioning must enumerate the exact required domain set and the authoritative
source for each domain. The publisher cannot choose a smaller set at refresh time.
A source may cover several domains only when its authenticated authority and
coverage contract explicitly cover each one. The following is a requirements
matrix, not a claim that these feeds already exist:

| Coverage domain | Required source material and boundary | Retained effect / rejection condition |
| --- | --- | --- |
| Root, key and governing configuration lineage | Authorized root/policy/roster succession and status for every signer and dependency used in the view, including unsigned roster members where independence is required. | Unknown lineage, revoked signer or an unapproved version blocks acceptance; no current-registry fallback for historical authority. |
| Connector identity, ownership and delegation | Complete applicable KAR, ownership and delegation state plus withdrawals affecting the exact peer/operator/service/Gateway dependency closure. | Exact purpose and non-widening scope checks remain mandatory; unrelated records cannot revoke an owner merely by naming it. |
| Controller revocation | Applicable controller-signed typed records and their source coverage, under the existing exact-controller authority rules. | Apply only verified typed effects; controller-only coverage is not full-model coverage. |
| Normal revocation | Applicable records with the approved normal 3/5 authorization, roster provenance and required inclusion/consistency evidence. | Do not substitute global-trust-v1 for normal-revocation policy; preserve effective termination and retained denial markers. |
| Emergency revocation | Applicable emergency 2/5 records and coverage under the approved emergency authority policy. | Nonterminal DENY_NEW_USE only, at most 300 seconds; no emergency termination or extension of freshness deadlines. |
| Publisher authorization | Independent status ledger covering the exact grant, publisher key/epoch and scope, including withdrawals and approved recovery transitions. | Missing/stale/unknown status blocks a fresh acceptance. An ordinary authorized response cannot erase a retained withdrawal. |

For each row, the real source contract must name the source identity and operator,
exact accepted artifact/profile versions, authenticated epoch/revision ordering,
cut commitment semantics, scope enumeration, and how the verifier establishes
that no applicable accepted update through the cut is omitted. Specify initial
history acquisition, gaps, duplicates, forks, epoch transitions and cross-domain
dependencies. Required evidence must fit the bounded complete W3 view; oversized
or incomplete results reject rather than truncate or silently paginate.

An inclusion proof establishes inclusion of a record, not the absence of omitted
records. A checkpoint or witness signature establishes only its specified claim;
it is not automatically a completeness attestation. A successful poll, empty HTTP
response or locally increasing counter cannot advance authenticated coverage.
Sources must distinguish “no updates through this authenticated cut” from outage.

Recommend an authenticated source-side acceptance journal and explicit coverage
attestation for each domain, with independently checked ingestion/cut consistency.
The actual attestation schema, issuer authority, commitment construction and
verification rules remain an approval prerequisite; this section creates none.
If a source cannot supply that evidence, the commissioning decision must explicitly
accept and bound the W3 publisher-completeness trust assumption or leave that
source unusable. Offline vectors do not resolve this choice. No configuration
switch or fallback to an unverified partial view is proposed.

Coverage means all applicable updates accepted by the named source through its
cut, not immediate knowledge of every real-world event. Establish the source's
submission/acceptance boundary and measured ingestion evidence before accepting
the proposed 2-second lag bound. Retain future-effective records and prior denials;
a newer unrelated cut cannot extend an older domain's lifetime. Existing work
continues only under its independent authority/request/drain bounds, with verified
applicable termination taking precedence and no grace reset on repeated outage.

### S3: independent status withdrawal and recovery responsibility

The status authority reads its own authorized grant/key eligibility ledger, not
a boolean supplied by the publisher. Before it signs “authorized”, it must bind
the W4 request, grant and state digest and check current eligibility. Binding a
state digest does not certify that state's completeness. Publisher delivery may
carry the status proof; administration and trust provenance remain independent.
Suppression can cause loss of availability but cannot extend the W6 deadline.

Before activation, approve a separate authenticated withdrawal/update path,
including who may withdraw a grant, exact typed scope/effects, replay ordering,
retained markers and how Gateway state persists them. Do not invent a negative
variant of W4's authorized-only response. Define an independently authenticated
recovery/rotation transition; a new signature or epoch alone must not resurrect
a withdrawn grant or erase governing denials.

Status-anchor compromise/expiry is handled by the independently authorized
commissioning successor/recovery procedure, never by trusting a replacement key
announced solely by that anchor or publisher. Record the recovery actor and its
independent authorization evidence. If unavailable, fresh acceptance stays blocked;
already accepted state cannot outlive its existing effective deadline. This is a
remaining design/operational dependency, not an implemented update service.

### S4: concrete evidence needed to replace UNSELECTED assignments

Before any separately authorized pilot, complete one commissioning record in this
existing decision trail with:

1. Named accountable operators for each S1 role, control-domain relationships,
   and approval of the chosen completeness trust assumption or per-domain proof.
2. Exact public root/status/publisher fingerprints, grant and package digests,
   validity, scope and the independent channel used to authenticate them. Keep
   private keys, credentials and recovery secrets out of this document and chat.
3. The real distribution/status/source endpoint identities and their transport
   authentication policies, without deriving trust from endpoint discovery.
4. A source contract and authenticated sample history/cut for every required
   domain, including actual controller, normal and emergency coverage and signer
   lineage. Record unavailable feeds as blockers, never as empty revocation sets.
5. Approved publisher withdrawal and status-anchor recovery procedures, plus M3
   independently anchored durable restart state and M4 trusted clock/serialized
   runtime verification. A restored pair of mutually consistent local files alone
   does not establish anti-rollback protection.
6. A scoped implementation and later pilot acceptance plan: full positive chain,
   missing-domain/stale/fork/withdrawal negatives, restart/rollback and cleanup
   failure retention, with exact source versions and redacted evidence retained.

No real assignments or authenticated source samples are established by this
proposal. Next is selecting and reviewing those sources/contracts, then implementing
and testing the approved boundary offline before separately authorizing a real
pilot. The existing vectors prove only their draft fixture behavior; Stage 3 stays
open until real registration, current authority and lifecycle evidence satisfy
its acceptance gates. No activation, READY, commit or push follows from this text.


## Draft real-source contracts by domain — 2026-11-25

The S1–S4 direction is user-approved for further drafting. The contracts below
are proposed acceptance requirements, not executed agreements or newly approved
wire formats. Actual source identities, operators and proof mechanisms remain
UNSELECTED / UNVERIFIED. C1–C6 are document labels, not allocated domain IDs.
Preserve W1–W6 and every existing governing signature, purpose and typed effect.

### Common contract required for each source

Each commissioned source contract must contain the following independently
authenticated bindings. An omitted required binding makes that source unusable
for fresh acceptance; it is never interpreted as an empty revocation set.

| Binding | Contract requirement | Still undefined for the real deployment |
| --- | --- | --- |
| Identity and authority | Bind source ID, domain ID, accountable operator, control domain, exact public signer keys/purposes, authority lineage and accepted artifact versions. Distinguish feed attestation authority from authority to issue governing records. | All concrete identities, keys, authorization evidence and selected versions. |
| Scope and closure | Bind the exact commissioned scope, dependency classes, governing issuers and selection rule. Include every applicable dependency and authority mode, with no publisher-controlled narrowing. | Concrete scope inventory and independently reviewable dependency enumeration. |
| Acceptance boundary | Define when a valid submission becomes an accepted source update, how the issuer receives an authenticated receipt, and how effective time differs from acceptance time. Include accepted future-effective updates. | Receipt schema, issuer/source responsibility and handling of delayed submissions. |
| Ordering and cut | Define authenticated epoch/revision ordering, immutable cut commitment and covered-through time; identify exactly which accepted updates the cut covers. Same cut with different state is a conflict, not a refresh. | Cut/commitment construction, signed encoding and verification algorithm. |
| Completeness | Supply verifiable coverage for the full scoped accepted history through the cut, including authenticated zero-update intervals. State the remaining trusted omission assumption explicitly. Inclusion or consistency alone is insufficient. | Per-domain coverage proof or explicit approval of the bounded publisher-completeness assumption. |
| Delivery and resumption | Identify authenticated endpoint/transport policy, bounded complete-view production, gap detection and replay from retained anchors. No truncation, unsigned empty-success or automatic alternate source. | Endpoints, credentials provisioning procedure, resumption protocol and source capacity evidence. |
| Time and availability | Supply authenticated cut times and evidence supporting W6's proposed ingestion/freshness bounds. Outage cannot advance a cut or restart an existing deadline. | Trusted source clock basis, measured lag, monitoring and accountable incident operator. |
| Succession and recovery | Authenticate key/epoch/source changes through approved lineage, preserving retained denials and floors. Do not treat a replacement source as a pristine history. | Exact migration, compromise, withdrawal and recovery procedures and authorized actors. |

Source receipt time, publisher ingestion time and Gateway observation time must
remain separate in evidence. A source cannot claim that an accepted update is
outside its coverage merely because downstream delivery failed. Updates not yet
accepted by the named source remain outside that coverage claim; the submission
boundary and its availability risk must be visible to commissioning reviewers.

### C1: root, signer and governing-configuration status

**Input:** authenticated trust-root succession, signer authorization/status,
roster and policy lineage for all dependencies used by C2–C6. Include roster
members needed for independence checks even when they did not sign this record.
**Coverage obligation:** enumerate the exact root/configuration versions and all
applicable withdrawals or status changes accepted through each cut. Verify each
record under its own applicable historical authority, without current-registry
fallback or replacing immutable pins.
**Failure behavior:** unknown lineage, an unauthorized version or missing status
blocks dependent fresh acceptance. A higher configuration revision does not erase
prior denials. An authorization cycle must resolve to independently commissioned
anchors; a source cannot bootstrap its own authority from its own status response.
**Unresolved:** real root custodians, accepted successor profiles, source inventory,
anchor validity/recovery and coverage attestation authorization.

### C2: Connector key, ownership and delegation revocation

**Input:** the actual Connector peer's purpose-14 KAR and applicable ownership,
delegation and bilateral authorization chain under existing purpose rules.
**Coverage obligation:** bind the exact operator, service, peer key and canonical
Gateway ID; cover all applicable key revocations, ownership changes, delegation
withdrawals and governing dependencies through authenticated cuts. A local
allowlist only narrows signed authority. Reuse the approved dependency semantics;
do not define new ownership-transfer effects in this feed contract.
**Failure behavior:** missing chain/status rejects fresh acceptance; an unrelated
record cannot acquire effect solely by naming an owner. Apply authenticated,
applicable negative effects under their existing typed lifecycle rules.
**Unresolved:** real issuer/delegation sources, registration action allocation,
concrete dependency closure and an authenticated complete status feed for it.

### C3: controller revocation

**Input:** typed controller records authenticated against the exact governing
controller and scope, together with C1/C2 provenance as applicable.
**Coverage obligation:** include every applicable controller update accepted
through the declared cut, including scheduled future effects and retained denials.
Controller coverage must be separately identifiable even if transported beside
normal and emergency records.
**Failure behavior:** reject forged, cross-controller or out-of-scope effects;
missing coverage blocks a new complete-view acceptance. Controller coverage never
substitutes for C4 or C5. Already verified applicable negative effects retain their
existing enforcement semantics despite another domain's outage.
**Unresolved:** controller identity, source endpoint, exact coverage commitment
and source-side evidence of accepted submissions and complete intervals.

### C4: normal revocation

**Input:** typed normal records meeting the approved normal 3/5 authorization,
exact signer purposes, roster independence and governing configuration provenance;
include required record inclusion and checkpoint/consistency evidence under the
explicitly selected approved profile.
**Coverage obligation:** enumerate all applicable accepted normal records, their
original authenticated bytes and effective times, without omitting already applied
records or future events. Keep exact event bindings and retained denial markers.
**Failure behavior:** global-trust-v1 is not a substitute for normal-revocation
policy. Valid inclusion of selected records cannot establish complete coverage.
Verified applicable termination retains its precedence; cleanup failure retains
ownership/quota until exact successful confirmation.
**Unresolved:** real five-member roster and control domains, accepted record/proof
profile, log/witness sources where required, and complete-interval attestation.
No new universal witness requirement is introduced here.

### C5: emergency revocation

**Input:** typed emergency records with the approved emergency 2/5 authorization,
exact scope, authorized roster and C1 provenance.
**Coverage obligation:** cover all applicable accepted emergency events, including
future-effective events, and preserve the information needed to distinguish expiry
from replay or a different event. Do not infer absence from an expired latest record.
**Failure behavior:** preserve nonterminal DENY_NEW_USE and the 300-second maximum;
no emergency termination, implicit renewal or extension of W6 freshness. Emergency
expiry cannot clear independent controller/normal denials. History compaction, if
needed, requires a separately justified safe retention rule; size limits do not
authorize eviction of safety state.
**Unresolved:** emergency roster/source, activation and expiry evidence, coverage
proof and authenticated recovery semantics under the existing governing policy.

### C6: publisher-grant and publisher-key status

**Input:** W5's independently commissioned status anchor, exact PublisherGrant,
key epoch/scope and the status authority's independently administered ledger.
**Coverage obligation:** cover eligibility changes and withdrawals of that grant
and key through the status cut. Return W4's request/view-bound authorized proof
only when current eligibility is established; publisher assertions are not ledger
inputs sufficient to authorize themselves. C6 does not attest C1–C5 completeness.
**Failure behavior:** unavailable, stale or unknown status blocks fresh acceptance.
Retain verified withdrawals; a newer authorized response alone cannot erase them.
The separately approved withdrawal path must define authenticated typed effects;
this contract does not add a negative W4 wire message. Anchor compromise follows
independent commissioning recovery, never self-announced replacement trust.
**Unresolved:** status operator/key/ledger, who authorizes withdrawal and recovery,
its delivery/typed-proof format, anchor succession and durable retained markers.

### Joining the contracts and recording acceptance

The commissioning package must pin the exact contract versions and required domain
set. Those version bindings are conceptual requirements pending package schema
approval, not new implicit W3 fields. Each W3 coverage entry must map unambiguously
to its approved source contract; changing a source or contract requires authenticated
context succession and invalidation of old in-flight attempts.

A complete candidate view must satisfy every required domain and cross-domain
configuration/dependency binding. Different cut times are allowed only within W6
bounds; they do not excuse a combination that omits a dependency needed by another
record. If consistent closure cannot be established, reject the candidate rather
than mixing unrelated latest records. Valid applicable negative evidence must
remain processable through its approved typed path even when positive acceptance
is blocked; partial coverage does not create positive authority.

Before any contract is accepted for a pilot, retain its authenticated sample
history and expected results for: an empty interval, an accepted update missing
from a view, a gap/fork, same-cut conflict, future-effective event, stale cut,
source outage, unauthorized succession and restart with retained denials. C3–C5
also need authorized and unauthorized mode-specific records; C6 needs withdrawal
and rejected resurrection. Proposed cases are not test results. Independent durable
floors (M3), trusted clock/runtime enforcement (M4), real source selection and a
reviewed wire/proof definition remain open. Stage 3 remains open; this document
change activates nothing and provides no READY, commit or push authority.


### Offline six-domain coverage vectors — 2026-11-25

The contract direction above is approved for offline vectors only. The retained
package is [connector-source-coverage-draft1](../../vectors/connector-source-coverage-draft1/vectors.json),
with a [generator](../../scripts/generate_connector_source_coverage_vectors.py),
a [separate checker](../../scripts/verify_connector_source_coverage_vectors.py)
and [focused tests](../../tests/protocol/test_connector_source_coverage_vectors.py).
The generator does not call the checker to choose expected results.

The 92 literal cases comprise 8 positives and 84 negatives. Positives cover a
complete six-domain snapshot, a known empty interval for each individual domain,
and a known empty interval across all six domains. Each domain has 14 negatives:
missing domain, omitted record, empty response, wrong source, wrong contract,
rollback, same-cut conflict, stale cut, unsupported future cut, boolean revision,
lost denial, lost future event, injected failed record verification and source
outage. Additional unit checks cover cross-domain substitution, duplicate records,
unknown epoch/cut, malformed fields and lost retained restart markers. Rejected
checks must leave their input and retained state unchanged.

This is a bounded coverage-bookkeeping model. C1 through C6 are symbolic fixture
labels, not wire allocations. Each domain's supplied history contains one retained
denial and one future event; two trusted oracle cuts describe the same history
before and after an empty interval. Commitments are symbolic strings, not hashes
or authenticated source attestations. Injected inner-verifier results stand in
for root/lineage, identity/delegation, controller, normal 3/5, emergency 2/5 and
publisher-status verification respectively. These tests do not execute those
cryptographic verifiers or prove their typed effects, emergency timing, source
acceptance/ingestion, cross-domain governing closure, recovery or durable restart.
The fixed clock and retained snapshot are explicit inputs, not trusted runtime
services. No private/public key generation, signing, sockets or Docker is used.

`OFFLINE_COVERAGE_VALID` means only that a view matches the supplied coverage
oracle. It can contain retained denials and is never admission eligibility or
READY. The earlier currentness wire/signature vectors remain separate and unchanged;
combining two fixture suites does not establish a real authority provider.

From the isolated repository root, using the provisioned Python environment:
```text
python -B -m scripts.generate_connector_source_coverage_vectors --check
python -B -m scripts.verify_connector_source_coverage_vectors --check
python -B -m pytest -q -p no:cacheprovider tests/protocol/test_connector_source_coverage_vectors.py tests/protocol/test_connector_currentness_vectors.py tests/ci/test_ci.py -k "not connector_docker_supervisor"
```
The generator's no-argument mode writes only the new package; `--check` compares
without writing. CI's python-protocol profile selects the checker and collects
its tests through tests/protocol. The local selection check runs the offline
checker only. Hosted CI and real source coverage remain unverified; no contract
proof format or production protocol is approved by these artifacts.


## Six-domain reconciliation with approved WP8 decisions - 2026-11-26

This mapping refines the unresolved lists in S1-S4 and C1-C6; it does not reopen
approved governance or promote the new currentness draft into a frozen profile.
Read "unresolved" in those lists as the concrete deployment binding, missing
proof specification or unproven runtime implementation identified below, not as
absence of the underlying WP8 requirement.

### Authority and precedence

The detailed [approved WP8 source](../protocol/history/NBSR-WP8-F1-F119-approved-source.txt)
is the historical authority: 318,890 bytes, SHA-256
`6058485d07d9c827c0cb62dad325fb389b213e35801c0799414bb6338d89848e`,
verified for this read-only reconciliation. Use the exact titled decisions below:
the condensed F-number index is navigation only and some of its summaries do not
match the historical numbering (for example historical F55 is rollback protection).
The [direction register](../protocol/wp8-federation-v0.1-direction.md) defines
precedence: later approved profile amendments govern only their explicit scope.
Neither the historical source nor its immutable registries are edited here.

| Contract | Existing decision authority to reuse | Actual remaining gap |
| --- | --- | --- |
| C1: roots, signers and governing configuration | Historical F9, Offline Root/Purpose-Bound Operational Keys; F15, Root-Signed Key Authorization Records; F47, Canonical Scoped Trust Bundle Contents; F48, Scope Authority Signs the Trust Bundle; F49, Automated Reconciliation; F53-F55, version/continuity/rollback; F60, Transparency-Verified Trust Bundles. Root custody, scoped signer authority and safe succession are already requirements. | Select the actual roots, scoped authority, public keys, accepted configuration lineage and applicable proof profiles; authenticate their initial provenance. Implement the existing rules at the Connector runtime boundary. Define how the currentness view proves complete relevant configuration/status coverage. |
| C2: Connector key, ownership and delegation | Historical F15-F23 establish root-authorized keys, registry-rooted ownership, explicit narrowing delegation, acyclic chains, validity, revocation and continuity. F86 explicitly includes independently revocable Origin Connectors and dependency-directed effects. The current Development Profile signer matrix and approved Connector mapping supply exact purpose/scope constraints. | Bind the actual peer key, operator, service and Gateway to authenticated records; resolve the Connector registration action/profile allocation still named by its runtime gate. Supply the full relevant chain and coverage feed. Do not redesign ownership or delegation. |
| C3: controller revocation | Historical F86, Typed Revocation Across All Trust-Critical Object Classes; F87, Reason-Dependent Terminal Revocation; F88, Permanent Terminal Tombstones; F93, Severity-Based Existing-Session Enforcement. The Development Profile explicitly selects target-controller 1-of-1 as an authority alternative. | Identify and authenticate the exact target controller and its live record source; compose existing typed verification with coverage and runtime enforcement. Missing source coverage is not permission to replace the full model with controller-only operation. |
| C4: normal revocation | F86-F88 and F93 define target/dependency/enforcement behavior. The Development Profile defines normal 3-of-5; the separately approved normal-revocation revision-2 local amendment supplies the precise normal policy mapping and full-roster independence checks. F35-F44 and F60 supply applicable transparency principles. | Authenticate the real roster/control domains and governing context; approve/select live packaging and applicable log/witness evidence, then implement the runtime decoder/composition. The local amendment is not live authorization. Prove complete coverage in addition to inclusion of individual records. |
| C5: emergency revocation | Historical F58, Immediate Revocation with Automated Emergency Key Replacement; F59, Pre-Authorized Threshold Break-Glass Recovery; F118, Risk-Based Authority and Witness Thresholds. The Development Profile and current Connector contract retain the specific emergency 2-of-5, nonterminal deny-only alternative. | Bind the actual emergency roster, source and authenticated events to the existing typed policy and timers. Establish complete coverage and recovery provenance. Do not infer that emergency signers can authorize replacement roots/keys or permanent termination from the general automation language in F58. |
| C6: publisher grant/key status | F9/F15 already require purpose-bound authorized keys; F47/F48 define scoped trust material and its signer; F49 defines policy-controlled publication from approved signed desired state; F58/F59 and F86 cover compromise/recovery and exact-key revocation principles. These constrain the proposed publisher and status roles. | The dedicated currentness publisher/status roles, PublisherGrant and request/view-bound status receipt are a newer draft, not an existing WP8 allocation. Their exact authorization mapping, independent status source, withdrawal proof and recovery transition still require approval and implementation. F49's reconciliation controller does not automatically possess any of those signing authorities. |

For C2/C3/C4/C5, consult the
[Development Profile signer-authority matrix](../protocol/federation-v0.1-development-profile.md#signer-authority-matrix-and-cose-kid-binding)
and its machine authority, not an inferred threshold from a similarly named
policy. In particular, the
[normal-revocation amendment](2026-10-11-normal-revocation-conformance.md)
is distinct from global-trust-v1: sharing 3-of-5 does not make their signers,
purposes, scope or evidence interchangeable. Its local conformance approval does
not authorize a runtime source overlay or change historical Option C defaults.

### Cross-domain obligations already decided

- **Trust inventory and distribution:** F47 already requires roots, keys, logs,
  witnesses, revocation references/endpoints, validity and scope in the bundle.
  F48 decides which authority may sign for each scope. F49 already specifies
  reconciliation, publication, distribution and guarded activation. Actual endpoint
  addresses, operators and commissioned public keys are deployment inputs still
  to supply; their absence is not a missing architectural decision.
- **Continuity and restart:** historical F54 requires hash-linked continuity;
  F55 requires the highest accepted generation/sequence/digest and revocation
  state to survive restart, replacement, cache loss and failover. M3 is therefore
  an implementation/evidence gap: choose and prove an allowed durable or externally
  authenticated recovery mechanism. It is not a new decision on whether rollback
  protection is required. Missing local state cannot imply pristine enrollment.
- **Freshness and outage:** historical F57 and F89-F92 require bounded,
  risk-specific freshness/outage behavior and fail-closed new authority when the
  bound is exceeded. W6's tighter numbers are a Connector draft profile proposal,
  not replacements for existing Federation timing values. Approve the exact
  profile relationship and prove clock/ingestion/runtime behavior under M4.
- **Completeness:** F42/F44 establish consistency and witnessed checkpoint roles;
  F86 establishes typed revocation across dependencies. These do not by themselves
  specify a proof that a Connector snapshot contains every relevant accepted
  update through a cut. The C1-C6 source acceptance boundary, coverage commitment,
  cross-domain closure and explicitly bounded omission-trust assumption remain
  genuine specification gaps. Do not invent a completeness claim for witnesses.
- **Scope of governance:** historical F48/F118 and the final profile distinction
  permit explicitly scoped private/consortium deployments without claiming global
  governance. Public/global institutional requirements are not a prerequisite to
  development. That distinction does not select a new private profile here or
  waive the current Connector's controller/normal/emergency obligations.

### Narrow remaining work

1. Fill the deployment bindings already required by WP8: selected scope/profile,
   accountable operators, independently authenticated public roots/keys, exact
   endpoints, real rosters and governing source/proof versions for C1-C6.
2. Resolve only the new contracts: complete-currentness evidence and source cuts,
   dedicated publisher/status authorization and withdrawal/recovery, plus exact
   Connector action/profile and timing mappings still pending at the runtime gate.
3. Implement and verify those bindings with existing verifiers, M3 persistence,
   M4 clock/serialization and lifecycle cleanup; then obtain separately authorized
   real-source pilot evidence. Fixture passes do not satisfy these runtime gates.

No new global governance redesign, universal witness policy, threshold reduction
or controller-only fallback is proposed. This reconciliation changes documentation
only; it grants no activation, READY, commit, push or Stage 3 closure authority.


## Remaining authority gaps: execution plan for review - 2026-11-26

**Goal:** obtain authenticated, complete and current real-source registration
with nonregressing restart state and confirmed lifecycle cleanup, under the
existing WP8 decisions and the Connector acceptance gate.
**Spec:** the six-domain WP8 reconciliation immediately above, C1-C6, M1-M4 and
the existing Stage 3 acceptance requirements in this document.
**Architecture:** scoped commissioning establishes trust; independently verified
source evidence supplies governing state; the Gateway composes currentness,
persistence and time checks before the serialized owner transition. Publication
and status signatures cannot replace governing authorization.
**Tech stack:** existing Python reference verifiers and fixtures, the development
Rust Gateway and Go Connector; no new dependency or deployment choice is made here.
**Execution:** after separate authorization, use the executing-plans workflow
sequentially, one bounded task and focused review at a time. This is a proposed
plan, not permission to execute it or a declaration that its outputs exist.

### Global constraints and dependencies

Preserve frozen registries, approved signer purposes and all applicable
controller/normal 3-of-5/emergency 2-of-5 obligations. No controller-only fallback,
implicit new signing purpose, automatic trust discovery or partial-view admission.
Keep the historical fixtures and their limits intact. Every implementation step
starts with a failing focused regression, then the smallest change, affected tests
and one scoped review; add its checks to the affected CI profile. Commits/pushes
require their own task authority. Use provisioned dependencies and existing resource
guards; live sources, sockets/test PKI, ACL changes and pilot execution need their
applicable action-time scope. Do not touch the original checkout or unrelated Docker
resources. Document approval does not change runtime flags or registration_ready().

Dependency order: **P1 -> P2 -> P3 -> P4 -> P5 -> P6**. P1 may record missing
services, but P2 cannot declare real source bindings complete until they exist or
an explicitly scoped implementation deliverable is selected. P4's storage and time
contracts may be drafted during P2; no integration acceptance skips P3 or P4.

### P1 - Populate the actual commissioning inventory

**Responsible role:** deployment owner supplies assignments; implementer checks
bindings against WP8 F15/F47/F48 and the C1-C6 contracts. Actual people remain TBD.
**Document:** extend this existing record; do not create a competing trust policy.

- [ ] For each of C1-C6, record actual scope/profile, source operator, source ID,
  public key/fingerprint and purpose, authority chain, contract version, endpoint
  identity, dependency set and required log/witness/roster references.
- [ ] Mark each source as existing with retained provenance, available but not
  authenticated, or absent and requiring implementation. Record the independent
  commissioning channel and who can authorize source/status recovery. Keep secrets
  out of the record; a reachable endpoint is not provenance.
- [ ] Check that every proposed assignment is authorized for its exact scope and
  that any claimed independence satisfies the applicable policy. Global institutions
  are required only for the corresponding global claim; do not downgrade the
  selected Connector profile to fit available signers.

**Exit evidence:** a complete C1-C6 inventory with independently verifiable public
provenance and explicit blocked rows. Names/URLs alone do not pass this gate.
**If blocked:** identify the exact missing source/owner input. Existing fictional
fixture identities must not fill the row, and repeated vectors cannot close it.

### P2 - Resolve only the remaining protocol and source-contract decisions

**Responsible role:** protocol owner approves new contracts; source operators
confirm their acceptance, coverage and delivery obligations.
**Document:** this record; any later normative amendment gets its own explicitly
versioned proposal with pinned parents, never an in-place rewrite of old authority.

- [ ] Specify each source's accepted-update boundary, authenticated cut/epoch
  ordering, commitment construction, complete scoped coverage and cross-domain
  dependency closure. Decide explicitly between verifiable coverage and a bounded
  accepted omission-trust assumption; witnesses are not implicitly completeness
  authorities. Include empty intervals, gaps, forks and source replacement.
- [ ] Bind the dedicated publisher and status roles to authorized commissioning
  evidence. Specify publisher withdrawal and independent status-anchor recovery,
  including wire/schema, replay ordering and retained negative effects; W4 currently
  has only an authorized response and must not gain an invented negative variant.
- [ ] Resolve the still-pending Connector action/profile allocation, accepted inner
  artifact versions and the relationship of W6 limits to existing WP8 timings.
  Assign numerical values only through the applicable reviewed profile decision.

**Exit evidence:** exact reviewed schemas, signer-authority matrix, canonical
transcripts and accept/reject rules sufficient for two independent implementations.
Open alternatives remain blockers, not implementation discretion. If a real source
cannot meet the chosen contract, revise the proposal for review instead of relaxing
verification in code.

### P3 - Replace supplied coverage oracles with authenticated evidence checks

**Existing boundaries to reuse:** `nbsr/federation/trust.py`, `cose.py`,
`delegation.py`, `transparency.py`; the versioned normal-revocation/inclusion
verifiers and the existing currentness/source-coverage fixture suites.
**Implementation deliverable:** a separately scoped offline verifier/composition
patch for the exact P2 contract. Name its new module/test paths in that patch's
implementation scope after P2 fixes the interface; do not turn the present symbolic
checker into a runtime provider by renaming its result.

- [ ] Author literal positive and negative artifacts for all six domains using
  approved public test material. Separate coverage acceptance from admission: a
  complete view containing a denial is not permission to register.
- [ ] Independently verify signatures, signer authorization, exact scope and
  dependencies, source cuts/completeness and publisher status. No injected success
  result may stand in for any claimed cryptographic acceptance path.
- [ ] Test omitted accepted records, cross-domain substitutions, missing governance
  evidence, unauthorized signer/roster changes, empty intervals, same-cut conflicts,
  replay and stale evidence. Verify actual controller/normal/emergency semantics,
  not merely mocked verdict propagation.

**Exit evidence:** reproducible byte/transcript and semantic results plus affected
CI selection. Preserve the earlier 92 symbolic cases as historical model evidence;
new composed positives must identify exactly which real-verification boundary they
exercise. Offline cryptographic success still does not establish deployed provenance.

### P4 - Implement and prove restart and time boundaries

**Reuse candidates:** `scripts/inclusion_persistence.py` and
`tests/federation/test_inclusion_persistence.py`; existing client restart/floor
patterns and the `TimeWindow`/observation invariants in the native authority target.
These are starting points, not an approved complete Connector backend.

- [ ] Select the deployment's independent restart anchor, namespace and authenticated
  first-provisioning/recovery procedure. Specify write-before-publication ordering,
  uncertain-commit behavior and compatibility with software rollback under F55.
- [ ] Implement the bounded persistent adapter; test missing/corrupt state, rollback
  of both local files, interruption at each publication boundary and failed cleanup.
  Preserve denial markers, future events and visible ownership on uncertainty.
- [ ] Select the actual clock/uncertainty source and serialized scheduling boundary;
  test clock rollback, excessive uncertainty, suspend/resume, delayed event delivery
  and expiry during verification. Same-cut refresh cannot extend the deadline.

**Exit evidence:** independently anchored restart rejection and measured timer/
uncertainty behavior for the selected environment. Distinguish injected exceptions,
process crashes and power loss; claim only the durability level actually tested.
M3/M4 remain open if evidence is still a memory backend or supplied clock.

### P5 - Integrate the real provider with the development Connector path

**Existing integration boundaries:**
`crates/nbsr-transport/src/connector_authority.rs`, `connector_cleanup.rs`,
`tests/federation/test_connected_authority_vectors.py` and
`interop/nbsr-go-peer/connector/README.md`. Inspect their current callers before
selecting exact production module ownership; test-only source is not promoted by
removing a build guard or changing registration_ready() alone.

- [ ] Implement the P2 provider interface with the approved bounded transport and
  independently provisioned identities. Consume the P3 verifier and P4 storage/time
  results in one serialized final recheck before ownership/admission changes.
- [ ] Prove that authority revision, scope, key, request/session and deadline changes
  between verification and acceptance reject the stale result. Keep partial-view
  rejection separate from processing independently verified negative events.
- [ ] Exercise real parser/verifier-to-owner integration: termination, expiry,
  network outage, reconnect and cleanup failure. No replacement session before
  confirmed cleanup; wrong/stale cleanup tickets must not release the old owner.

**Exit evidence:** focused integration results and one scoped correctness review;
all applicable source/authorization paths enforced without synthetic success inputs.
Any change to pinned runtime source authority needs its separately reviewed versioned
approval. This plan neither refreshes an old overlay nor authorizes live admission.

### P6 - Separately authorized pilot and Stage 3 acceptance review

**Responsible roles:** deployment owner authorizes the exact disposable pilot;
implementer retains evidence; acceptance reviewer evaluates the existing gate.

- [ ] Before execution, define exact hosts/resources, credential provisioning method,
  scope, limits, abort criteria and cleanup ownership. Verify free-space/build guards
  and existing resources without restarting Docker or modifying unrelated resources.
- [ ] Demonstrate real-source Connector registration and current authority, plus
  each applicable revocation mode, publisher withdrawal, stale/missing domains,
  network recovery, process restart/rollback rejection and failed-cleanup retention.
- [ ] Retain commit/dirty-source/binary identity, approved profiles, public provenance,
  redacted commands/logs, observed results and exact cleanup counters. Keep failed
  attempts and distinguish synthetic regressions from actual-source acceptance.
- [ ] Review every Stage 3 obligation against retained evidence. Missing source
  coverage, uncertain restart/time, unverified governance or unconfirmed cleanup
  prevents closure. Track later-stage operational obligations separately; neither
  local pilot success nor this plan claims global governance or production readiness.

**Exit evidence:** an explicit acceptance decision with unresolved items listed,
not an automatic status transition. No READY, activation, commit, push or merge is
authorized by this plan. The immediate next deliverable is P1's concrete inventory;
P2 can prepare proposals around remaining unknowns but cannot fabricate their answers.


<a id="connector-source-inventory"></a>

### P1 document-derived inventory: evidence and missing assignments - 2026-11-26

This is P1's documentation pass, not commissioning acceptance. Reuse C1-C6 for
contracts, the WP8 reconciliation for governing decisions and T1-G3 for verifier
ownership; none of those tables is duplicated or replaced here. The rows below
add only the classification of available source evidence and absent deployment
assignments. "Not established" means not established by the checked documents,
not proof that no such service exists outside this checkout. No endpoint was
contacted, reference resolved or credential store opened.

| Domain | Available evidence / classification | Deployment assignment still not established |
| --- | --- | --- |
| C1 | T1 and historical F47-F49 identify the trust package and scoped authority model. The [config README](../../deploy/single-instance/README.md) explicitly classifies repeated-byte identities and ref:* names as illustrative; no provider or secret-store binding is selected. **Documented contract; no commissioned source evidence.** | Actual scoped trust authority/root custodian, authenticated initial bundle and independent commissioning channel; accepted public key/lineage, log/witness roster and source endpoint. An inventory of authority classes in a registry is not an inventory of deployed authorities. |
| C2 | T2-T4 identify key/ownership/delegation inputs. The [native genesis review](2026-11-14-native-signed-genesis-evidence.md) verifies a bounded retained corpus using supplied test signers, not a runtime authority. **Signed fixture evidence only.** | Real operator, Connector peer key, owner/delegator and exact service/Gateway binding; authenticated live chain/status source and current coverage. gateway.fixture and gateway.example.test in the example are not selected deployment values. |
| C3 | The [Development Profile signer matrix](../protocol/federation-v0.1-development-profile.md#signer-authority-matrix-and-cose-kid-binding) identifies target-controller authority. The [Connector README](../../interop/nbsr-go-peer/connector/README.md) labels authority/revocation receipts synthetic. **Authority rule and synthetic integration; no real controller assignment.** | Exact controller identity/key and authorized target scope; authenticated controller revocation source, acceptance history/cut and recovery operator. Transport success in the harness supplies none of these. |
| C4 | The [normal conformance registry](../protocol/registries/federation-v0.1-normal-revocation-conformance-v1.json) names normal-revocation-v1 and the normal-revocation group, with runtime_enabled=false and live_enabled=false. Its [review](2026-10-11-normal-revocation-conformance.md) labels membership/control domains as supplied fixtures. **Explicit local conformance policy, not deployed roster.** | Actual five-member eligible roster, independently authenticated control-domain evidence, governing configuration, live normal-record source and applicable log/witness sources. No global-trust-v1 substitution. |
| C5 | The same Development Profile defines the emergency authority alternative; C5 and the Connector gate retain its bounded deny-only semantics. No commissioned emergency roster/feed is established by the inspected profile, registry and Connector evidence. **Documented authority rule; deployment unverified.** | Actual eligible emergency members, purpose-bound keys, authorized source/cut, operational notification and recovery assignments. The normal group or local test signers cannot silently fill this row. |
| C6 | W4/W5 define the proposed dedicated publisher/status roles. W8 and the six-domain fixture section explicitly describe supplied trust and symbolic source cuts. **Draft role/receipt contract and offline fixtures.** | Named publisher and independently administered status authority, authenticated grant/status anchor, eligibility ledger, concrete transport identities and withdrawal/recovery authority. No existing WP8 purpose or reconciliation-controller role automatically authorizes these new signatures. |

**Shared unresolved deployment bindings:** the checked record does not establish
an actual selected pilot scope/profile, public fingerprint inventory, authenticated
source-ID-to-endpoint mapping or accepted source-contract versions for these six
rows. Existing approved development contracts remain the baseline; selecting an
operational scope cannot weaken their obligations. The three logical config
references remain placeholders until independently provisioned and authenticated:
`trust_ref`, `registration_policy_ref` and `registration_authority_ref`. Do not
replace them with examples or infer their contents from their names.

**Minimum next input, without secrets:** the deployment owner supplies the intended
scope and accountable role assignments; each selected authority/source owner
supplies public identity/key fingerprints, authorized scope, endpoint identity,
lineage/provenance and an authenticated sample cut/history. The independent
commissioning/recovery custodian supplies the provenance channel and recovery
assignment. Record each item against C1-C6 here only when evidenced. A source not
yet available becomes a specifically scoped implementation requirement, not a
fictional populated row. Whether a missing source is absent or merely undocumented
requires owner confirmation or separately authorized inspection.

**P1 result:** documentation inventory prepared; commissioning gate remains open.
No concrete real-source row can be marked authenticated from this evidence alone.
The remaining proof-format/coverage and publisher-status decisions stay in P2;
M3/M4 and runtime integration stay in P4/P5 rather than being relabelled as missing
WP8 architecture. No existing section required a substantive correction in this
pass; all prior text is retained byte-for-byte.


### P2 draft: real-provider boundary behind ACP/enrollment - 2026-11-26

This specifies responsibilities for a future implementation, not a deployed
provider or a new wire allocation. Reuse the WP8 mapping, C1-C6 source contracts,
W3-W6 draft and P1 inventory above without duplicating them. Actual authorities,
keys, endpoints and independent provisioning remain unverified P1 inputs.

**Composition:** independently authenticated commissioning -> verified WP8 source
records and coverage -> immutable scoped authority snapshot -> policy/credential
services -> existing ACP/enrollment adapters. A separate Connector adapter may
consume the shared verified snapshot only after its registration/profile mapping
is approved. It must not interpret a client ACP result as Connector admission.
The publisher transports/attests the declared view; the Gateway independently
verifies it. Neither the enrollment service nor the reconciliation controller
may manufacture governing authority missing from that view.

#### Existing interfaces and required real implementations

The interfaces in [source_operator_runtime.go](../../client/nbsr-go-client/internal/authority/source_operator_runtime.go)
are injection boundaries, not evidence that their real implementations exist.

| Existing boundary | Required real source and behavior | Connector reuse limit |
| --- | --- | --- |
| ACPRequestKeyResolver / RequestKeys | Resolve the exact device/kid/generation from an authenticated enrollment/credential registry, with validity, status, purpose and operator binding. Unknown or ambiguous identity rejects. Registry writes require the authorized enrollment/recovery path. | Reuse exact-key validation patterns; a client device credential does not become a Connector purpose-14 KAR or establish C2 ownership/delegation. |
| OperatorResultSigner | Obtain the dedicated purpose-bound signer from the deployment's approved key-custody service, authorized by the accepted scoped chain. Check its current eligibility before signing; do not generate replacement keys as a request fallback. | Existing ACP/enrollment purposes 15/16 remain limited to their existing results. W5 publisher/status keys and governing record keys need their own approved authorization; no purpose reuse by analogy. |
| SourceOperatorAuthority.CurrentAuthorityGeneration / DecideAuthority | Read a committed, internally consistent scoped snapshot and independently authorized local policy. Evaluate the exact verified request against governing evidence, dependencies, denials, time and policy; policy may narrow but cannot create authority. Return only existing ACP artifact/status types with the generation actually used for evaluation. | Reuse the decision boundary, not the client result schema. The Connector needs its separately approved inventory/session/request/peer binding and owner lifecycle. |
| BootstrapAuthorizer | Authenticate initial provisioning through the deployment-specific channel and resolve a scoped enrollment entitlement from a durable ledger. Bind the authenticated subject, intended operator/profile and allowed enrollment operation; never derive entitlement from an unverified request field. | Reuse the separation of bootstrap authentication from wire parsing; it does not itself issue service delegation or authorize Connector registration. |
| InitialEnrollmentService | In one serialized decision, bind the authenticated subject to the verified device request, validate the initial-only entitlement and commit the credential outcome. Existing-subject replacement is rejected under the current interface; recovery is a separately authorized operation. | Reuse request/result binding and initial enrollment transaction rules. Connector trust provisioning and registration remain distinct. |
| IssuerResolver / EnrollmentResultIssuerResolver / ACPResultIssuerResolver | Supply validated issuer records from the commissioned root/policy lineage and current status, retaining exact purpose, scope, key and validity constraints. StaticIssuerResolver can hold an already authenticated snapshot; constructing it does not authenticate that snapshot's origin. | Reuse signer resolution checks; full Connector governing closure, threshold packaging and source completeness remain mandatory. |
| CheckpointEvidenceVerifier | Verify the approved inner evidence bytes and their authority/currentness, independently of the outer ACP result signature. Reject injected success labels, missing domains, stale cuts and inconsistent dependencies. Produce claims only for the exact request/operator/profile and verified snapshot. | The existing client CheckpointClaims is not a six-domain Connector proof. A versioned mapping/adapter is needed; W3 evidence must not be silently serialized into existing opaque bytes and treated as approved semantics. |
| GenerationFloorStore / EnrollmentStateStore | Implement the existing pristine-versus-lost-state distinction, durable publication and authenticated recovery contract. Preserve committed identities, retained denials and scope-specific safety state; uncertain writes fail closed. | Client enrollment storage or idempotency persistence does not supply all Connector C1-C6 floors. Reuse M3 invariants; define the exact Connector namespace and independent anchor before use. |
| NowUnix / Clock | Supply the selected deployment clock and enforce the approved uncertainty/monotonic policy at decision and publication boundaries. A default wall-clock callback is not proof of W6 uncertainty bounds. | Apply M4; do not substitute ACP wall time for the Connector's bounded authority window. |

#### Snapshot acquisition and publication contract

1. Load the independently provisioned trust context and exact C1-C6 source contracts.
   Resolve only explicitly authorized sources. Network identity is transport evidence,
   not permission to trust new roots, roster members or status signers.
2. Ingest original authenticated records and required proofs; perform resource,
   canonical encoding, signature, purpose, scope, lineage, typed governance and
   source-coverage checks. Reuse existing verifiers under their approved versions;
   no generic single-signature fallback for threshold evidence.
3. Construct a candidate immutable view with all relevant dependency bindings,
   cut vector, retained denials and future events. P2's not-yet-approved coverage
   proof/omission-trust decision remains required; an unimplemented check cannot
   be replaced by a locally incremented revision or an empty result.
4. Under serialized commit control, recheck the governing context, status, clock
   and current floors. Persist the candidate safety state using M3 before publishing
   it for decisions. A failed/uncertain commit cannot publish fresh authority or
   release ownership. Verified negative effects follow their approved typed path
   even when a complete positive view is unavailable.
5. Return a decision tied to the exact installed snapshot, with a final revision
   and expiry check before result publication or Connector ownership transition.
   Source succession, policy change or revocation invalidates affected pending work;
   it cannot renew expired authority or clear retained withdrawal markers.

The scalar client AuthorityGeneration must identify a committed client-authority
view under its existing rules. It is not a comparison rule for unrelated C1-C6
counters. Define an explicit, reviewed snapshot-to-client-generation binding if
this shared provider serves ACP, while retaining the full Connector cut vector.
Never derive the generation from HTTP success, wall time or publication attempts.
No concrete mapping or new serialization is allocated by this draft.

#### Enrollment atomicity and authorization boundary

[EnrollmentHTTPClientConfig](../../client/nbsr-go-client/internal/authority/enrollment_client.go)
explicitly leaves deployment bootstrap authorization outside generic enrollment
wire serialization. Select and review the authenticated provisioning channel;
do not add an ad hoc token/header or weaken TLS to make a demo enrollment work.
BootstrapAuthorization currently exposes only Subject, so the service must resolve
scope/expiry/consumption in its trusted ledger, or propose an interface amendment
if that cannot safely express the approved entitlement. Subject text alone is not
an enrollment grant.

Consuming the entitlement, assigning the initial credential and retaining its
terminal request/result binding must have a documented atomic recovery boundary.
Coordinate that boundary with the runtime's transactional idempotency store: a
crash after entitlement consumption cannot mint a second credential or silently
repeat initialization. Exact retries recover the committed outcome; conflicting
requests reject. Uncertain outcomes remain blocked until reconciled, never repaired
by dropping ledger entries. Backend choice and cross-store transaction strategy
are implementation decisions still to specify, not guarantees of the current API.

#### Focused acceptance requirements and remaining decisions

Before claiming a real-provider implementation, demonstrate: unprovisioned/ambiguous
key rejection; valid signature with wrong purpose rejection; unauthorized local
policy expansion rejection; expired or replayed bootstrap rejection; conflicting
initial enrollment and post-consumption crash recovery; outer-valid/inner-invalid
freshness rejection; all C1-C6 missing/stale/conflicting coverage negatives; source
revision or revocation change during evaluation; uncertain durable publication;
clock rollback/uncertainty failure; and cleanup failure retaining the exact owner.
These are required future tests, not results obtained by this documentation change.

Existing transport, codec, key-resolution, idempotency and restart checks are reuse
candidates. Still missing are the real source assignments, approved completeness
proof, dedicated publisher/status authorization and withdrawal format, any needed
client-generation/Connector mapping, provisioning transaction backend and M3/M4
runtime evidence. Keep these as P1-P5 gates; do not invent a second set of contracts
or change approved WP8 semantics. This draft authorizes no activation, READY,
commit, push or Stage 3 closure.


#### Offline provider seam vectors - 2026-11-26

The approved provider direction now has a separate bounded
[literal fixture package](../../vectors/acp-provider-contract-draft1/vectors.json),
[checker](../../scripts/verify_acp_provider_contract_vectors.py) and
[tests](../../tests/protocol/test_acp_provider_contract_vectors.py). These add only
proposed provider transaction/publication seams. Existing Go enrollment signature,
request binding and runtime idempotency tests remain in their current files; the
currentness and six-domain coverage packages remain unchanged. No second copy of
those protocols or verifiers is introduced. Expected outcomes/final states were
authored independently of the checker; no generator calls it to choose expectations.

The 28 literal traces contain 6 positives and 22 negatives. Positive traces cover
initial reservation/commit, exact pending/committed retries, authenticated matching
reconciliation after an uncertain commit, recovered replay and valid publication.
Negatives cover denied entitlement, subject/request conflicts, uncertainty blocking,
wrong/unverified reconciliation, commit without reservation, uncertain completion,
credential replacement, unknown operations, failed supplied verification/storage/
clock/signer/policy checks, changed revision/digest/policy, expiry equality and
attempted conversion of a client ACP result into Connector registration, and
publication while enrollment is pending or uncertain.

The checker is a symbolic offline model. subject-a, request-a, credential-a and
snapshot digests are opaque fixture labels, not serialized identities, keys or
hash proofs. Authorization, storage confirmation, clock validity, policy narrowing
and inner verification are injected oracle verdicts, never authenticated provider
outputs. The model reserves one credential label and never resets uncertainty to
pristine; matching authenticated committed evidence is its only reconciliation
success. It does not specify a real storage recovery algorithm. Positive pending
and replay traces mean expected bookkeeping, not new authority or admission.
OFFLINE_PUBLICATION_VALID is likewise a fixture result, never READY.

Standalone publication cases assume an already authenticated actor; pristine
means no transaction in this trace, not permission for an unenrolled device.
The model does not execute cryptography, real entitlement expiry/consumption,
cross-store transactions, crashes, revocation delivery, clock uncertainty estimation,
C1-C6 verification or the concurrent Gateway lifecycle. Those P2-P5 obligations
remain open; existing Go tests are referenced as coverage ownership, not rerun or
claimed as new evidence here. No sockets, Docker, key generation or filesystem
credential/ACL operations are required by this package.

Focused commands from the isolated root:
```text
python -B -m scripts.verify_acp_provider_contract_vectors --check
python -B -m pytest -q -p no:cacheprovider tests/protocol/test_acp_provider_contract_vectors.py tests/protocol/test_connector_currentness_vectors.py tests/protocol/test_connector_source_coverage_vectors.py tests/ci/test_ci.py -k "not connector_docker_supervisor"
```
CI's python-protocol profile selects the checker and the tests through its existing
tests/protocol collection. Literal traces pin intermediate results and final state;
unit checks also reject truthy non-booleans and preserve consumed ownership during
failed reconciliation. Hosted execution and real-provider acceptance are not implied.


### Pilot selection and remaining trust choices - 2026-11-26

**User-selected direction:** a pilot with external operators/partners that have
existing authorities. **Assignment status:** the user has not identified any
partner or authority. This is a target topology, not evidence that a suitable
provider exists, participates in NBSR or has agreed to a pilot. No partner outreach,
endpoint connection or activation is authorized. Keep P1's six-domain inventory;
fill evidenced assignments there rather than creating a second inventory.

#### D1 - Qualify a partner before choosing a product or endpoint

Recommend a bounded first pilot with one service, one Connector and one Gateway,
while preserving all applicable governing authority modes and independence rules.
The number of transport participants does not set the number of governing signers.
Do not infer independent authorities from multiple containers, keys or accounts
under one administrative control.

A candidate partner must supply public documentation or an independently
verifiable statement identifying its operator identity, authority scope, key
provenance/rotation, governing roster/control domains, signed record/proof formats,
revocation distribution and coverage semantics, clock/availability commitments,
and accountable commissioning/recovery contacts. Check those against C1-C6 and
the approved WP8 mapping, recording supported, adapter-needed and unsupported
requirements. A CA certificate, OIDC issuer, generic signing service, ISP status
or HTTPS API does not by itself qualify as an NBSR governing authority.

If a candidate offers a compatible authenticated source, specify a narrow adapter
that preserves original signed records and all authority checks. If it only offers
key custody, identity bootstrap or infrastructure, classify that limited role;
do not relabel it as a complete authority provider. If no candidate can supply the
required authority and evidence, the external-pilot gate stays blocked. Offline
implementation can continue only under explicit fixture boundaries, without
substituting the previously unselected private deployment profile.

#### D2 - Recommended coverage choice: source-authenticated cuts

For the external pilot, recommend independently authenticated per-domain source
cuts and coverage attestations over the exact accepted history/scope. The
publisher assembles and transports them; its own signature alone is insufficient
for a new positive acceptance. Reuse W3's required_evidence_refs and existing
artifact verification where applicable; do not silently invent an object type or
purpose for a source attestation. P2 must specify and approve the exact encoding,
signing authority, commitment and verification rules before implementation claims.

This chooses stronger separation than trusting the publisher alone, but is not a
cryptographic proof that an authoritative source never withheld an update. Each
source's acceptance boundary, honesty/completeness assumption and independent
observation/audit must be documented. Inclusion and consistency still do not prove
absence of omissions. Unknown coverage, missing domains or mutually inconsistent
cuts block a fresh positive view under existing W3/W6 rules.

**Alternative not selected:** publisher-only completeness under an explicitly
accepted omission-trust assumption. If a future partner cannot supply the
recommended source evidence, return for that specific trust decision; do not
fall back automatically or claim that a fresh signature closes the gap.

#### D3 - Recommended publisher/status authorization choice

Reuse W5's distinct publisher and status keys. The independently authenticated
commissioning package authorizes the scoped PublisherGrant and pins the status
anchor; the status service maintains an independently administered grant/key
eligibility ledger. Actual organizations, keys and custody remain P1 assignments.
Separate key IDs alone do not prove administrative independence, and the status
service never replaces controller/normal/emergency governance.

Require a request/view-bound authorized status receipt for each fresh acceptance.
Choose a separately authenticated withdrawal path with retained negative markers,
and recovery through the independently authorized commissioning successor process.
A later authorized receipt cannot erase a withdrawal by itself. Exact withdrawal
schema, signer authorization, ordering and recovery transitions remain P2 decisions;
this recommendation does not add a negative variant to W4's existing draft.

#### Next deliverables and approval boundary

1. Identify candidate partners and obtain public capability/provenance information;
   populate only evidenced P1 assignments. No names are invented in this record.
2. Review D2/D3 as the recommended trust choices. Their acceptance is separate
   from the already selected external-pilot direction and does not approve a wire
   format, endpoint, credential or live run.
3. Once candidate capabilities and the trust choices are settled, produce the
   exact P2 proof/withdrawal contracts and compatibility mapping, then implement
   the P3-P5 boundaries already planned. Do not repeat earlier lifecycle/vector
   work without new integration risk or evidence of a defect.

No current vendor, partner availability or external authority compatibility was
researched or verified in this step. No activation, READY, commit, push or merge
follows. The concrete external-pilot blocker is now explicit: no identified
partner with authenticated C1-C6 capabilities, rather than missing WP8 principles.


## Stage 3 provider-to-registration integration proposal — 2026-11-28

Status: proposed for review before implementation. This appendix connects the
existing M1/M2, W1–W8 and C1–C6 sections; it does not replace them or approve their
remaining runtime/deployment decisions. Inspection baseline:
`97542f654656a1286627dc4a87ad9a3cd0dbeed2`. No runtime, wire allocation, READY,
Stage 3 closure, real source commissioning or publication is authorized here.

### Existing implementation seams and proposed ownership

| Existing seam | Proposed connection | Boundary to preserve |
| --- | --- | --- |
| `deploy/single-instance/validate_config.py`: `trust_ref`, `registration_policy_ref`, `registration_authority_ref` | A separately reviewed provisioning consumer resolves and authenticates the references according to M1 and the source register below. | The current validator remains side-effect-free and reports `CONFIG_VALID_OFFLINE`; it must not open references or turn configuration validity into readiness. |
| `client/nbsr-go-client/internal/authority/http_provider.go` and `restart.go` | Reuse bounded transport and fresh-start/persist-before-publication patterns where applicable to W1 and M3. | These are Go client mechanisms, not a Rust connector provider. Reuse the design and conformance cases; do not import ACP operations, purposes 15/16, client identity or a Go internal package into connector governance. |
| W1–W8 currentness draft and its existing checker | A destination-side verifier authenticates the paired publisher/status response, all inner dependencies, source coverage and retained state. | The fixture checker is a reference for the draft, not a production verifier or permission to trust injected verdicts. The actual transport and production module placement remain implementation-review decisions. |
| `crates/nbsr-transport/src/connector_registration.rs`: `Authority::verify`, `revision`, challenge/proof revalidation | A sealed verifier-owned view supplies an attempt-specific authority result; the registration owner rechecks it at final commit. | This module is test-only. Its publicly constructible `Decision` is not the future runtime API; no caller may manufacture a positive result. |
| `crates/nbsr-transport/src/connector_authority.rs` and existing cleanup ownership | Reuse validated typed negative enforcement and exact cleanup-ticket ownership under the same serialized coordinator. | `registration_ready()` remains false. Normal negative enforcement under supplied trust does not establish complete positive authority or all governing modes. |
| `interop/nbsr-go-peer/connector/coordinator.go` and the Go/Rust loopback harness | Reuse the existing request/proof/renewal and owned transport lifecycle once the destination authority boundary is approved. | Connector-side checks and TLS/exporter proof cannot replace destination authorization. Replacing `SyntheticAuthority` alone is not Stage 3 acceptance. |

Proposed flow, without a new wire field or API commitment:

```text
Authenticated provisioning + commissioned C1–C6 source contracts
    -> bounded currentness fetch (W1–W6)
    -> independent signature / dependency / coverage / time verification
    -> serialized recheck and durable safety-state commit (M3/M4)
    -> immutable verified view, never a registration permit
    -> exact registration-attempt binding and final revalidation
    -> existing registration ownership / acceptance or rejection
```

The adapter joins the existing `Binding` fields (profile/action, connection,
session, peer, service, canonical Gateway text ID, operator, request digest,
dependency digest and policy) with the exact operation counter and current view.
The counter stays in its existing operation namespace; it is not a new Binding
or wire field. Admission must complete within the applicable authority,
currentness, policy, challenge and request deadlines. The challenge deadline
bounds proof completion, not the lifetime of an accepted registration. Registration
lease and admitted-work lifetime retain their existing independent authority,
renewal and drain rules; this appendix does not shorten or extend them. View
validity alone does not mean eligibility: an authentic complete view can contain
an applicable denial.

Final admission must recheck context, revision, time, outstanding attempt and
cancellation under the same serialized ownership boundary. Context succession,
expiry or a revision change invalidates a stale completion. The network fetch
must not hold that ownership boundary; only a bounded verified candidate reaches
publication. Higher floors and retained events are committed before publication;
uncertain persistence blocks new use and preserves ownership. Startup restores
safety state, never a live permit or pending challenge. Existing M2 failure rules
continue to distinguish invalid input, freshness loss and authenticated typed
negative effects; already verified negative evidence remains processable while
positive admission is blocked. No refresh may restart work grace or clear denials.

### Source and evidence register: initial unfilled deployment record

This register instantiates S4's tracking requirement without repeating the source
contracts. C1–C6 remain document labels, not wire domain IDs. `UNSELECTED` means
no accepted deployment assignment is recorded here; `UNVERIFIED` means no
qualifying authenticated evidence is linked here. Neither means an empty history
or proof that an external source cannot exist. Existing fixtures do not fill a row.

Maintain C1–C6 assignments and their accepted evidence only in the existing
[P1 source inventory](#connector-source-inventory). The table below tracks the
supporting roles and mechanisms; its C1–C6 row is a cross-reference, not another
assignment/status register. When a source is accepted, append its versioned
evidence there without erasing the original unassigned assessment.

| Record | Existing contract to satisfy | Accountable real source / custodian | Qualifying evidence reference | Current state |
| --- | --- | --- | --- | --- |
| Commissioning and recovery | M1, W5, S1/S4: independent package authentication and authorized succession | UNSELECTED | UNVERIFIED | Blocks trust import |
| C1–C6 | Existing domain contracts and [P1 source inventory](#connector-source-inventory) | Maintained in P1 | Maintained in P1 | See the single source inventory |
| Publisher / distribution | W1, W4/W5, S1/S2: aggregation, source ingestion and completeness responsibility | UNSELECTED | UNVERIFIED | Blocks authenticated currentness |
| M3 state custodian | Independent recovery anchor, durable floors, retained denials/events and uncertain-write reconciliation | UNSELECTED | UNVERIFIED | Blocks safe publication/restart |
| M4 clock / coordinator | Reviewed uncertainty source, monotonic failure latch and serialized event/admission commit | UNSELECTED | UNVERIFIED | Blocks timed runtime acceptance |

For each selected row, attach an immutable evidence record containing: accountable
operator and control-domain relationships; exact scope and source-contract version;
public signer fingerprints/roles and authorization lineage; package/grant/artifact
digests and validity; independently authenticated provisioning provenance; and the
applicable accepted-history/coverage-cut evidence. Record transport identity and
policy by an operator-owned reference, not by placing private endpoints or
credentials in this public document. C6 also requires independent withdrawal and
recovery evidence. M3/M4 use their recovery/time evidence instead of pretending to
be governing feeds. Keep secrets, private keys and raw credentials out of both
this register and test logs.

Each evidence record must distinguish proposed, supplied and verified material,
name its reviewer and record the exact source revision, verification command,
result and limitations. Source selection or passing fixture tests cannot mark a
row accepted. Acceptance requires its existing contract's evidence and explicit
review; changes require authenticated succession, retained history and invalidation
of old in-flight attempts. Cross-reference shared evidence rather than copying it
across rows; shared hosting does not establish independent control.

### Smallest next deliverable and acceptance boundary

Before implementation, fill/review the source assignments and choose the still-open
completeness, M3 and M4 mechanisms identified above. Reuse the existing W7 and
C1–C6 acceptance matrices. Their supplied-trust and symbolic coverage suites remain
separate historical evidence; do not create another equivalent vector package.

The later adapter-specific checks should cover only the missing composition:
valid full evidence plus exact request binding; a wrong service/peer/session or
counter; a view changed between challenge and proof; cancellation or late fetch;
uncertain persistence before publication; fresh restart with retained denials;
and applicable negative enforcement while refresh is unavailable. Assert that a
failed registration attempt creates no registration or dispatch for that attempt.
Rejected unrelated input must not invalidate an existing verified view or owner;
a refresh transport error alone must not revoke still-valid authority. Test
freshness expiry, uncertain-persistence blocking and authenticated typed negative
effects separately under M2. Existing work keeps its independent bounds, with no
ownership release without confirmed cleanup.
Reuse existing codec/signature, registration and cleanup tests for their own
boundaries. Test results, source evidence and later real loopback acceptance must
be recorded separately; none is claimed by this documentation-only proposal.


## Consolidated checkout and retained lifecycle evidence — 2026-11-28

This is source/evidence reconciliation, not a new live trial or Stage 3 closure.
The continuation branch is `codex/nbsr-v3-wp0-wp1`, starting at
`e82a2fc036bad41ebddf3d2203243edf8075ae5b`. The separate clean checkout preserves
the dirty original checkout. Published P1, Docker harness and offline integration
are already in that ancestry. The older admin/JSON branches add no missing runtime.
Existing unpublished ACP provider-contract and Option C offline additions were
copied from the preserved `publish-currentness` checkout, without changing their
code/test/vector bytes; prior document additions and current signing/P1 guidance
are retained. These are existing offline fixtures, not a new provider implementation.

The [reconciliation receipt](2026-11-28-connector-evidence-reconciliation.json)
records exact external evidence locations, receipt/log digests, binary hashes,
source-snapshot checks and differences from the current base. Original artifacts,
including unsuccessful attempts, remain in their operator-owned evidence directory.

| Retained Docker case | Result | Cleanup-inclusive duration | Source identity |
| --- | --- | --- | --- |
| SIGTERM and process restart | PASS | 3.99 s | `71063cdd` plus `docker-attempt-7/source` |
| SIGKILL and process restart | PASS | 9.44 s | Same base plus `sigkill-attempt-1/source` |
| Network loss/restoration and supervised replacement | PASS | 11.20 s | Same base plus `network-attempt-1/source` |
| Automatic reconnect in the same process | PASS | 10.67 s | Same base plus `auto-network-attempt-1/source` |
| Five network cycles, six accepted sessions | PASS | 40.90 s | Same base plus `five-cycle-attempt-1/source` |
| Injected cleanup failure and explicit retry | PASS | 14.72 s | Same base plus `cleanup-failure-attempt-1/source` |

Full historical base: `71063cdd50b27ebbbcd57ce011f20f6743b815a0`.
All 99 recorded source-snapshot hashes and all 12 binary entries were checked
against retained bytes. Each receipt reports no cleanup errors and equal before/
after resource inventories. Redacted logs remain available. Earlier Docker attempts
1–5 failed; attempt 6 passed before the final address-policy refinement; attempt 7
is the retained final graceful result. Their failures were not removed or relabelled.

These were dirty-source trials, not clean-SHA runs. In the latest cleanup-failure
snapshot, all 17 recorded source files match the current base after CRLF comparison
except `docker_trial.py`; earlier snapshots differ in additional harness files.
Neither this subset comparison nor retained PASS certifies the current build.
The later supervisor hardening has eight passing local unit tests here, not a new
live Docker receipt. Existing loopback regression log `loopback-final.log` reports
one aggregate test passed; its report describes the internal 19-case matrix.

### What remains for a separately authorized VM verification

First select one immutable consolidated source and retain its build/fixture hashes.
The Docker supervisor uses Docker-specific process/network observations and private
fixture IPC; it is not a drop-in VM launcher. Review an existing VM runner's exact
support before reusing it, rather than claiming the Docker cases already ran there.
Then verify the supported registration/renewal, restart/kill, network/reconnect and
cleanup-retention cases on two endpoints, retaining raw redacted logs, process
identity, generation changes, socket release and exact cleanup ownership. A prior
reported SPHERE registration/renewal success is not substituted for those logs or
for this current-source matrix. No VM execution or adaptation is authorized here.

Real C1–C6 authority, trusted currentness/time, independent durable rollback state
and private-service dispatch through accepted registration remain separate gates.
The six Docker receipts explicitly use synthetic authority and do not establish
READY. VM success under the same fixtures would not close those gates.

Consolidation checks: 69 focused pytest cases, eight supervisor unit tests, retained
ACP vectors (6 positive / 22 negative), Option C fixture validation and scoped Ruff
passed. The initial broader selection failed on sparse-missing fixtures/workflows
(52 failed, 73 passed, one deselected); after targeted materialization the focused
selection above passed. The broader CI suite was not rerun. CI command inspection
confirms the existing python-protocol profile collects the imported protocol and
federation tests and selects the ACP checker. No new Go/Rust build, live Docker
trial, VM access, performance run or hosted CI execution occurred.


## Positive two-VM Connector verification — 2026-11-28

This later, separately authorized trial advances only the positive registration/
renewal case above. The consolidation snapshot and older SPHERE report remain
historical; their no-new-trial statements do not describe this later run.
No additional VM trial was run while recording this documentation.

- Runner commit: `1278d1942da5ef96c72449a09dac8d0e94440c96` (`codex/nbsr-v3-wp0-wp1`).
- Worker source base: `38f485cf332480e919b38f26abe9901a800e7a80`, plus the two-file VM overlay generated
  by that runner. This is **base plus overlay**, not a clean-base binary claim.
- Executed runner SHA256: `1e46f255b67a0fd698e3e1c7c14051386d65731b7469c5536277a36d2b2a66bb` (raw local file bytes).
- Scope: one real Go Connector → Rust Gateway exchange on two Linux/amd64 VMs,
  with mutual TLS/QUIC and explicitly synthetic authority. Only the Rust test
  `isolated_go_rust_control_registration` was selected.

### Retained build and trial evidence

Operator-local evidence root (not embedded in the repository):
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-vm-build-1278d194`.
The trial is `vm-positive-attempt-1`; build commands, image IDs, resource guards,
compiler output and source inventory remain under the same root. `verification.json`
is the **build-only** receipt; the later live result is in the trial's `result.json`.
The build receipt's `vm_execution=false` does not describe the later trial.

Workers were built from existing offline caches with networking disabled and two
jobs, without executing tests during build. Go took 26.05 seconds and Rust 43.05
seconds; both exited 0 and their task-owned build containers were removed.
The manifest retains original and overlaid source hashes. The source inventory
covers 183 tracked files under the Go module, Rust crate and development fixture
package. The manifest is an operator build declaration, not a build attestation.

The following retained bytes were rehashed locally when documenting the result:

| Artifact relative to evidence root | SHA256 |
| --- | --- |
| `artifacts/go-connector` | `0f4cd69df266ce76634f48f0a2950a8304aea3d1f6e75391d9536cad6a2fc3fa` |
| `artifacts/rust-gateway` | `f4667f52e2deb115aa0dcc4826264ea74e16491086c7e0811c706b75eb11c284` |
| `artifacts/request.cbor` | `6f0cfca054c669b9cd83194840b476aebf1e81f5bc32df2dc014452195e10ebe` |
| `artifacts/manifest.json` | `3173015386e16603ebc5d301011b40e80669b11e955922ce3a71159774c646e6` |
| `source-inventory.json` | `ea65a09447e859eef9da204389c3a2571a256f36f3ddb033cb10f0d780fcc409` |
| `overlay.patch` | `77f17e3431f1829cd058085267a7ab9901e2c17f1addb2f471e60f0f303eea81` |
| `vm-positive-attempt-1/result.json` | `6a0445942d1ea2e73d52b4439d70f4ba99617ccb422e82d7d1d255ccebe677b1` |
| `vm-positive-attempt-1/redacted.log` | `3926acad9c4a03644a42d1d201c39cb82258f5195925830908d08c718eed306b` |
| `vm-positive-attempt-1/cleanup-independent.json` | `eef9ac7966998d2c4bb97307b7355d6ca623b31b3e527aa8aded83a0226e6b98` |

### Observed result and cleanup

**PASS**, 82.707684 seconds including staging and runner cleanup, within the
120-second total bound. The positive worker path validated registration and renewal
on one connection. The retained log records peer verification, one test passed,
Connector socket release/exit 0 and Gateway cleanup. The Gateway marker requires
`gateway_socket_released=true owner_count=0`; both local SSH exits were 0.
The receipt retains `errors=[]` and `cleanup_confirmed=true`.

Both task-owned staging directories were removed. A subsequent independent
read-only check on each VM returned exit 0 and
`staging_absent=true owned_workers_remaining=0`. It checked the exact trial staging
path and executable links for the worker names, including deleted executable paths;
it did not stop unrelated processes. Socket release is established by the worker
checks, separately from this post-run process/directory check. Trial receipt/log
hashes are also retained in `vm-positive-attempt-1/evidence-sha256.json`.

### Remaining boundary

This proves only the retained positive two-VM synthetic-authority case. It does not
establish VM restart/SIGKILL, network loss/reconnect, cleanup-failure injection,
real C1–C6 authority, trusted time/currentness, durable rollback protection or
private-service dispatch. Those gates remain open; `ready=NOT_ESTABLISHED` and
Stage 3 is not closed. Lab 8765 and the 20k controller were not used or modified.


## Concrete deployment choices for review — 2026-11-28

Status: **PROPOSED, NOT APPROVED OR IMPLEMENTED**. Baseline is runner commit
`1278d1942da5ef96c72449a09dac8d0e94440c96` and the retained positive VM receipt
above. This section makes the existing D2/D3 and M1/M3/M4 direction actionable;
it does not commission a source, allocate wire values, enable a registry flag or
close Stage 3. Keep the single [C1–C6 inventory](#connector-source-inventory) and
[source/evidence register](#source-and-evidence-register-initial-unfilled-deployment-record)
as the assignment records; their UNSELECTED/UNVERIFIED entries remain unchanged.

### Recommended source choices, using the existing domain contracts

Retain the external-pilot direction: qualify an actual authority partner against
C1–C6, rather than treating a generic identity provider or our own test keys as that
partner. Use one configured distribution endpoint for the pilot; the destination
Gateway independently verifies every inner object. The following are proposed
source responsibilities, not claims that operators or endpoints already exist.

| Existing row | Concrete source choice and reused verification |
| --- | --- |
| C1 | The scoped trust authority supplies the authenticated FederationTrustBundle and root/roster/policy succession. Commissioning establishes the initial trust independently. Reuse the bundle, COSE and applicable Option C verification; never let the package authenticate its own initial root. |
| C2 | The actual name owner and authorized delegates supply signed NOR/delegation history; the appropriate IDENTITY_ROOT supplies transport-key KARs. Reuse delegation verification, purpose-14 KAR and native genesis/request-binding checks, retaining their supported-scope limits. An unsupported ancestry must reject, not use the genesis-only shortcut. |
| C3 | The exact target controller supplies authenticated controller-mode records and its accepted-history cut. Reuse typed target/scope checks; a valid unrelated controller signature cannot act. |
| C4 | The commissioned normal authority set supplies the normal 3/5 record, governing roster/control-domain evidence and applicable inclusion/checkpoint/witness proofs. Reuse normal-revocation-v1, Option C and the approved v2 inclusion composition; global-trust-v1 is not a substitute. |
| C5 | The independently qualified emergency authority set supplies emergency 2/5 evidence under its own authorization. Reuse bounded deny-only rules, including the existing maximum duration; it cannot grant, restore or terminate. Do not infer its membership from C4. |
| C6 | The publisher transports the complete scoped view; a separately administered status authority supplies grant/key eligibility. Adopt D3's separate keys and independent commissioning/status anchor. Administrative independence needs evidence, not just distinct key IDs. |

Adopt D2's source-authenticated cuts and coverage attestations, including empty
intervals, with one consistent cross-domain dependency closure. Reject missing or
conflicting coverage for positive acceptance. Source honesty and accepted-update
coverage remain explicit trust assumptions; log inclusion is not proof of no
omissions. Do not silently fall back to publisher-only completeness. Existing
independently verified applicable negative events still take effect when a full
positive view cannot be assembled.

**Acceptance before implementation:** fill the existing inventory with actual
operators, permitted scopes, public key/purpose lineage, endpoint/TLS identities,
accepted-history boundaries and immutable evidence references. The protocol owner
must approve the remaining P2 cut/coverage and publisher-withdrawal schemas,
signer-purpose allocations, Connector profile/action and timing bindings. This
proposal selects the approach; it does not invent their encodings or numeric IDs.

### M1 choice: independently commissioned package, explicit local import

Choose an operator-delivered immutable bootstrap package, with its expected digest
and commissioning approval delivered through an independently authenticated change
record/channel. The publisher download, its TLS certificate and a signature whose
root is only inside the package cannot supply that independent trust. The deployment
owner must identify the actual channel and authorized approvers; no additional
protocol signing quorum is implied by this operational approval record.

Reuse M1's complete package binding: provisioning epoch and exact identities/scope,
all governing roots/rosters/policies, publisher grant/status anchor, distribution
identity, M3 recovery namespace, M4 policy, and content digests joining the three
existing logical references. A separate provisioning consumer authenticates and
imports these as one context. Keep `validate_config.py` offline and unchanged.
Import publishes no registration and no READY. Updates/recovery require authorized
succession and retained history; a missing local store cannot become first install.

**Proof required:** mismatched package/digest/channel, swapped reference contents,
wrong scope, stale epoch, unauthorized successor and missing prior state all reject.
Retain the public commissioning record and exact package digest; never private keys.

### M3 choice: local SQLite state plus an independent recovery anchor

Propose a single-writer local SQLite database on the Gateway host, using WAL and
`synchronous=FULL`, with restricted ownership and bounded transactions/checkpoints.
This is a new adapter/dependency choice for review, not a claim that SQLite is
already provisioned. Reuse `scripts/inclusion_persistence.py`'s state/uncertain-commit
invariants and the client restart/floor ordering, not its memory backend or the
test-only filesystem trial as production storage. SQLite's commit synchronization
supports local durability, but does not detect restoring an old valid database or
VM snapshot. See [SQLite synchronous semantics](https://www.sqlite.org/pragma.html#pragma_synchronous).
Actual filesystem/virtual-disk durability still needs measured acceptance.

Choose a separately administered recovery-anchor service outside both trial VMs
and outside their snapshot/backup rollback domain. Pin its public identity and
namespace through M1; do not co-locate its rollback state with the publisher or
Gateway backup. The deployment owner must qualify its own non-regression/recovery
mechanism. A third VM or another ordinary database alone does not prove independence.
Its authenticated, request-bound reads and compare-and-advance receipts are a
**proposed contract requiring P2 review**, not an existing API or signer allocation.

Proposed ordering under one serialized writer:

1. Verify the candidate and retain the exact canonical safety snapshot locally as
   pending, including prior/current transaction identity. Keep lineage, per-domain
   floors, denials and event bindings distinct; a storage transaction sequence is
   not a replacement authority revision. Persist no live permit or registration.
2. Ask the independent anchor to compare the expected predecessor and durably bind
   the successor snapshot digest/transaction. Same-transaction retry is idempotent;
   conflicting same-sequence content, regression or an unknown response blocks
   positive publication. Do not roll back an acknowledged anchor advance.
3. Durably finalize the matching local snapshot/receipt, then recheck current
   authority, time and exact attempt binding before publishing a verified view.
   Any write/acknowledgment/finalization uncertainty keeps admission blocked.
4. On restart, obtain a fresh authenticated anchor response and fresh currentness.
   An exact pending snapshot may be reconciled only against its exact anchor
   receipt and verified contents. Missing/conflicting/older state requires the
   authorized recovery path; absence is pristine only with authenticated first-
   provisioning evidence. Never restore live registration from disk.

Network/storage waits must not hold the coordinator event loop. Re-enter it with
the exact revision/attempt; intervening negative events or time changes invalidate
a stale positive completion even if its storage/anchor operation succeeded.

This is deliberately not an atomic transaction across two services. Failure at
any boundary leaves a recoverable pending/uncertain state. Anchor outage blocks
new publication, not independently required revocation enforcement: retained
negative effects and existing work use their current rules, with no invented
termination or ownership release. Disk-full/capacity exhaustion blocks new work;
never evict safety tombstones merely to free capacity. Compaction requires the
existing retention obligations to remain provable.

**Proof required:** restart with both local files rolled back, anchor regression,
missing/corrupt state, response loss before/after anchor advance, crash at every
publication boundary, conflicting retries and disk-full. Distinguish injected
exceptions, actual process death and power loss; do not claim an untested level.

### M4 choice: qualified NTS time with an explicit uncertainty adapter

For the Linux pilot, propose chrony with NTS-authenticated, explicitly commissioned
time sources and a read-only local monitoring adapter feeding the existing
`TimeWindow`/observed-time checks. Neither chrony installation nor an NTS exchange
has been verified on the VMs. NTS authenticates time transport; source correctness
and an acceptable error bound require separate qualification. See the official
[chrony NTS configuration](https://chrony-project.org/doc/4.6/chrony.conf.html) and
[tracking measurements](https://chrony-project.org/doc/4.6/chronyc.html#tracking).
Do not use unauthenticated fallback or infer trusted time from a TLS connection.

The adapter must construct a conservative earliest/latest UTC interval using the
measured offset, delay/dispersion, sample age and an approved drift/error allowance.
Root dispersion alone is not the entire bound. Use a suspend-aware monotonic clock
for elapsed time and serialized deadlines; fresh validation is required after
restart/resume or a detected discontinuity. Keep the existing invalid-time latch;
a later good sample cannot silently restore eligibility. Recovery follows the
reviewed restart/provisioning path without discarding denials or owned resources.

Retain the existing rules: expiry against latest plausible UTC, event effective time
against earliest plausible UTC, and one serialized timer/event/admission boundary.
Late dispatch uses the actual effective time; repeated refresh cannot restart grace
or extend a same-cut deadline. Missing, stale, unsynchronized or over-uncertain time
blocks positive acceptance; existing work and cleanup retain their separate rules.

**Values and bootstrap still requiring approval:** exact time-source identities,
maximum uncertainty/sample age, drift allowance, suspension policy and mapping to
W6/the existing timeout profile. Unknown values fail closed; software defaults are
not approval. M1 must also specify an independent initial time interval adequate
for certificate-validity checks, or another approved trusted-time bootstrap.
Do not bypass certificate dates to break the NTS/TLS bootstrap dependency.

**Proof required:** backward/forward jumps, excessive uncertainty, stale samples,
source loss/substitution, suspend/resume, expiry during proof/commit and delayed
revocation delivery. All use the same coordinator and retained cleanup ownership.

### Review decisions and next implementation boundary

Review this as four choices: D2/D3 source responsibilities; M1 import channel and
package binding; SQLite plus independent anchor and pending-state ordering; chrony/
NTS plus bounded uncertainty. Approval of these choices does not populate evidence
rows. The deployment owner supplies actual commissioning/source/custodian/time
assignments; the protocol owner approves the outstanding P2 contracts and profile
values. Record those decisions in the existing register before positive-provider
implementation. No automatic substitution with fixture identities is allowed.

Then follow the existing P3–P6 sequence: verified evidence composition, durable/time
adapters, sealed provider-to-registration integration, and the scoped live acceptance
matrix. Reuse the retained positive two-VM result for its stated boundary; do not
rerun it as a substitute for real-authority evidence. The current development registry
and `registration_ready()` remain unchanged. This documentation proposes no VM,
Lab 8765, 20k-controller, credential, dependency-installation or runtime action.


### Decision package: recommended selections and owner inputs

The user approved direction K1-K5 on 2026-11-28 and requested exact contracts
for review before implementation. This approval selects the recommendations below,
not their implementation, runtime activation or missing deployment assignments. Do not change the existing inventory's evidence status merely
because these recommendations are accepted. No endpoint, partner or trust key has
been selected by naming a proposed role.

| Decision | Recommended selection | What the owner must decide or supply |
| --- | --- | --- |
| K1 — Pilot authority model | Keep the external-partner pilot and D2 source-authenticated coverage. Require all C1–C6 obligations; retain controller, normal 3/5 and emergency 2/5 separation. One distribution endpoint is sufficient; one signer is not. | Confirm this trust model and identify the accountable partner(s)/source operators, or explicitly report that none is available. Supply public capability/authorization evidence for the existing inventory. Do not appoint local fixtures as an alternative. |
| K2 — Commissioning | Explicit local import of the immutable M1 package. Obtain its expected digest and root/custodian identity through a separately authenticated commissioning record, independent of the distribution endpoint. Use a named reviewer distinct from the package preparer as an operational check, not a new protocol quorum. | Name the commissioning authority, package preparer, reviewer and actual authenticated channel; identify the independently trusted root/fingerprint and approval record. A GitHub issue alone is a record, not automatically a trusted channel. |
| K3 — Recovery | SQLite WAL/FULL locally plus the proposed independent, authenticated compare-and-advance anchor. Use a dedicated recovery namespace per provisioning context; retain exact pending/finalized snapshots and no restored live permits. | Confirm the architecture and name the recovery custodian, proposed host/service and administrator/backup separation. Supply evidence that rollback of the Gateway or publisher cannot also roll back the anchor. Do not treat another ordinary VM as sufficient evidence. |
| K4 — Time | chrony/NTS with qualified source identities, a conservative time-window adapter and suspend-aware monotonic deadlines; no unauthenticated fallback or silent latch reset. Adopt W6's existing proposed bounds unchanged. | Confirm the approach and nominate the time-source operator(s)/identities and initial-time commissioning method. The implementer must derive and prove error bounds; the owner must approve the resulting policy, not guess a drift rate. |
| K5 — Work sequencing | First prepare exact versioned P2 contracts and their acceptance vectors for review; then implement P3/P4 locally, P5 integration and separately authorized P6 execution. Preserve frozen parents and historical artifacts. | Identify the protocol reviewer/decision owner and confirm this order. Approval to draft contracts is distinct from approval of their final semantics, runtime activation, dependency installation or a VM trial. |

The recommended default when a required real assignment is unavailable is to keep
positive runtime admission disabled and continue only the separately approved
contract/offline work. Do not weaken coverage, replace governance with a controller,
remove a guard or describe a private synthetic deployment as the external pilot.

#### Numeric recommendations to approve with K4

Select W6's existing first-profile table as the single source of numerical limits:
`U-L <= 2 s`, ingestion lag at most 2 s, new coverage age `U-C <= 5 s`, exclusive
hard expiry at `C+30 s`, 3 s per fetch attempt and 12 s per refresh cycle. Retain
its 8–10 s refresh scheduling, startup offline allowance of zero, byte/decoder
bounds and all shorter governing expiries. These are proposed acceptance limits,
not measured provider capabilities or approved production defaults. Do not copy a
second independently maintained W6 table into implementation configuration.

For the new local clock adapter, recommend a **proposed** maximum observation age
of 1 s and a 250 ms health-check interval. These are adapter detection limits,
not extra lease/grace time, a network polling rate or permission to delay an earlier
authority deadline. Deadline timers still fire at their own effective boundary.
A delayed monitor must fail the next admission check rather than claim its deadline
was met. Source age and uncertainty must be checked again at final commit.
The 1 s limit applies to the local observation, not to NTP packet frequency or the
age of the underlying source measurement. Re-reading unchanged chrony state must
retain that measurement's original age and grow its uncertainty; it cannot renew
a source sample, reset its age or reduce its error envelope. A fresh local read
with stale or unbounded source confidence still rejects positive acceptance.

Derive the UTC interval from a qualified source's error envelope, observed local
clock offset, elapsed monotonic time, read latency and outward rounding. Grow its
error allowance with an independently justified maximum oscillator drift; do not
invent a fixed safe ppm value or assume the last measured skew is a worst-case
bound. Reject if this cannot establish an interval within W6 or if the local
observation is older than 1 s. Restart/resume requires fresh validation; an invalid-
time latch requires the reviewed recovery path. The exact interval algorithm and
initial-time proof are part of K5's P2 review, not left to implementation guesswork.

#### What the implementer prepares; no owner micro-decisions needed

After direction approval, prepare these concrete contract deliverables using the
existing P2 section, without adding a parallel protocol registry:

1. C1–C6 accepted-update/cut definitions, complete scoped coverage, empty intervals,
   cross-domain joins and canonical signed transcripts, with eligible signer roles.
2. Publisher/status authorization, authenticated withdrawal, replay ordering and
   authorized succession/recovery; do not add a negative W4 response by assumption.
3. M1 package/reference binding and the distinct first-provisioning/recovery rules.
4. M3 anchor namespace, authenticated request/response and idempotency semantics,
   predecessor/successor binding, concurrent-writer rejection and reconciliation
   after lost responses or conflicting local/remote snapshots. Bound I/O and pending
   state without evicting retained denial history or blocking negative enforcement.
5. M4 interval construction, initial-time bootstrap, invalid-clock recovery and
   mapping of the proposed adapter/W6 limits to existing profile semantics.
6. Compatibility/allocation review for the Connector action/profile and any new
   proof/anchor signer purposes. Use a versioned amendment with pinned parents
   where required; never assign a production number merely to finish a prototype.

These specifications must be reviewable before their corresponding positive-provider
implementation. Public byte-level vectors and local negative tests establish only
contract conformance; actual source qualification, durable recovery and time
measurements are separate acceptance evidence. Library choices do not supply them.

#### Minimal owner response, with no secrets

The owner can answer this package with the following fields. References may point
to an existing approved document; passwords, private keys and tokens are not needed.

- **Direction:** accept K1–K5 as proposed, or name the decision ID and requested change.
- **Authority:** accountable partner/source operator(s) and public capability evidence;
  use "not yet available" if no qualified source exists.
- **Commissioning:** responsible authority/reviewer, independent channel and approved
  public root/package provenance reference, including initial-time provenance.
- **Recovery:** independent custodian and proposed service/rollback-domain evidence.
- **Time:** source operator(s)/identities and existing time-policy/evidence reference.
- **Review:** who can approve protocol amendments and deployment assignments.

For numbered approval in the review conversation, **1 = K1, 2 = K2, 3 = K3,
4 = K4 (including the explicitly proposed W6/adapter limits), and 5 = K5**.
An approval of the approach does not assert that the owner inputs in that row
already exist. Record missing assignments as missing; keep them out of acceptance
claims. The numbered implementer deliverables above are work items, not this
approval list.

A direction-only approval permits preparing the next exact contract proposal; it
must not be recorded as accepted source evidence or permission to enable READY.
Actual hostnames, public identities and endpoint bindings belong in the existing
inventory once supplied and verified. With no real partner or independent recovery/
time evidence, Stage 3 remains open even if every synthetic VM test passes.


## Direction approval and exact contract proposal R1 — 2026-11-28

**Approval recorded:** the user approved proposals 1–5 / K1–K5 and authorized
preparation of exact contracts for review. This includes the proposed W6/adapter
limits as design targets, not measured capability. No implementation, key creation,
source commissioning, dependency installation, registry activation, commit or VM
execution was authorized by that approval. Earlier PROPOSED labels describe their
historical drafting state; this paragraph is the current direction decision.

**R1 status: DRAFT FOR REVIEW, NOT APPROVED.** R1 supplies the specific proposed
semantics below. It extends the existing P2 work in this document. Frozen Core,
Federation, W1–W6 artifact bytes and historical vectors are not edited. The real
source/operator/key/endpoint/channel assignments in the existing inventory remain
UNSELECTED/UNVERIFIED. Unknown required bindings reject; null is not an assignment.

### R1.0 Common representation and compatibility

Reuse W1 canonical CBOR/COSE_Sign1, W2 Scope, `b32`, `u64`, `time`, `Ref`, `D`
and sorting rules. Every map below is closed: all listed keys required, unknown
keys rejected, no implicit nulls/coercions. Sequences and epochs are positive u64,
except log size and genesis anchor sequence may be zero where stated. Overflow
rejects, never wraps. Text literals are exact UTF-8; bounds from W6 apply to all
network bodies, nested proofs and cumulative decode work, not to each subobject
independently. No pagination, truncation or extra fetch during verification.

Proposed local proof profile: `connector-authority-contract-review1`. Within that
profile only, propose object type 1 = signed source cut, 2 = source acceptance
receipt, 3 = publisher withdrawal. These are draft local Ref discriminators, not
new Core/Federation object or action allocations. `Ref` hashes the canonical signed
payload; retain original COSE bytes and verify signatures before consuming effects.
The profile must be explicitly bound in a separately reviewed commissioning package;
the existing W3 decoder/allowlist must not accept it by fallback. Existing governing
records still use their own profiles, verifiers, purposes and threshold containers.

New signatures use independently commissioned local roles `source-cut`,
`source-acceptance`, `recovery-anchor`; publisher/status retain W5 roles. These role
strings allocate no global numeric purpose. A key has one exact declared role and
scope here; no role grants record-issuance authority. A key's own signed payload
cannot establish its initial authorization. Credential and TLS identities come
only from commissioning, not response hints or a self-declared issuer.

### R1.1 Source acceptance, authenticated cuts and complete views

Use a random commissioning ID (`cid:b32`) fixed before package creation, plus
`D(Scope)`, to bind source histories without hashing the enclosing package into
itself. A source assignment binds `(cid, scope_digest, domain_id, source_id, epoch)`
and the exact governing record/profile allowlist. Domain IDs remain assigned opaque
b32 values, not the labels C1–C6. Exactly the commissioned domain set is required.

A source accepts an update only after authenticating the issuer's applicable
record-issuance authority, validating the original record, and durably appending
its exact Ref and acceptance metadata. Rejected submissions never receive an
acceptance receipt. Acceptance time is distinct from the record's effective time;
future-effective accepted updates are included. A receipt payload is exactly:

```text
{0: "NBSR-Connector-Source-Acceptance-review1", 1: 1,
 2: cid, 3: D(Scope), 4: domain_id, 5: source_id, 6: epoch,
 7: sequence, 8: record_ref, 9: accepted_at, 10: effective_at}
```

`sequence` starts at 1 and increases by one for each accepted update within the
source/domain/epoch; duplicate submission of the same accepted Ref returns its
original receipt, never a new acceptance time. A single source serializes append
and receipt publication. The canonical receipt payload is the accepted-log leaf;
reuse `nbsr/federation/transparency.py` leaf/node hashing, inclusion and consistency
algorithms. No existing TypedRevocationRecord leaf mapping is changed. The log
must retain recoverable history; an acknowledgment without durable append fails
the source contract even if downstream publication later succeeds.

A cut body is exactly:

```text
{0: "NBSR-Connector-Source-Cut-Body-review1", 1: 1,
 2: cid, 3: D(Scope), 4: domain_id, 5: source_id, 6: epoch,
 7: revision, 8: covered_through, 9: accepted_log_size,
 10: accepted_log_root, 11: sorted_unique_current_record_refs,
 12: sorted_unique_retained_negative_refs,
 13: sorted_unique_future_event_refs,
 14: sorted_unique_dependency_cuts}
```

All IDs/roots/digests are b32; `accepted_log_size` is a nonnegative u64; timestamps
use `time`. A dependency cut is `[domain_id, epoch, revision]`, sorted by domain,
with no duplicates or self-reference. Cross-domain joins use these immutable
version tuples, not mutually recursive cut hashes. Every required dependency must
resolve to the exact named cut in the same complete view, with its authority and
scope independently verified. Reject a missing or inconsistent join.

Signed-cut payload: `{0: "NBSR-Connector-Source-Cut-review1", 1: 1,
2: cut_body, 3: D(cut_body), 4: issued_at, 5: valid_until}`. `issued_at` and
`valid_until` satisfy W6's coverage/validity bounds. W3 Coverage fields 0–5 must
match the cut body; Coverage field 4 is `D(cut_body)`, and required_evidence_refs
includes exactly one matching signed-cut Ref plus the required existing governance
proof Refs. The cut's record lists must not include that signed-cut Ref or an object
that hashes the cut itself. This prevents a self-referential state commitment.

A cut asserts all scoped updates accepted through `covered_through` are represented
by the complete current/negative/future state under the assigned domain contract.
For zero updates, use log size 0 and the existing empty-tree root with explicit
signed empty lists. An unchanged state still needs a higher cut revision to advance
time; the prior `(epoch,revision)` remains immutable. Same tuple/different body is
a conflict; lower epoch/revision rejects. Epoch succession requires independently
authenticated commissioning, never a restart or exhausted counter.

For a nonempty previously retained log, a larger log size requires an append-only
consistency path to its new root; equal size requires equal root and an empty path;
smaller size rejects. Type-1 Artifact bytes contain only the exact cut_sign1 bytes.
Retain one immutable signed payload/COSE representation per source cut, including
issued_at/valid_until; re-signing or re-timestamping cannot change an installed
same-cut State. An initial log root/size comes from commissioning; the empty-root
case uses the existing verifier's explicit empty-tree rules.

Request-specific consistency paths must not be embedded in W3 State: changing the
retained predecessor would change State bytes for the same final cut. Propose an
explicit **R1 transport wrapper successor**, not an in-place W2/W4 extension:

- Request retains W2 keys 1-5, sets key 0 to
  `NBSR-Connector-Currentness-Request-review1`, and adds required key 6,
  sorted unique `[domain_id,epoch,log_size,log_root]` retained heads. These must
  exactly match the verifier's retained cut metadata or commissioned initial
  heads, alongside the existing retained-state digest. No publisher-supplied base.
- Publisher payload retains W4 keys 1-9, changes key 0 to
  `NBSR-Connector-Currentness-Response-review1`, and adds required key 10,
  `consistency_proofs`. Each sorted unique entry is
  `[domain_id,epoch,old_size,old_root,new_size,new_root,path]`, with b32 IDs/roots,
  nonnegative u64 sizes and `path:[b32]`. Require exactly one entry per required
  coverage domain, including equal-size/empty-path cases; reject surplus entries.
- Status payload retains W4 keys 1-12, changes key 0 to
  `NBSR-Connector-Publisher-Status-review1`, and adds required key 13,
  `D(["NBSR-Connector-Consistency-Proofs-review1",1,consistency_proofs])`.
  Both signatures still bind the exact request/challenge and state_digest.
- Compare old tuples to the request and new tuples to the authenticated cuts;
  run the existing consistency verifier for each. Missing, swapped, inconsistent,
  cross-epoch or wrong-request paths reject. Each complete body still obeys W6.
  The HTTP body remains exactly two signed byte strings; proof bytes are inside
  the publisher signature but outside State, with their digest in the status
  signature. No proof wrapper can alter a same-cut state_digest.

Select this response/request version only through R1.3's explicit commissioning
binding. W2/W4 draft1 decoders keep their closed schemas and reject these added
keys/literals; R1 never negotiates or falls back to draft1 to get acceptance. This
successor is proposed for review only and has no production allocation/activation.

The source's authenticated coverage assertion, not the Merkle path, attests that
no accepted applicable update was omitted from the state lists. This retains D2's
explicit source-honesty/acceptance-boundary assumption; publisher-only completeness
is prohibited. Qualification must compare retained source receipts/history with
published cuts, including accepted records that would deny admission. Governing
artifacts and all State Refs still resolve in the bounded W3 response. Oversized
views reject; historical safety state is neither evicted nor relabelled absent to
fit 64 artifacts. A larger profile needs separate review.

### R1.2 Publisher authorization, withdrawal and recovery

W4 remains an authorized-only response; HTTP refusal is still no revocation.
Propose a separate withdrawal object signed only by the commissioned status role:

```text
{0: "NBSR-Connector-Publisher-Withdrawal-review1", 1: 1,
 2: context_digest, 3: publisher_grant_digest, 4: status_epoch,
 5: status_revision, 6: prior_status_commitment,
 7: effective_at, 8: issued_at, 9: valid_until, 10: "withdraw"}
```

Context/grant/prior commitment are b32; times are `time`. Status epoch is fixed by
commissioning and separate from governing-source epochs. On ingress authenticate
the exact status key/role, context/grant, policy and validity, then verify status
history from the retained predecessor. A gap requires authenticated reconciliation;
no last-writer-wins. Exact duplicate payload is idempotent; conflicting same-revision
payload latches that scope unavailable for new use. Future-effective withdrawal is
retained and does not prematurely change current eligibility. At its effective
boundary it disables new use of that publisher grant, not arbitrary governing
records or an existing owner's independent work authority. Preserve queued effects
and original effective times; signature expiry does not erase an already accepted
withdrawal. Dispatch must recheck the applicable context and existing event rules.

The status-state commitment is
`D(["NBSR-Connector-Publisher-Ledger-review1",1,context_digest,grant_digest,
status_epoch,status_revision,authorization_covered_through,
sorted_effective_withdrawal_refs,sorted_future_refs])`.
The covered-through value must match W4 field 9 and the authenticated C6 cut.
Advancing it requires a higher status revision even when eligibility is unchanged;
an equal status tuple cannot be reused with a different cut or commitment.
It commits withdrawal payload Refs, not their enclosing status snapshot; the
withdrawal contains only its predecessor commitment, so there is no hash cycle.
A newly issued W4 authorized signature may not clear a retained effective withdrawal.
Recovery requires an independently commissioned successor package/grant, exact
predecessor reference and explicit disposition of retained negatives, verified
under the governing recovery policy. No network reply can self-authorize it.

Choose a dedicated bounded status-pull operation, so a withdrawn publisher need
not produce an impossible W4 authorized response to deliver its withdrawal. Use
the commissioned status transport binding and W1 transport/error/size rules.
Request payload is exactly `{0:"NBSR-Connector-Status-Query-review1",1:1,
2:context_digest,3:grant_digest,4:challenge,5:retained_status_revision,
6:retained_status_commitment}`; all digests/challenge are b32 and revision is
positive. Initial status revision/commitment come from commissioning.

The status-role-signed reply is exactly
`{0:"NBSR-Connector-Status-History-review1",1:1,2:D(request),3:challenge,
4:context_digest,5:grant_digest,6:status_epoch,7:history,
8:withdrawal_artifacts,9:issued_at,10:valid_until}`.
`history` is a nonempty ordered array of
`[revision,authorization_covered_through,effective_withdrawal_refs,future_refs]`.
The first row repeats the retained revision/commitment exactly, then every row
increments revision by one. Recompute each ledger commitment with the formula
above. A newly introduced withdrawal must name its introduction row's revision
and the immediately preceding row's commitment. A withdrawal already retained at
the requested base revision instead matches its exact previously verified Ref and
signed bytes; do not require history preceding that base row again. Repeated
appearance in later rows does not change its original predecessor or effective time.
Retained effective withdrawals cannot disappear. A future Ref remains future or
moves to effective only when its effective_at <= that row's covered-through time;
it cannot be dropped, replaced or moved back to future. Reject overlapping lists.
Newly encountered withdrawals must pass signature/role/validity checks at ingress;
exact previously authenticated retained withdrawals do not become ineffective just
because their delivery-signature window later expires. Their continuing typed
effect and any authorized recovery still follow the original governing contract.
The final cut must satisfy W6 coverage-age/validity rules and not regress the
retained cut. `withdrawal_artifacts` uses W3 Artifact encoding, exact type-3
payloads and status-signature verification; every row's Ref resolves. Missing
rows/artifacts, unknown keys, oversized history or contradictory retained state
rejects reconciliation, never truncates or silently resets a floor. The service
retains history even when this bounded pilot response cannot carry a requested gap;
that case needs independently authorized recovery or a reviewed larger profile.

After authenticating the response/chain and independently verifying each applicable
withdrawal, retain future events and dispatch effective ones through the existing
serialized negative path. This response never authorizes registration. A valid
C6 cut may carry the same independently verified objects; incomplete positive
coverage does not erase their negative effects. No unsigned push, invented
emergency termination or publisher-signed withdrawal is accepted.

### R1.3 Exact bootstrap package and import state

Propose canonical package map:

```text
{0: "NBSR-Connector-Bootstrap-review1", 1: 1, 2: cid,
 3: provisioning_epoch, 4: predecessor_package_digest_or_null, 5: Scope,
 6: reference_bindings, 7: source_assignments, 8: governing_artifacts,
 9: PublisherGrant, 10: independent_role_assignments,
 11: initial_safety_state, 12: recovery_namespace, 13: clock_policy,
 14: transport_bindings, 15: approval_record_digest,
 16: "connector-currentness-wrapper-review1"}
```

`cid`, predecessor/approval digests and recovery namespace are b32. Null predecessor
is allowed only for independently authorized first provisioning; never after state
loss. Epoch starts at one and succession is exactly predecessor epoch +1. M1 context
digest uses these exact package bytes under W2's existing context formula; the
package contains neither its own context digest nor its own package digest.

`reference_bindings` is the closed map of the three existing reference names to
`[logical_ref_name, content_sha256]`, each unique and nonempty. `source_assignments`
is sorted by domain ID and contains exactly
`[domain_id,source_id,epoch,source_contract_digest,scope_digest,
cut_role_assignment_digest,acceptance_role_assignment_digest,
initial_log_size,initial_log_root]`. Each role-assignment digest is D of its exact
commissioned role entry, with distinct keys and exact `source-cut` versus
`source-acceptance` roles. Both are restricted to this assignment's domain/source/
epoch/scope. Receipt verification cannot resolve an arbitrary same-scope acceptance
key from another source, or substitute the cut key for the acceptance key.
Governing artifacts are the W3 sorted Artifact array and retain exact signed bytes
and the existing profile/Ref verification rules. Role assignments are sorted unique
`[role_text,kid,public_key,operator_id,control_domain_id,scope_digest,not_before,
expires_at,authorization_evidence_ref]`; all digest/identity/key fields are b32,
`kid` is 1–64 bytes, and the independently authenticated role evidence is mandatory.

Define `initial_safety_state` exactly as the context-independent seed
`{0:source_floor_vector,1:sorted_retained_denial_refs,
2:sorted_pending_event_refs,3:status_seed}`. Source floors use W2's tuple encoding
but exclude the publisher-status namespace. `status_seed` is exactly
`[status_domain_id:b32,status_epoch:u64,revision:1,covered_through:time]` for the new
grant. It contains no status commitment derived from the package's own context.
The new grant starts with empty withdrawal lists, as independently approved by
commissioning; successor provisioning does not erase predecessor-grant denials.
All retained predecessor records keep their original context and typed effects.
No seed/ref content may directly or transitively depend on this package's own
digest/context; such a reference rejects rather than filling a placeholder hash.

Only after authenticating the complete package and deriving context_digest, compute
the new grant's genesis status-ledger commitment from R1.2 with the seed's epoch,
revision and covered-through time and empty lists. Join that derived status floor
with the seed's source floors to obtain the effective W2 floor vector. Retain the
seed and derivation separately; never insert the derived commitment into package
bytes. The first status query uses this derived revision/commitment. Source C6
coverage cannot put a current-context withdrawal into its bootstrap seed either;
current-context records are acquired after import. The recovery namespace is
independently assigned and never reused after an uncertain reset.
Transport bindings are exact `[service_role,https_origin,path,tls_identity_digest]`
entries for distribution/status/recovery; allow no redirects, alternate origins or
trust-on-first-use. Concrete origins and identities remain unfilled, not example
values accepted by a parser. Field 16 selects exactly the R1.1 wrapper successor;
an unknown version rejects without fallback. Clock policy is the exact approved
R1.5 policy map.

The commissioning approval record separately authenticates cid, epoch, predecessor,
Scope, approved policy/role identities and independently checked reference-content
digests; it contains no digest of the completed package. The external commissioning
channel then authenticates the completed package digest. This two-step binding
avoids approval-record/package self-reference; neither channel identity is derived
from the package being imported. The package is rejected until every external
approval/provenance check and applicable governing verifier succeeds.

Import transitions: `UNPROVISIONED -> VALIDATED_PENDING -> COMMITTED_BLOCKED`.
Only independently proved pristine namespace may enter UNPROVISIONED; missing files
alone cannot. Persist the complete context and initial anchor state before committing
references. Failure retains pending/uncertain state and keeps admission blocked.
Fresh currentness and trusted time are still required after COMMITTED_BLOCKED;
import never creates a registration. No changes to the offline config validator.


### R1.4 Recovery anchor and local publication contract

After M1 authentication, commissioning creates exactly one anchor namespace for
`(cid, context_digest, recovery_namespace, Scope)`. Its genesis record is sequence
0 with digest `D(["NBSR-Connector-Anchor-Genesis-review1",1,context_digest,
initial_safety_state])`. Here initial_safety_state is the exact R1.3 seed; the
corresponding effective status floor is deterministically derived after import.
The package does not contain either derived digest. Only
independent commissioning can create/recover a namespace; a missing lookup is
`UNPROVISIONED_OR_LOST`, never permission for the Gateway to create it.

Use the commissioned HTTPS origin/path/TLS identity and W1 transport/body limits.
No discovery, redirects or response-selected endpoint. Request map:

```text
{0: "NBSR-Connector-Anchor-Request-review1", 1: 1,
 2: context_digest, 3: recovery_namespace, 4: op,
 5: challenge, 6: transaction_id_or_null,
 7: expected_sequence_or_null, 8: expected_digest_or_null,
 9: candidate_sequence_or_null, 10: candidate_digest_or_null}
```

`op` is exactly `read` or `advance`; IDs/digests/challenge are b32. Read requires
keys 6–10 null. Advance requires all non-null, a fresh transaction ID, and candidate
sequence exactly expected sequence +1. A transport retry preserves transaction ID
and predecessor/candidate, but uses a new challenge. Only the independently mapped
Gateway identity may read/advance its exact namespace; TLS identity is not allowed
to change the namespace's commissioning policy. Each operation has a 3 s monotonic
end-to-end budget, no overlap per namespace, and cannot extend any W6/admission
budget or current view lifetime. A new read/retry is a new bounded operation, not
permission to restart the caller's already elapsed deadline.

Signed response map:

```text
{0: "NBSR-Connector-Anchor-Response-review1", 1: 1,
 2: context_digest, 3: recovery_namespace, 4: D(request), 5: challenge,
 6: result, 7: committed_sequence, 8: committed_digest,
 9: committed_transaction_id_or_null, 10: issued_at, 11: valid_until}
```

`result` is `current`, `advanced`, `duplicate` or `conflict`. The anchor role signs
only after durable read/commit. Validate exact request/challenge/context, role,
validity and caller deadline; replayed receipts fail. Genesis is the only record
with null committed transaction ID. An absent/uncertain namespace returns bounded
HTTP 503 with no positive receipt. Transport failures convey no authorization.

The service serializes each namespace: exact predecessor match atomically commits
candidate sequence/digest/transaction before `advanced`. Exact latest transaction
and candidate retry returns `duplicate`; a different candidate for that transaction
or any predecessor mismatch returns `conflict`, with the actual committed tuple.
Read returns `current`. Never turn a conflict receipt into permission to overwrite
local state or accept a registration. Any reply claiming a lower-than-retained
sequence, or another digest at equal sequence, is a reconciliation failure.

Local canonical snapshot:

```text
{0: "NBSR-Connector-Safety-Snapshot-review1", 1: 1,
 2: context_digest, 3: recovery_namespace, 4: sequence,
 5: transaction_id, 6: predecessor_digest, 7: canonical_floor_vector,
 8: sorted_retained_denial_refs, 9: sorted_pending_event_refs,
 10: sorted_governing_refs, 11: exact_retained_artifacts}
```

`exact_retained_artifacts` is the existing sorted Artifact array; all snapshot Refs
resolve without a network fallback. `D(snapshot)` is the candidate digest. Exclude
the candidate's own anchor receipt from the snapshot to avoid a digest cycle; store
it alongside the snapshot after verification. Retain original signed bytes and
existing componentwise floors. Do not compare a transaction sequence to an authority
revision. The trusted Gateway verifier enforces semantic non-regression and typed
negative retention; the anchor enforces storage lineage, not record authorization.
This design detects rollback under that split, not compromise of both custodians
or a malicious running verifier. Reconciliation needs the exact acknowledged
snapshot bytes or independent recovery; knowing a digest alone cannot reconstruct
missing safety state.

SQLite records have phases `PENDING` and `FINALIZED`; permit at most one pending
successor per namespace, with immutable candidate/predecessor/transaction identity.
Persist PENDING under WAL/FULL before sending advance. After a matching advanced/
duplicate receipt, atomically store it and mark FINALIZED before publication.
Unknown anchor outcome, write/close failure or process death leaves admission
blocked. On restart, compare a fresh anchor read with the finalized/pending tuple:

| Local/anchor relation | Required transition |
| --- | --- |
| Finalized exactly matches anchor | Load safety state only; require fresh time/currentness before any positive view |
| Pending candidate exactly matches anchor | Reverify retained snapshot and matching transaction, finalize durably, then require fresh time/currentness |
| Anchor still equals pending predecessor | Keep the original transaction; retry advance only after safe reconciliation and fresh verification; no publication meanwhile |
| Missing, older, conflicting or unreconstructable local state | Block and require independently authorized recovery; never choose an older snapshot to make startup succeed |
| Anchor unavailable or internally rolled back | Block positive publication, preserve denials and owned resources; no local-only fallback |

Negative events and cleanup are never blocked behind network I/O. Their serialized
state changes invalidate pending positive completions. A pending snapshot is
immutable once its digest may have reached the anchor: do not merge a later denial
into it or send changed bytes under its transaction ID. Persist newly verified
negative/event bytes and exact Refs in a separate local deferred-update journal,
apply their required runtime effects, and keep positive publication blocked.
A matching late anchor acknowledgment may finalize the old snapshot only as a
recovery predecessor, never as an eligible positive view. Reconcile that exact
transaction, then construct one successor incorporating all deferred negatives,
current floors and fresh currentness/time; anchor and finalize it before clearing
the publication block. A stale cleanup callback still cannot release ownership.

On restart, anchor equality covers only the acknowledged snapshot, not an
unanchored deferred tail. Reconcile the retained journal and complete authenticated
source histories since the anchored cuts before positive acceptance; inability to
recover every required negative/future effect keeps admission blocked. A local
journal or its absence alone cannot prove that a rolled-back tail never existed.
Retain durable denial/event updates before later positive publication; uncertain
persistence blocks admission and must not fabricate released ownership. Compaction is unsupported in R1 unless
an existing approved retention proof applies; exceeding storage/body limits rejects
new publication without evicting safety state. A later compaction contract needs
separate review. Process-crash acceptance is not a power-loss durability claim.

### R1.5 Clock policy, bootstrap and exact interval checks

Proposed closed clock policy map:

```text
{0: "NBSR-Connector-Clock-Policy-review1", 1: 1,
 2: max_window_us=2000000, 3: max_local_observation_age_us=1000000,
 4: health_check_interval_us=250000, 5: max_drift_ppb,
 6: sorted_time_source_identity_digests,
 7: initial_time_authority_assignment_digest,
 8: oscillator_qualification_evidence_digest}
```

`max_drift_ppb` is a positive integer strictly less than 1000000000; no deployment
default is invented. It bounds the monotonic oscillator's fractional rate error
relative to elapsed UTC, not merely an observed offset or average skew.
The bound must be independently justified over the qualified hardware,
suspend and operating conditions; lack of evidence rejects the policy. Identity
arrays are nonempty, unique b32 values; the two evidence digests are b32 and must
resolve through commissioned evidence, not self-claims. Numerical adapter targets
are approved as direction; qualification of this actual policy remains open.

Use integer microseconds and checked arithmetic. A qualified observation supplies
source-time interval `[a,b]` at monotonic sample instant `m0`, source measurement
identity/age and the maximum elapsed read latency `r >= 0`. Its interval must
already cover source correctness/error, network delay/asymmetry and local offset;
chrony root dispersion alone is not this proof. `m0` refers to that qualified
observation's timing, not a fabricated new source measurement on each poll.
For use at monotonic instant `m >= m0`, let
`delta = m-m0`, `rho = max_drift_ppb`, and
`d = ceil(delta * rho / (1000000000-rho)) + r`. Derive
`lo_us = a + delta - d`, `hi_us = b + delta + d`.
The denominator accounts for a slow monotonic clock: actual elapsed UTC is at most
`delta * 1000000000 / (1000000000-rho)`. The symmetric lower allowance is deliberately
conservative for a fast clock. `r` must already be a qualified upper bound in UTC
microseconds; convert a latency measured by the same oscillator using that rate
bound before adding it. Reject zero/negative denominator and arithmetic overflow.
Re-reading unchanged underlying measurements must include all their accrued error
and age in `[a,b]`; it cannot reset source age or reduce the envelope. Retain source
measurement identity and its original timestamp independently of local read time.

Reject overflow, negative/out-of-range UTC, inverted interval, unqualified source,
unsynchronized status, local observation age >1 s, a monotonic discontinuity or
`hi_us-lo_us >2000000`. Convert outward to existing integer-second TimeWindow:
`L=floor(lo_us/1000000)`, `U=ceil(hi_us/1000000)`; also require `U-L <=2` under W6.
Rounding may reject a physically narrower interval; never round inward to pass.
Apply the existing observed-time floor to L and retain its invalid-time latch.
Unknown clock confidence blocks admission; recovery cannot erase denial history.

For initial certificate-time validation, propose a separate commissioning-time
signature role pinned independently by M1 (no numeric purpose allocation). Its
payload is `{0:"NBSR-Connector-Initial-Time-review1",1:1,2:cid,3:boot_nonce,
4:challenge,5:earliest_utc_us,6:latest_utc_us}`. Generate fresh independent b32
boot nonce/challenge, retain monotonic request-send/receipt instants, accept at most
one matching response per outstanding attempt and reject elapsed time >1 s.
Its bounds describe the authority's signature instant. At receipt, conservatively
extend the upper bound by
`ceil(round_trip_us * 1000000000 / (1000000000-max_drift_ppb))`
plus independently bounded timestamp/read latency. round_trip_us is measured by
the qualified monotonic clock; do not treat its nominal ticks as exact elapsed UTC.
Then apply the same interval/rounding limits. The delivery
channel carries no private credential and does not establish trust: the independently
pinned signature and fresh request binding do. It may be independently relayed
without relying on an as-yet-unvalidated TLS certificate. This is an additional
commissioning contract for review, not permission to disable TLS date checks.
Before accepting the initial-time interval, also check that it fits the independently
commissioned time-role validity and scope; a signature by an unrelated or expired
key is not bootstrap evidence. After bootstrap, use qualified NTS observations; no fallback to an old bootstrap
response, arbitrary wall time or reboot-reset floor is allowed.

One serialized owner processes effective events, time loss and final admission.
Read/recheck the interval, monotonic deadline and exact authority revision at commit;
expiry uses latest plausible UTC, effective events earliest plausible UTC. Late
observation does not move an event's effective time or restart drain. Restart/resume
requires fresh time and currentness; invalid-time recovery must reconcile M3 and
retain cleanup ownership. The 250 ms monitor is no extra grace or timer guarantee.

### R1.6 Required review vectors and implementation gate

These are literal acceptance cases to instantiate later, **not executed tests**:

| ID | Input/transition | Required result |
| --- | --- | --- |
| R01 | All commissioned C1–C6 cuts, exact request/currentness pair, time and anchor publication succeed | Candidate may reach final attempt recheck; no intermediate result is a registration permit |
| R02 | One missing domain, unqualified source key, omitted known accepted denial or wrong scope | Reject positive candidate; keep existing independently applicable negative enforcement |
| R03 | Signed empty source interval with correct zero log root vs unsigned/missing empty claim | First may verify; second rejects |
| R04 | Same source tuple/different body; stale epoch; larger log with inconsistent proof | Reject and retain prior safety state |
| R05 | Cross-domain tuples from different incompatible views | Reject even when every individual signature is valid |
| R06 | Governing normal 2/5, wrong-purpose signer or emergency grant/termination | Existing governing verifier rejects; source-cut signature cannot override it |
| R07 | Valid future publisher withdrawal, dispatch, then a fresh W4 authorized wrapper | Retain pending event; withdraw at effective boundary; wrapper cannot clear withdrawal |
| R08 | Status/anchor response from another challenge, context, grant or namespace | Reject without changing owner or floors |
| R09 | Bootstrap self-trusted root, swapped reference digest, unknown channel or lost local state posing as pristine | Reject import; remain blocked |
| R10 | Anchor advance succeeds but response is lost; exact retry vs changed candidate | Exact latest retry is duplicate; changed candidate conflicts; neither skips local finalization |
| R11 | Crash before pending write, after pending write, after anchor advance or after finalization | Recover only by the R1.4 table; no restored live registration |
| R12 | Both local files restored to older valid bytes; external anchor remains newer | Block; require exact acknowledged state/recovery, not signatures alone |
| R13 | Negative event or clock loss while positive storage/network completion is pending | Apply applicable negative effect; discard stale positive completion; retain ownership until cleanup confirmation |
| R14 | Observation ages 1000000/1000001 us and rounded widths 2/3 seconds | Boundary age/width may pass other checks; larger values reject |
| R15 | Repeated read of unchanged source measurement, clock rollback, resume or bootstrap-response replay | No renewed source confidence; reject/latch/revalidate as specified |
| R16 | Two writers or stale cleanup ticket; disk full; historical retention exceeds bounds | At most one matching anchor successor; no premature owner release or safety-state eviction |
| R17 | Bootstrap contains its own context-bound status commitment vs context-independent status seed | First rejects as cyclic; second derives the status floor only after authenticating the package/context |
| R18 | Monotonic clock is slow by the qualified rate bound; rho reaches 1000000000 | Corrected interval contains actual elapsed UTC; singular/out-of-range policy rejects |
| R19 | Retained withdrawal reappears after its original signature window or before the query's base row | Match retained authenticated bytes/effects without requiring earlier history again; new unrelated or unverified input still rejects |
| R20 | Source A acceptance receipt signed by source B's same-scope acceptance key | Reject by exact source/domain/epoch role assignment despite a valid signature |
| R21 | Denial arrives after pending snapshot was sent; old anchor acknowledgment arrives afterward | Never mutate the in-flight candidate or publish it; persist/reconcile deferred effects and anchor the next safe successor |
| R22 | Same final cuts queried from different retained log heads; swapped paths or draft1/R1 mixed wrappers | State/state_digest stays identical; request-specific proofs verify outside State; wrong binding or mixed version rejects |

Review must confirm the local proof discriminators/roles, cycle-free package/cut/
ledger/anchor hashing, negative-event preservation, integer-time calculation and
compatibility with W1–W6 and frozen governing profiles. A production Connector
profile/action assignment and any global purpose allocation remain a separate
versioned approval; R1's local labels do not supply them. No registry flags change.

The deployment register is intentionally unchanged: partner/source identities,
commissioning channel, real package digest, recovery custodian, time-source identities
and oscillator qualification evidence are still unfilled. Before implementation,
review these R1 semantics and pin their approved revision/digest; before a real pilot,
qualify the actual assignments and obtain its execution scope. Neither approval of
K1–K5 nor this draft closes Stage 3 or authorizes new VM activity.


#### Implementation readiness after this R1 review

The corrected R1 remains a proposal awaiting approval, not a passing implementation.
After approval, begin with its bounded local contract verification and regression
cases, reusing the existing COSE/CBOR/transparency primitives and native signature/
KAR/genesis checks. Reuse the ownership/cleanup coordinator and snapshot invariants
at their existing seams; the Go internal HTTP client is a design/conformance reuse
candidate, not a Rust-importable provider. The SQLite adapter, independent anchor
service, clock adapter and real-source composition are still missing implementation,
not new names for the existing memory/synthetic fixtures. Use the existing
[implementation seam table](#existing-implementation-seams-and-proposed-ownership)
for ownership; do not create a second coordinator, protocol decoder or VM launcher.

The positive VM runner already exists and its retained result remains valid for its
synthetic boundary. Extend it only for the approved integration and cases it lacks;
rerun the positive case when that integration changes, not merely to repeat a green
result. Full real-authority VM acceptance still requires the unfilled deployment
assignments, qualified drift/time evidence, approved runtime profile and separately
authorized execution. R01–R22 are proposed test obligations, not 22 passing tests.


#### R1 approval and first local implementation — 2026-11-28

The user approved corrected R1 and authorized local implementation and relevant
local tests, with diff review before commit. This supersedes the historical draft
status above; it does not authorize VM execution, source commissioning, runtime
activation, commit or push. The approved R1.0–R1.6 section bytes (UTF-8, existing
line endings, through the implementation-readiness heading excluded) have SHA-256
`1751280c538cf1c2017a6f017083bf85f97b319cf03c2348a772ab5f4d75e336`.

The first increment implements the R1.5 integer interval calculation in
`crates/nbsr-transport/src/connector_clock.rs`, included by the existing test-only
`connector_authority` target. The existing TimeWindow type moves there and is
re-exported at the original authority path. `observe_interval` feeds the result
through the existing provider's observed-time floor; calculation failure sets the
same permanent invalid-clock latch. No second coordinator or clock recovery path
is introduced. Existing callers and registration readiness remain unchanged.

This is arithmetic and latch integration with explicitly supplied observations,
not a qualified clock adapter. Authentication of measurement identity, NTS/source
confidence, repeated-measurement identity tracking, resume detection, clock-policy
commissioning and initial signed-time bootstrap remain required. R14/R18 receive
local boundary coverage; this increment does not satisfy the complete R15 or R1
acceptance matrix. M1, M3, the wrapper successor and real-source composition remain
subsequent implementation work. Unfilled deployment assignments remain unfilled.

Focused test: the existing `connector_authority` Cargo integration target, offline
with its verified cache and existing resource supervisor. These checks require no
network, credentials, VM access or production authority activation.

Local validation: 40/40 tests passed in `connector_authority` (including five new
clock arithmetic tests and one provider-latch regression), and the same five
arithmetic tests passed with the provisioned Windows rustc. `rustfmt --check`
and `git diff --check` passed. The local offline container completed in 39.773 s
with cleanup confirmed. No VM, Lab or benchmark-controller operations ran.

Retained earlier outcomes: the sparse checkout initially lacked a tracked support
file; one incomplete temporary materialization was stopped and cleaned up; the
first complete-source run passed 39 tests and failed the new zero-UTC expectation.
The test was corrected to accept exactly zero and reject negative bounds. None of
these outcomes was discarded or relabelled as passing. Tracked sparse inputs were
materialized only in a task-owned external source copy, with the changed source
bytes checked against this worktree. Existing fixture bytes were not regenerated.

Local evidence directory: `C:/Users/bajra/Documents/Codex/2026-11-28/connector-r1-local`.
It retains `source-manifest.json`, supervisor results/logs, and `reproduce.ps1`
(the exact offline Cargo command, cache image, limits and source mount). No
claim is made that these local evidence files are already committed or portable
to an unprovisioned machine.


R1.5 focused review: a repeated interval read could move monotonic time from
20 to 19 microseconds while producing the same rounded UTC TimeWindow. The
existing second-resolution floor did not detect that rollback. The development
provider now retains its last successfully observed monotonic microsecond value;
a lower value latches the existing clock failure. Equal readings remain valid,
and a later increasing reading does not clear the latch. No owner, denial or
cleanup state is released by this correction.

The focused regression failed before the fix at the rollback assertion. After
the fix, the existing `connector_authority` target passed 41/41 tests offline in
39.997 seconds. Both review containers have confirmed cleanup. `rustfmt --check`
and `git diff --check` passed. Retained review logs are `review-red.log/json` and
`review-green.log/json` in the same local evidence directory; updated tested-source
hashes are in `source-manifest-review.json`. This does not add source-identity,
resume/restart recovery, authenticated clock confidence or runtime readiness.


#### Native R1.5 component verification on both VMs — 2026-11-28

After authorizing the signed publication and the start of implementation/VM tests,
the user-authorized native component run reused `vm_pair.py` transport, staging,
deadlines and cleanup. The new opt-in `--authority-tests` profile runs the existing
`connector_authority` binary on each VM, with supplied test inputs. It does not
exchange connector traffic between the VMs and does not establish real clock
qualification, source commissioning, positive registration or Stage 3 closure.

Published base: `b637fde611c1527178054a5a56b9cc74e6bf8299`. The build additionally
includes the retained test-source patch embedding the unchanged public request
fixture via `include_bytes!`; these are not clean-base binaries. Build/input
inventories and the patch identify the actual tested source. The existing offline
cache image was reused with no downloads; the portable binary passed 41/41 tests
in a local container without a source mount before remote execution.

Read-only preflight verified each expected hostname, x86_64 architecture, UID 1001,
more than 3 GiB available memory, more than 25 GiB free disk, and timeout/hash tools.
The bounded remote run passed 41/41 tests on each VM, including all seven named
R1.5 regressions. Both SSH worker exits were zero. Total execution including staging
and cleanup was 68.030 seconds. The original positive interop result is unchanged;
no benchmark, Lab 8765, controller 20k or privileged configuration was accessed.

Remote staging hashes matched, each timeout-supervised worker emitted its exit
receipt, and both staging directories were removed. An independent read-only SSH
check confirmed their absence on both hosts. Native tests have no listener or
background worker lifecycle. The runner keeps unconfirmed cleanup on absent exit
receipts and only emits allowlisted result messages, never arbitrary diagnostics.

Evidence root (local, not committed):
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-r1-native-vm`.

| Artifact relative to evidence root | SHA-256 |
| --- | --- |
| `artifacts/rust-authority` | `65a2cd9926f4b722c2e6ac6a1c333674a06f1af6650a3c0ad617022860bd008e` |
| `artifacts/manifest.json` | `0b3bfd549165cfa47d970fce45310bf174714e6456a502cc3f738c46e0918d0c` |
| `source.patch` | `863ea4e1265b1675a60a4a31b236dc7b3e45eba5e9c6e559346345ce26c81eca` |
| `source-inventory.json` | `2e64231c99c77ed844ec44cd14384711cebeda5f5d5bf3ca183768d3ad01284d` |
| `attempt-1/result.json` | `607b923275c1cee756658c49a091f4843dbc9d8e64baead06611169bebd1da30` |
| `attempt-1/cleanup-independent.json` | `9f6ca9ca63ea601d8188e62b353216d0dbfcfd8ce7aff32cd68c8bdec71384cf` |
| `attempt-1/runner-used.py` | `6caafa989dda3486f2705c90b48c4f5fabe4c66288675d313bf3272e781f0252` |

The exact executed runner is retained as `attempt-1/runner-used.py`. A subsequent
local review extended the artifact gate to include the four embedded vector inputs
in addition to transport sources; the VM execution/cleanup code was unchanged.
At that review, the gate revalidated the retained manifest because those vector
inputs were unchanged. Local runner contracts (19 tests) and Ruff passed; Go CI now selects
those local contracts without invoking SSH. The existing prepare test now mocks
the historical pinned source receipt instead of assuming the working HEAD equals
that old pin; production source-pin enforcement remains unchanged.


#### Focused runner/evidence and CI review - 2026-11-28

Project checks run 46191422755 for published commit b637fde6 failed in both Rust
jobs (Windows 141122825926 and Ubuntu 141122825998) at Clippy, after their 41-test
authority target passed. Both logs identify `clippy::manual_inspect` at
`connector_authority.rs:386`. Replacing the side-effect-only `map_err` with
`inspect_err` preserves the original error and clock-failure latch; no lint is
suppressed and `-D warnings` remains enabled.

The new authority manifest-recording path also opened its output before validating
source/binary inputs. A failed validation therefore left an empty manifest and
blocked a normal retry. Its focused regression failed before the fix. Validation
now completes before exclusive file creation; existing manifests remain protected.

Local verification: 20/20 runner tests, Ruff, Rust formatting and diff checks passed.
The affected native authority target passed 41/41 tests in an offline local
container in 42.014 seconds, with cleanup confirmed. The preceding local Clippy
attempt could not run because the cached Linux toolchain lacks cargo-clippy;
its failure and cleanup are retained, no component was downloaded, and no hosted
rerun is claimed. A new CI run is required after publication to confirm both jobs.

All seven recorded VM-artifact hashes and the stored independent cleanup receipts
were checked locally. No new VM connection or trial occurred during this review.
The historical VM binary, manifest and source inventory remain unchanged. The
current source patch now differs because of the CI correction, so that historical
manifest is not valid for a new run from this worktree. Rebuild and separately
record new artifacts before any later authorized trial; never relabel old binaries.

Review evidence directory:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-runner-review`.
It retains CI failure excerpts, the failed local Clippy attempt, local native test
results and the incremental review diff. These local files are not hosted CI proof.


#### R1.5 signed initial-time prerequisite - local implementation

At base `ffe5cad0d2ef34df77401852c4e6b8c8f5fb47e3`, the next missing clock
prerequisite is implemented in the separate test-only `connector_initial_time`
target. It reuses `connector_signature::verify_exact`, the bounded canonical
`connector_control` value decoder, and `connector_clock::Observation`/TimeWindow.
There is no second COSE/CBOR parser, owner coordinator or VM runner.

The attempt checks the exact R1.5 signed seven-field payload, supplied role key/kid,
commissioning identity and scope binding, original boot nonce/challenge, conservative
round-trip expansion and role validity. Acceptance consumes the attempt. Invalid
responses cannot reset its original one-second deadline; monotonic rollback or
elapsed deadline closes it permanently. Unknown fields, altered signatures,
wrong-context replies, invalid numerical policy, excessive uncertainty and arithmetic
overflow reject. Role expiry is checked conservatively against the outward-rounded
latest time. No signature selects its own trust key or namespace.

Seven new tests use the existing openly known deterministic test seed 01*32 (02*32
only for the wrong-key case); no real key, credential or service is provisioned.
Together with five existing clock arithmetic tests, 12/12 passed offline locally.
The first three-target build was stopped by the existing resource supervisor and
its cleanup was confirmed. The narrower target with one build job completed in
60.064 seconds including cleanup. The failed attempt remains retained; limits
were not increased. The CI selection regression, Ruff and Rust formatting passed.
Rust CI selects the new target explicitly; no hosted success is claimed for this
uncommitted change. The historical 41-test VM profile and binaries are unchanged.

Evidence is retained outside the checkout at
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-initial-time`, including both
supervisor outcomes, tested-source hashes and the pending diff. No VM trials ran.

This is a cryptographic prerequisite under `SuppliedInitialTimeTrust`, not M1
provenance or a runtime clock adapter. Production freshness/entropy, authenticated
clock-policy import, qualified NTS measurement identity and resume/recovery still
need integration. A caller-supplied role is not an accepted deployment assignment.
The result has no conversion to a registration permit or READY. R1.1/R1.2 source
and publisher proofs, R1.3 authenticated bootstrap, and R1.4 durable anchor/state
composition remain necessary before full Stage 3 acceptance; existing components
and retained evidence must continue to be reused at their recorded seams.


#### R1.4 local anchor ledger prerequisite - local implementation

At base `ffe5cad0d2ef34df77401852c4e6b8c8f5fb47e3`,
`scripts/connector_anchor_local.py` reuses the existing serialized Storage
interface and `LocalHistoryStorage`; it introduces no second SQLite adapter.
A dedicated store retains the commissioned binding, sequence, digest and latest
transaction/predecessor. Canonical closed R1.4 requests drive serialized reads,
compare-and-swap advancement, exact latest retries and conflicts. Results leave
the transaction only after its successful commit. Missing state never implicitly
commissions a namespace; existing/incompatible stores cannot be recommissioned.

The focused 17 local SQLite tests cover restart/reopen, changed retry challenges,
predecessor/candidate conflicts, two connections and lock contention, wrong
namespace/identity/binding, malformed requests and integer boundaries, failed
writes, and a committed transaction whose completion is lost. That last case is
an injected post-commit exception, not a process-crash or power-loss experiment.
Final local verification passed 106 tests: 17 anchor cases, 88 existing
persistence neighbors and one initial-time CI-selection regression. Ruff and
diff checks passed. No hosted run is claimed for these uncommitted changes.

This is a local ledger prerequisite, not a deployed independent recovery anchor.
Commissioning and gateway identity are supplied inputs, not authenticated M1 or
TLS evidence. It emits unsigned commit data, not a trusted receipt or permit.
The reused backend uses DELETE/FULL for this dedicated anchor store; it does not
implement the gateway's required WAL/FULL PENDING/FINALIZED snapshot journal.
The existing inclusion stores and historical evidence remain unchanged.

Remaining composition includes independently provisioned custody and namespace
identity, signed response production/verification, bounded transport and trusted
time, gateway snapshot/deferred-negative persistence, and restart reconciliation.
Real C1-C6/M1/M3/M4 assignments remain unfilled. No VM trial or Stage 3 closure is
claimed. The pending diff and local verification record are retained outside the
checkout at `C:/Users/bajra/Documents/Codex/2026-11-28/connector-anchor-local`.


#### R1.4 signed anchor receipt verification - local composition

The same `scripts/connector_anchor_local.py` now contains a single-use receipt
attempt, reusing the request validator, canonical CBOR and existing COSE Sign1
primitive. Its independently supplied recovery-anchor role binds the full local
commissioning identity/scope/namespace, key/kid and validity interval. The signed
response must match the exact request digest, challenge, context and namespace.
Advanced/duplicate receipts must match the requested candidate and transaction;
read accepts only current. Conflict remains an explicit non-authorizing result.
Lower sequences or a different digest at an equal retained sequence reject.

The attempt retains its original 3-second monotonic budget across invalid replies;
rollback, invalid monotonic input or expiry closes it permanently. Acceptance is
single-use. Supplied outward-rounded UTC windows must satisfy the clock bounds,
role validity and exclusive receipt expiry. These synchronous checks do not yet
measure transport/verification completion or authenticate clock observations.
The caller still needs serialized namespace operations and a fresh deadline/time
check at final publication; this object is not an HTTP client or permit.

A composed test obtains committed data from the actual local SQLite ledger,
signs the exact R1.4 response using the existing public deterministic test seed,
and verifies it through the existing cryptographic primitive. Negative cases
cover signature/key/kid/role/scope, request/challenge replay, closed schema,
integer/time bounds, clock rollback, elapsed deadline, wrong candidate and
retained-floor rollback. No real credential or deployment source is provisioned.

Local verification passed 244 tests: 51 anchor/receipt cases plus existing SQLite,
inclusion persistence, CBOR and COSE neighbors. Ruff and diff checks passed.
The initial missing-verifier regression failed before implementation. This extends
the earlier 17-case ledger evidence; it does not relabel that historical result.
Evidence and the complete pending diff are retained at
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-anchor-receipts`.

Still missing: authenticated M1 role import and deployment assignments, a bounded
mutually authenticated service/client with post-commit signing, gateway WAL/FULL
snapshot/deferred-negative journals, and restart/publication composition. No new
VM trial, hosted CI result, runtime READY or Stage 3 closure is established.


#### R1.4 WAL/FULL storage prerequisite - local process-exit recovery

The existing `scripts/local_history_sqlite.py` now accepts explicit
`journal_mode="wal"` at create/open. This reuses its transaction serialization,
atomic commit, uncertain-commit latch and exact store slots. Existing callers
retain DELETE/FULL. Mode selection is validated before creating a file; only new
explicitly owned databases can switch mode. Opening an existing database rejects
a mode mismatch rather than converting it. FULL synchronization is verified.
The network ownership journal in `nbsr/gateway_journal.py` is unrelated and unchanged.

Eleven new tests cover both modes, invalid selections before file creation,
nonconverting reopen, cooperating writers, and abrupt local child process exits
before/after a transaction commits. The crash tests disable automatic checkpointing
on their own connection, establish a nonempty WAL sidecar after child exit, then
reopen and check the exact two-value state: both old values for an uncommitted
transaction, both new values for a committed one. Each child is bounded to ten
seconds and reaped; the recovered test-owned database can be renamed after close.
No VM, SSH, service port or benchmark process is used.

The initial eight selection regressions failed because the API was absent. The
first crash-test run exposed a test-local missing-name error, corrected without
changing storage behavior. Final verification passed 150 tests across the SQLite,
inclusion-persistence and anchor/receipt suites; Ruff and diff checks passed.
This is Windows local process-exit evidence, not power-loss, Linux-hosted or
hostile-path evidence. Never copy just the main database while WAL is active.

This increment supplies the required storage mode, not the PENDING/FINALIZED
state machine. Exact snapshot/deferred-negative persistence, receipt-based restart
reconciliation, authenticated source-history recovery and final publication checks
still require composition. Real authority commissioning remains unfilled. No new
VM trial or Stage 3 closure is claimed. The complete pending diff and verification
record are retained at
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-wal-local`.


#### R1.4 pending/finalized journal sequencing - local composition

`scripts/connector_publication_local.py` composes the existing WAL/FULL adapter,
canonical CBOR and signed anchor receipt verifier. It requires explicit WAL mode;
missing state never commissions itself. Explicit supplied-seed commissioning retains
the exact canonical seed and derives the R1.4 genesis digest. This is not M1 import.

A pending candidate retains exact snapshot bytes and predecessor/transaction
identity before an advance request can leave storage. A second different candidate
is refused. Matching signed advanced/duplicate or fresh read evidence can finalize
the candidate atomically with the exact receipt; an anchor still at the predecessor
keeps the original pending transaction for retry. Conflicting/older/unreconstructable
state cannot finalize. Finalized snapshots and receipts remain retained in sequence;
transaction IDs cannot be reused. Existing canonical limits bound the whole journal,
and capacity failure does not evict history or deferred evidence.

Supplied verified negative bytes are retained in a separate journal field without
changing a pending snapshot or waiting for network I/O. Late acknowledgment keeps
those bytes. The mandatory semantic callback sees the exact candidate, predecessor
and full deferred tail before preparation/advance/reconciliation; tests explicitly
supply fixture-only checks. The callback must perform local semantic authentication
and non-regression, including recovery-only handling of an older pending snapshot.
No callback result is cryptographic provenance. The module only checks the snapshot
envelope/linkage itself; it does not yet authenticate nested governance, typed event
effects, source-history completeness or initial seed approval. These remaining
boundaries must not be inferred from SQLite or signed receipt success.

Every returned result is a recovery status: FINALIZED_REQUIRES_FRESH_AUTHORITY,
MATCHED_REQUIRES_FRESH_AUTHORITY or RETRY_SAME_PENDING. None grants a registration,
clears retained negatives or permits positive publication. A rolled-back deferred
tail still requires complete authenticated source recovery. Receipt timing is the
local supplied-time verification contract; transport and publication-time deadline
checks remain to be composed.

Eleven new tests compose two actual local SQLite databases with deterministic
public-fixture signatures. They cover pending reopen/immutability, lost response
and fresh read reconciliation, predecessor retry, anchor conflict, late negative
retention, semantic/write failures, missing/default-mode stores, transaction reuse,
capacity rejection and bare boolean callback rejection. The transaction-reuse
regression failed before its focused fix. Final local verification passed 161 tests
across this journal and the anchor, SQLite and inclusion-persistence neighbors;
Ruff and diff checks passed. Prior WAL process-exit evidence remains a separate
lower-layer result, not a process-crash test of this full journal composition.

Evidence and complete pending diff:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-publication-local`.
No new VM run, hosted CI result or Stage 3 closure is claimed. The remaining
implementation includes the authenticated snapshot/source verifier, M1 deployment
assignments, bounded service/client and final runtime publication/cleanup integration.


#### R1.1 source cut and acceptance proof prerequisites - local verification

`scripts/connector_source_authority.py` reuses existing deterministic CBOR,
COSE Sign1 and transparency leaf/inclusion/consistency primitives. Explicit
SuppliedSourceAssignment inputs pin commissioning/scope/domain/source/epoch,
separate source-cut/source-acceptance keys and roles, the record profile/type
allowlist and independently supplied initial log head. No signed payload can
choose its own commissioning assignment, role or key.

Cut verification checks the exact closed schemas and body commitment, W6 signed
validity/coverage-age bounds, role validity, sorted unique lists and dependency
version tuples, explicit empty-tree state, immutable retained same-cut wire bytes,
revision/coverage non-regression and append-only consistency against retained or
commissioned heads. A complete cut set requires exactly the assigned domains and
one commissioning ID/scope, then resolves every named dependency to its exact
verified epoch/revision. The proof subset is cumulatively bounded; an enclosing
publisher/status verifier must still charge all other fields to the W6 body budget.

Acceptance verification independently verifies the acceptance-role signature,
assignment, sequence, exact Ref and acceptance/effective timestamps, then verifies
inclusion of the exact canonical signed receipt payload at sequence minus one.
Historical acceptance role validity is checked at acceptance time. This does not
verify the original record issuer or governing authority, or prove that state lists
contain every applicable accepted record. Those obligations remain with the source
contract and complete-view governing verifier. Merkle evidence is not source honesty.

Twenty-seven new cases use existing public deterministic test seeds. They cover
signed cut/receipt composition, future-effective receipt metadata, malformed/wrong
assignment inputs, separate roles/keys, signature tampering, immutable same-cut
representations, freshness boundaries, append consistency and forks, explicit empty
logs, complete/missing domain sets and cross-domain dependency joins. A focused
review regression reproduced mixed-scope joins before the fix. Final verification
passed 139 tests including transparency, COSE and CBOR neighbors; Ruff and diff
checks passed. Evidence and complete pending diff are retained at
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-source-authority`.

These are cryptographic prerequisites with supplied commissioning/time, not an
authenticated bootstrap or deployed source. The publication journal still requires
its complete semantic verifier: source proofs alone do not authenticate all governing
artifacts, typed negative effects, publisher/status pairing or recover complete
histories after rollback. No frozen allocation or existing leaf mapping changed.
No new VM trial, hosted result, runtime permit or Stage 3 closure is claimed.


#### R1.2 withdrawal history prerequisite - local verification

`scripts/connector_status_history.py` verifies the exact status query/history and
withdrawal schemas with existing canonical CBOR and COSE. Supplied status trust
pins context/grant/epoch, the dedicated status role/key and role validity. The
reply binds exact request bytes and challenge; its first row must equal the supplied
retained row/commitment and subsequent revisions are consecutive, with non-regressing
coverage. Final coverage and signature validity obey W6. No transport response
selects its own trust or resets the retained base.

Withdrawal artifacts are sorted unique type-3 payload Refs whose exact signed bytes
are retained. New objects require valid signatures and ingress validity and must
name their introduction revision and immediate predecessor commitment. Previously
retained objects must match original bytes; expiry of their delivery signature
does not erase an accepted effect. Future/effective classification is checked
against each row's coverage time, with no omission, replacement or backward move.
Authenticated conflicting payloads at one status revision raise a distinct
StatusConflict; ordinary malformed input is not evidence of such a conflict.

Twenty-six focused cases cover future-to-effective progression after signature
expiry, idempotent retained delivery, history/request binding, role/key/issue-time
validity, missing rows/artifacts, gaps, cut regression, wrong introduction bindings,
expired new objects and retained negative preservation. The same-revision conflict
regression first reproduced acceptance, then passed after the focused correction.
Final local verification passed 169 tests across status history, source proofs,
publication journal, COSE and CBOR; Ruff and diff checks passed. All signatures use
existing public deterministic fixture material, not deployment credentials.

The result is immutable retained history data, never authorized/READY. This pure
verifier does not persist a conflict latch, schedule effective events, authenticate
commissioning, enforce transport deadlines or verify the C6/publisher-status join.
Runtime composition must retain a StatusConflict as scope unavailability and route
verified negatives through the existing serialized owner/event path. The journal's
semantic callback has not been replaced by a complete authority verifier yet.
These remain required work, not deployment assumptions satisfied by these tests.

Evidence and complete pending diff:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-status-history`.
No new VM trial, hosted CI result or Stage 3 closure is claimed.


#### R1.2/R1.4 verified status persistence - local integration

The existing PublicationJournal now calls the status-history verifier directly
and atomically writes the returned row, exact signed withdrawal artifacts and
corresponding deferred negative bytes through the existing WAL/FULL transaction.
A separately formatted companion uses the existing second storage slot only in
this dedicated publication database; it is not an inclusion watermark or anchor
store. Both slots share one 65,536-byte bound; no history/evidence is evicted.

Explicit local status commissioning derives revision 1 from the retained seed and
pins the complete supplied status-role identity. It requires an unused publication
state and cannot overwrite an existing status assignment. Lookup/refresh does not
commission missing state. Context, grant, epoch or role-key replacement requires
independent recovery/provisioning, not a reply-selected change.

An authenticated StatusConflict writes a persistent unavailable latch and original
request/reply evidence, also appending the evidence to the deferred tail, before
raising the conflict. Later valid history cannot clear that latch. Invalid challenge
or malformed replies do not acquire an authenticated conflict label. If persistence
or transaction completion fails after verification, the instance remains unavailable;
there is no successful return. A failed durable write still needs independent restart
reconciliation, not an assumption that a volatile latch survived the process.
Anchor reconciliation under a status failure is explicitly recovery-only.

Seven new integration checks cover verified bytes across close/reopen, conflict
persistence and non-clearing valid replies, atomic rollback on companion write
failure, rejection without a false conflict latch, recommissioning/identity changes,
lost completion after a real commit, and recovery-only anchor results. The write
failure regression reproduced a missing instance latch before the focused fix.
Final local verification passed 194 tests across status history, publication journal,
SQLite, anchor and inclusion-persistence suites; Ruff and diff checks passed.
The lost-completion test injects an exception after commit; it is not a process-crash
or power-loss test of the full signed composition.

This replaces the previously missing local status-persistence seam, not the complete
runtime integration. Typed scheduling at effective boundaries, governing/source/C6
joins, authenticated M1 commissioning and complete restart-tail recovery remain.
A false status-unavailable flag is never positive authority or READY. No VM trial,
hosted CI result or Stage 3 closure is claimed. Evidence and pending diff:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-status-persistence`.


#### R1.2 effective publisher withdrawal - local negative gate

The existing offline authority timer targets governing owner revocation and starts
drain/termination. It is intentionally unchanged: publisher-grant withdrawal only
removes new-use eligibility, so routing it through that timer would impose the
wrong effect on independently authorized active work.

The publication journal now explicitly polls retained publisher effects. It
rechecks original signed withdrawal bytes under the pinned context/grant/status
role, preserves delivery-expired accepted effects, and returns a restriction-only
PublisherNegativeObservation. With a supplied trusted UTC interval, an upper bound
reaching effective_at blocks new use; a lower bound reaching it confirms the due
effect. The crossing interval does not claim certain dispatch. Original Ref/time
pairs are sorted deterministically and remain idempotent observations.

Confirmed effective markers are committed into the existing deferred journal
before returning due observations. Reopen or an earlier injected restart sample
cannot remove an observed denial. Invalid/backward in-process lower bounds or
persistence failure latch the instance unavailable; no owner cleanup is invoked.
A fresh clock adapter and independent rollback-tail recovery remain required across
restart. A marker proves prior local observation, not current clock confidence.
Expired status-role validity prevents new use but does not erase retained effects.

Ten added cases cover exact/uncertain/late boundaries, unchanged original times,
reopen, malformed/backward clocks, marker write failure, tampered retained signatures,
role expiry and composition with the existing connector control model. The model
composition only narrows Permission.new_use: active work retains its deadline,
never starts drain, finishes normally, and subsequent new work is refused. This is
mock ownership evidence plus real signature/SQLite verification, not a deployed
Connector transport demonstration. Existing owner revocation semantics are unchanged.

Final local verification passed 181 tests across status history, the control model,
authority timer and publication journal; Ruff and diff checks passed. Evidence and
complete pending diff:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-publisher-effects`.

There is no background runtime dispatch, positive authority or READY conversion.
The complete snapshot/governance verifier, C6/publisher joins, authenticated bootstrap,
qualified runtime clock, transport and final runtime composition remain necessary.
No new VM run, hosted CI result or Stage 3 closure is claimed.


#### Consolidated local verification and commissioning boundary - 2026-11-28

The owner was asked for the independently approved M1 authority/channel/verification
reference and any real C1-C6/M3/M4 assignment records, and answered that they do not
know. This confirms no reference was supplied in this exchange; it does not prove
that no external operator or record exists. Keep the existing inventory entries
UNSELECTED/UNVERIFIED. K1-K5 and the later R1 implementation approval remain recorded;
this answer neither revokes them nor supplies their missing deployment evidence.

The M1 contract explicitly requires selecting the actual commissioning authority,
channel and verification procedure before implementing/using that real import path.
The existing trust-admission script is an offline fixture and cannot supply this
provenance. Do not replace the approved external-partner trust model with local test
keys, a self-selected CA, a Git signing key or an endpoint-provided bootstrap digest.
Profile-independent local contract work can continue; real import, positive runtime
acceptance and full real-authority VM closure remain gated on the named assignments.

One combined local verification run passed 471 tests across all new Python R1
components, their SQLite/persistence/transparency/COSE/CBOR neighbors, existing
connector model/timer checks and initial-time CI selection. Ruff passed for the
changed Python implementation/tests/CI selection. The two initial-time Rust source
hashes still exactly match their previously retained 12-test local run; no new Rust
run or VM result is inferred. This combined check does not prove hosted CI success,
complete R01-R22 coverage, authenticated commissioning or whole Stage 3 closure.

Evidence and complete pending diff:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-r1-local-consolidated`.


#### R1 paired publisher/status wrapper - local composition

`scripts/connector_currentness_pair.py` composes the existing source-cut and
retained-withdrawal verifiers with canonical CBOR/COSE. Explicit supplied pair trust
pins R1 wrapper selection, scope/grant, separate publisher/status keys, source
assignments and the status-source domain join. It accepts exactly two signatures
bound to one request/challenge/context/grant/State digest and one consistency-proof
digest. Draft1/R1 mixing has no fallback.

Request heads must equal independently supplied retained authenticated cut heads
or commissioned initial heads. Coverage entries bind the exact signed-cut Ref,
source/epoch/revision/body commitment and covered-through time. One path per domain
binds old request heads to new authenticated cut heads and uses the existing Merkle
verifier. Required source-declared record Refs resolve in the artifact inventory;
negative/future lists must be represented in the corresponding State lists.
Exact unchanged cuts require unchanged retained State bytes. Request-specific paths
remain outside State: different retained log predecessors can verify the same final
State without changing state_digest.

The status revision/ledger commitment/cut must equal retained status and the supplied
status-source cut. A persisted unavailable input or retained effective withdrawal
rejects an authorized wrapper. Future withdrawals remain represented with exact
retained bytes and cap the candidate's validity. Currentness windows also cap at
grant/status/source-key validity and cut deadlines. Publisher issued_at must cover
every domain, not merely the oldest cut used for age/deadline calculation.

Twenty-eight new cases cover pairing, mixed signatures/challenges, version/schema
and validity negatives, retained heads/state, different predecessor proof paths,
authorized-after-withdrawal rejection and two-domain timing. Focused regressions
reproduced acceptance of a publisher issue time before a newer domain cut, and
omission of a source-declared negative from State; both are corrected. Final local
verification passed 209 tests across wrapper/source/status/transparency/COSE/CBOR
suites; Ruff and diff checks passed. Public deterministic fixture signatures are
used throughout; empty fixture governance is not a production acceptance profile.

The result is PairedWireEvidence only. It does not verify arbitrary governing
artifact payload/signature/quorum semantics, all componentwise authority floors,
bootstrap provenance, wall-clock qualification, transport deadlines or final
owner/publication consistency. Its expires_at is an upper cap pending those checks,
not a lease. Supplied retained inputs and the negative flag must come from the
serialized authenticated/durable provider path, not caller claims. No runtime
registration or READY conversion exists here. Real assignments remain unfilled.

Evidence and complete pending diff:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-currentness-pair`.
No new VM trial, hosted CI result or Stage 3 closure is claimed.


#### R1 pre-VM evidence audit and local crash composition

The current native provider still compiles through its integration-test target and
registration_ready() returns false. The new Python prerequisites are not a sealed
native runtime provider. Production profile/action allocation and authenticated
M1/operator/source assignments remain separate unresolved gates; no fixture result
promotes either boundary.

The publication tests now use a bounded child process and the existing journal,
anchor, signed-status and signed-receipt components. Four os._exit boundaries skip
normal Python/SQLite cleanup: before PENDING, after PENDING, after anchor commit,
and after local finalization. The parent reaps the child (10-second timeout), checks
that WAL bytes remain, reopens both stores, obtains a fresh signed anchor read and
asserts the exact recovery-only result. Handles are closed and exact test-owned DBs
can be renamed. Existing response helpers are reused; no new VM launcher is added.

A fifth case checkpoints/closes the current local database, restores a separately
saved older valid database including both primary and status companion values, and
keeps the anchor newer. Both local values demonstrably differ from the latest ones;
fresh anchor reconciliation rejects the restored state. This is whole local-state
rollback detection against a separate test database, not independent administrative
custody, power-loss durability or real M1 provenance. Semantic governance checks
remain the explicitly supplied fixture callback.

Two additional source cases verify that a mathematically valid same-scope source-B
acceptance signature cannot authorize source A, and that individually valid source
cuts with an incompatible named dependency revision cannot form a view. Final local
verification passed 238 tests across publication/source/status/SQLite/anchor/
inclusion suites; Ruff and diff checks passed. No runtime implementation changed
in this increment. Evidence and complete pending diff:
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-r1-crash-audit`.

The following is a coverage audit, not a declaration that the R01-R22 acceptance
matrix passed end-to-end. A local prerequisite can be proven while its runtime or
deployment obligation remains open.

| Gate | Current local evidence | Remaining acceptance boundary |
| --- | --- | --- |
| R01 | Paired wrapper, cuts, receipt and journal component tests | Complete commissioned governance and sealed final attempt recheck absent |
| R02 | Missing domains, wrong assignments/scopes and source-declared omission reject | Real source qualification and integrated independent negative effects |
| R03 | Signed empty log/root and malformed/missing-state negatives | Real source empty-interval evidence |
| R04 | Immutable cuts, epoch mismatch and consistency/fork checks | Durable source-floor/provider composition |
| R05 | Individually valid but incompatible dependency revisions reject | Full live multi-domain view composition |
| R06 | Existing governing verifiers retained | Required governing checks are not yet joined to the new paired evidence |
| R07 | Signed future withdrawal, local new-use gate, model work preservation, wrapper rejection | Runtime timed dispatch and fresh positive-publication recheck |
| R08 | Anchor/status/pair request and scope binding regressions | Full owner-bound runtime path |
| R09 | Missing state is not bootstrap in local stores | Authenticated M1 channel/import and swapped-reference tests absent |
| R10 | Real local CAS, duplicate/conflict and lost-response reconciliation | Independent authenticated anchor service |
| R11 | Four abrupt process-exit boundaries now tested locally | Complete runtime owner restoration and infrastructure-specific durability |
| R12 | Both local slots rolled back with newer separate anchor; reconciliation rejects | Independent rollback-domain/custody qualification |
| R13 | Deferred negatives, invalid-time latches and recovery-only completion | Unified runtime negative/clock/positive-completion race proof |
| R14 | Native integer interval boundaries and local window checks | Qualified real measurement adapter |
| R15 | Initial-time replay and local clock rollback rejection | Measurement-identity reuse, resume and real confidence integration |
| R16 | Writer serialization, write failures, capacity rejection and retained evidence | Actual disk-full/native owner-cleanup integration |
| R17 | Context-independent fixture seed retained | Complete authenticated cycle-free M1 package import |
| R18 | Corrected slow-oscillator arithmetic with native tests | Qualified oscillator/error policy for deployment |
| R19 | Retained expired withdrawal signatures preserve their effects | Full governing/runtime recovery composition |
| R20 | Valid source-B signature cannot substitute for source A | Real independently commissioned assignments |
| R21 | Pending bytes immutable; deferred negative survives late acknowledgment | Semantically verified next successor and final positive-publication gate |
| R22 | Same final State across different heads; proof/version/binding negatives | Complete publisher/status transport and governing verifier |

No new VM trial or hosted result is claimed. Real-authority Stage 3 remains open;
repeating the synthetic positive VM demo would not discharge these missing gates.


### B2B authority operating decision and commissioning checklist - 2026-11-29

**APPROVED organizational decision:** in the user's 2026-11-29 task, NBSR is
selected as the organization operating authority for the B2B offering. Customer
businesses consume the service; they acquire no operator role without a separate,
explicit assignment. This paragraph records that task approval locally; an
independently authenticated commissioning approval record is still **UNASSIGNED**.
No public identity, key, endpoint or deployed control has been verified by that
organizational decision.

**Scope:** this is a B2B deployment track. The existing K1 external-partner pilot
and its independent-role requirements remain unchanged. NBSR operation does not
collapse controller/normal/emergency roles, normal 3/5 or emergency 2/5 governance,
control-domain eligibility, or independently administered status/recovery duties.
Internal appointments count only if they satisfy the existing independence rules;
otherwise separately qualified custodians are required. This decision is not a
blanket K1-K5 approval, a new protocol contract or runtime authorization.

Status vocabulary: **PROPOSED** is an unapproved operational selection;
**APPROVED** identifies the exact decision and its provenance; **VERIFIED** requires
retained evidence for the stated scope. Local supplied-trust test evidence is
never deployment verification. Blank assignments below are deliberate, not defaults.
Historical inventories remain accurate for their recorded scope and date.

#### B2B C1-C6 commissioning checklist

Reuse the [existing source inventory](#p1-document-derived-inventory-evidence-and-missing-assignments---2026-11-26)
and [source/evidence register](#source-and-evidence-register-initial-unfilled-deployment-record).
The only new approved assignment is the NBSR organization-level operating role.
Each responsible person/team, eligible authority identity and source mapping below
remains **UNASSIGNED / UNVERIFIED**. The role allocation is **PROPOSED**.

| Domain / role | Proposed accountable responsibility under NBSR operation | Source / endpoint reference to commission | Required verification evidence; current state |
| --- | --- | --- | --- |
| C1 - trust roots and governing configuration | Trust custodian maintains scoped roots, signer lineage and governing configuration; commissioning reviewer authenticates provenance. | UNASSIGNED: immutable trust-package reference, public root fingerprints, accepted contract version, authenticated source identity/endpoint and applicable log/witness roster. | Authenticated commissioning record, package digest and signature/lineage checks. Existing inventory documents the contract only; deployment UNVERIFIED. |
| C2 - key, ownership and delegation authority | Registration/ownership administrator validates service ownership, delegation and exact Connector/service/Gateway binding; customers receive no implicit operator role. | UNASSIGNED: authorized ownership/delegation and key-status source identities/endpoints, peer public key and scoped binding record. | Authenticated live chain/status and scoped current coverage. Existing native genesis evidence is supplied-signer evidence only; deployment UNVERIFIED. |
| C3 - controller revocation | Explicitly appointed target controller owns scoped revocation, notification and recovery handling. | UNASSIGNED: purpose-bound controller identity/key, target scope, authenticated revocation source/endpoint and history/cut. | Controller eligibility, signed scoped records and complete accepted history/cut. Existing synthetic integration is not commissioning; deployment UNVERIFIED. |
| C4 - normal revocation | Governance custodian maintains the eligible five-member roster and independently evidenced control domains; normal acceptance retains 3/5. | UNASSIGNED: authenticated roster/configuration, purpose-bound public keys, normal-record source/endpoint and applicable log/witness sources. | Roster independence, governing provenance, threshold and source coverage evidence. Existing local conformance registry is not a deployed roster; deployment UNVERIFIED. |
| C5 - emergency revocation | Separately assigned eligible emergency authority maintains 2/5 deny-only operation, notification and recovery responsibilities. | UNASSIGNED: emergency roster, purpose-bound public keys, authorized scope and authenticated source/endpoint/cut. | Eligibility, threshold, deny-only enforcement and recovery assignment evidence. Normal signers are not automatically emergency signers; deployment UNVERIFIED. |
| C6 - publisher and status authority | Publisher maintains eligible publications; independently administered status authority controls withdrawal/status history and recovery. | UNASSIGNED: dedicated publisher/status identities, authenticated grants/status anchor, ledger references and transport endpoints. | Grant provenance, administrator separation, signed current status/history, withdrawals and source joins. Local signature/history tests are supplied-trust prerequisites only; deployment UNVERIFIED. |

For each row retain the accountable name/team, authorized scope, source-contract
version, public signer identity/fingerprint and lineage, authenticated endpoint
identity, approval-record reference, verifier/result and evidence digest/date.
Use an access-controlled configuration reference for private endpoints; do not
publish credentials or private destinations in logs or this document. The simplest
proposed distribution arrangement is one package endpoint with separate eligible
roles/signatures and independently authenticated provenance, not one universal signer.

#### B2B M1 - bootstrap commissioning

**PROPOSED simplest option:** reuse explicit local import of one immutable package
under the [existing M1 contract](#m1-authenticated-bootstrap-import), with a named
NBSR commissioning approver, a package preparer and a reviewer distinct from the
preparer. Names, authority scope and approval-record path are **UNASSIGNED**.
The approver must be authorized by the accepted governance; the organizational
operating decision alone does not authenticate that authority.

- [ ] Select the actual independent authenticated channel. Proposed first-install
  option: in-person verification with the named authorized custodian, recording the
  public root fingerprint, exact package digest and scope in the commissioning
  record; distribute package bytes separately. This authenticates provenance and
  does not replace required package signatures or governance checks. No selected
  channel or completed verification is evidenced yet.
- [ ] Retain package bytes/digest, public identity lineage, approval and reviewer
  record in the existing source register; the package endpoint must not supply its
  own independently trusted expected digest/root.
- [ ] Verify the import against those independently provisioned values, canonical
  package/signatures, scope/profile and governing/source assignments. Demonstrate
  swapped root/digest/reference, wrong scope and stale package rejection; missing
  local state must not auto-bootstrap. Record exact source/build and results.

**VERIFIED scope:** existing local signature/source checks use supplied trust.
Authenticated M1 import remains unverified (R09/R17 in the retained audit above).
There is no approved real package or channel to import.

#### B2B M3 - rollback reference and recovery

**PROPOSED simplest option:** reuse [R1.4](#r14-recovery-anchor-and-local-publication-contract)
SQLite WAL/FULL and the authenticated compare-and-advance anchor. Assign a dedicated
recovery custodian with a separately administered anchor service/account, namespace
and backup/restore policy outside the Connector, Gateway and publisher rollback
control. NBSR may operate the organization, but actual custodian, service reference,
administrator separation and authenticated identity are **UNASSIGNED / UNVERIFIED**.
Another database or VM alone does not establish independence.

- [ ] Record who may advance, administer, back up and restore each side; prove a
  Connector/Gateway/publisher restore cannot rewind the independent reference.
- [ ] Retain authenticated namespace/context, exact anchor receipts and recovery
  approval record. Commission only explicitly; do not infer genesis from absence.
- [ ] In a separately approved trial, finalize a newer state/anchor, restore an
  older Connector-side snapshot while retaining the newer independent anchor,
  and demonstrate rejection of positive admission/publication, retained ownership
  and no restored live permit. Retain before/after hashes, receipts, failure result
  and cleanup; include unavailable/conflicting anchor behavior without fallback.

**VERIFIED local prerequisite only:** the retained
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-r1-crash-audit/local-verification.json`
records 238 local tests at base `ffe5cad0d2ef34df77401852c4e6b8c8f5fb47e3`
plus the saved dirty patch and test hashes. Its adjacent `pending.diff` was reviewed
for this update. The audit above records rejection after rolling back both local
slots against a newer separate anchor. This does not qualify administrative or
backup independence, runtime recovery, or power-loss durability.

#### B2B M4 - trusted time

**PROPOSED simplest option:** reuse chrony/NTS, the conservative interval adapter,
suspend-aware monotonic deadlines and signed initial-time prerequisite from
[R1.5](#r15-clock-policy-bootstrap-and-exact-interval-checks). Assign a NBSR time-policy
owner to commission authenticated source identities and an initial-time signer
under M1, and approve the measured policy after engineering qualification.
Actual owner, source operators/endpoints, initial-time public identity and approval
record are **UNASSIGNED / UNVERIFIED**; no public server is selected by implication.

- [ ] Record authenticated source identities, operator provenance, availability
  assumptions and initial-time verification path; no unauthenticated fallback or
  certificate-validity bypass during bootstrap.
- [ ] Reuse the numerical contract in [W6](#w6-proposed-numeric-limits-and-exact-freshness-tests)
  and R1.5: UTC interval width at most 2 seconds and local observation age at most
  1 second. These are acceptance bounds, not measured source capabilities.
- [ ] Engineering derives and tests the conservative error envelope from source
  uncertainty, measurement age, offset, read latency, outward rounding and a
  qualified drift bound. A fresh read of stale measurements cannot refresh their
  age/confidence. Record startup, backward time, stale confidence and resume tests.
- [ ] The named policy owner approves the resulting source/error policy and
  evidence reference. Unbounded uncertainty or failed validation stays fail-closed.

**VERIFIED local prerequisite only:** the existing R1.5 initial-time section and
`C:/Users/bajra/Documents/Codex/2026-11-28/connector-initial-time/tested-source-hashes.json`
identify the tested native fixture sources. No qualified real NTS measurement,
initial-time authority or deployed uncertainty bound follows.

#### Remaining owner decisions and closure boundary

1. Name the accountable B2B commissioning/governance owner and approve concrete
   C1-C6 role assignments, including eligible normal/emergency rosters and the
   independently administered status role. Supply public assignment references;
   unavailable roles stay unfilled.
2. Name the M1 approver, preparer and distinct reviewer; select the authenticated
   channel (proposed: initial in-person verification) and approval-record location.
3. Name the M3 custodian and choose the separately administered anchor service/
   account and backup boundary; provide its configuration/ownership references.
4. Name the M4 policy owner and nominate available authenticated time sources and
   initial-time authority for qualification. Engineering supplies the error-budget
   evidence; final policy approval follows that evidence, not a guessed drift value.

Stage 3 remains **OPEN**. These decisions still require authenticated commissioning
records and verification, completion of the remaining runtime/integration gates,
and a separately authorized real-authority trial with retained evidence and verified
cleanup. This documentation step authorizes none of those actions and changes no
runtime flags. The external-partner pilot remains a separate track.


### Development-track clarification and simulated-role evidence - 2026-11-29

**APPROVED scope clarification:** the user explicitly selected protocol development
with roles operated as simulations by the development team, rather than a current
customer deployment. Continue local development using existing contracts and
fixtures. The real B2B commissioning checklist above remains a future deployment
gate; missing real people/endpoints do not block this simulated development track.
This does not approve runtime flags, public release, new VM trials, commit or push.

Network administrator, operator and observer labels may describe harness access,
but are not substitutes for protocol signer purpose, scope, governance or threshold
requirements. Use separate explicit test identities for the contract roles. A single
developer may run them all; this cannot establish independent human administration.
A test consumer receives no authority signing permissions. No host account, ACL,
credential store or infrastructure permissions are changed by this simulation.

**Implementation reused:** `tests/federation/test_connector_source_authority.py`
now extends its existing supplied-assignment fixture with six logical domains,
each with distinct source-cut and source-acceptance test identities. This mapping
exercises C1-C6 source-envelope separation only; the original root/ownership/
controller/normal/emergency/publisher governing artifacts still require their own
existing verifiers. It introduces no second authority implementation or registry.

**VERIFIED locally:** 13 added cases check complete six-domain coverage, valid
acceptance receipts, omission of each domain, and all 132 wrong-role/key signature
attempts even when the attacker claims the expected key ID. The affected source
and paired-currentness suites passed 70 tests. This is neither six-domain governing
composition nor runtime admission evidence. Exact command, source hash and result:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-development-roles/local-verification.json`.

**Development completion remains OPEN:** discharge the existing R01-R22 matrix
using explicitly labelled simulated commissioning, controlled time, test-only
signers and retained test anchor state. In particular, joining original governance
to paired evidence, authenticated test-package import, final owner revalidation,
negative/time races and full recovery composition remain required; changing the
input provenance to fixtures does not waive these behaviors. Reuse existing
components and negative tests rather than replacing the matrix with role checks.
Any later VM run requires separate authorization and must retain fixture provenance,
source/binary hashes, results and verified cleanup. Real B2B readiness and the
external-partner pilot remain separate, open acceptance tracks.


#### R1.3 first-import lifecycle prerequisite - 2026-11-29

The development-track continuation adds `scripts/connector_bootstrap_local.py`
using the existing canonical codec, WAL/FULL storage and anchor ledger. This is
first-import sequencing under explicitly supplied commissioning, not the complete
M1 verifier or an authenticated channel. It is never a registration permit.

The importer binds the independently supplied exact package/approval digests,
commissioning identity, scope, reference-content digests, recovery namespace and
R1 wrapper version. It checks the context-independent seed shape and separate
source/status namespaces. It rejects successor provisioning on this first-import
path, and invokes the mandatory semantic verifier again on reopen/commit. That
verifier still owns complete source/role/governing/clock/transport qualification
and transitive cycle detection; exact supplied pins are not a substitute.

The transitions persist `VALIDATED_PENDING` before external context/anchor work,
then atomically publish references with `COMMITTED_BLOCKED`. Failed external or
reference persistence leaves pending state and no committed references. A supplied
independent pristine proof must durably consume its namespace reservation; loss of
local files cannot authorize a second first import. Retried external persistence
must reconcile exact existing context/genesis rather than overwrite it. Existing
anchor commission rejects an existing store, and no recovery fallback was added.

Focused verification: 21 bootstrap tests passed after review. Before the final
four seed cases, 133 tests passed across bootstrap/publication/anchor/SQLite.
Ruff passed. Tests include a real close/reopen of the local database, actual anchor
ledger creation, wrong scope/reference/digest/approval, unknown wrapper, a retained
namespace denial and injected persistence failures. The governance and commissioning
proof callbacks are explicitly mocked; no new process-crash, network or VM result
is claimed. Source hashes, commands and patch are retained in
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-bootstrap-local`.
The existing python-protocol CI profile collects the federation test directory,
including this new suite; no hosted CI run is claimed.

R09/R17 now have additional local import-lifecycle/seed rejection evidence, but
remain open for complete authenticated test-package/governance composition.
R01/R06/R13 and the full runtime recovery/final-owner recheck also remain open.
The development goal is not complete; neither B2B readiness nor the separate
external pilot is closed by these local prerequisite results.


#### Signed local development flow composition - 2026-11-29

The development-only `scripts/connector_registration_composition.py` now joins
all six explicitly supplied source domains and the publisher/status pair to the
existing signed genesis registration verifier. It requires exact Scope equality,
complete governing Ref resolution to the original signed KAR/ownership/delegation
bytes, and the existing signature/purpose/delegation checks. Both the source-pair
and inner governance expiries cap the candidate. The result is evidence, not a
registration permit; the existing offline Coordinator performs its own final
revision/time/owner check. No second coordinator or transport was introduced.

`tests/federation/test_connector_stage3_local_flow.py` composes an independently
pinned, signed **test** delivery channel, the existing bootstrap importer, WAL/FULL
publication journal, a separate local anchor ledger, all six source cuts, the
signed registration verifier and the offline Coordinator. The signed delivery
format and fixture channel are local test arrangements, not protocol allocations
or real commissioning. The exact package is independently pinned; the test
semantic callback checks that fixture and invokes the real existing genesis
verifier. This is not a general-purpose package/role/governance verifier.

The snapshot retains exact governing/cut artifacts and source floors plus the
context-derived status commitment in a distinct namespace. The package retains
only the context-independent status seed. A focused review corrected the local
bootstrap checker to permit source revision zero, as allowed by W2's u64 floor
encoding; initial publisher-status revision remains exactly one. This enables the
commissioned empty source floor to advance to its first observed cut without
inventing an already-accepted revision or changing an approved contract.

The retained local cases cover positive admission/cleanup, governing denial
between challenge and commit, failed cleanup with retained ownership and explicit
retry, wrong commissioning signer, altered package, actual database reopen,
rollback of both local slots against the newer anchor, and invalid time during
pending publication. Cleanup closes test database handles and verifies renaming
of the exact test-owned stores, including rejected import cases. Reopening a
SQLite connection is not a power-loss or new-process test. Namespace custody,
initial trusted time, oscillator qualification and transport/exporters are still
explicitly simulated; no customer deployment or VM result follows.

Reproduce the current composed local slice from
`C:/Users/bajra/Documents/Codex/2026-11-28/nbsr-connector-stage3`:

```powershell
python -m pytest -q -p no:cacheprovider tests/federation/test_connector_stage3_local_flow.py tests/federation/test_connector_registration_composition.py tests/federation/test_connector_bootstrap_local.py
```

These files contribute 43 passing cases in the combined affected-suite run.
That broader run returned **610 passed, 12 failed**: historical counter-vector
inputs were absent from the sparse checkout. The checked manifest has Git's
skip-worktree flag. A separate temporary materialization of the exact HEAD vector
blobs, using unchanged current tests/source, passed **all 107 vector tests**.
The original missing-input failure is retained; this is not a successful rerun
of the original whole command and the checkout's sparse files were not restored.
Do not add these counts, because the vector run overlaps the broader run.
Ruff and diff whitespace checks passed. Commands, source hashes, materialization
record and review diff are retained under
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-composition`.
The existing python-protocol directory selection collects these federation suites;
no CI workflow/runtime activation or hosted result is claimed.

**Remaining boundaries, not waived by simulation:** the new composition supports
positive genesis and rejects negative/event artifacts; it is not the full typed
normal/emergency/controller revocation provider. Independently applicable negatives
must still be delivered/enforced through the existing typed path. General M1
role/evidence/clock/transport qualification, successor provisioning, the unified
native provider and complete R01-R22 end-to-end acceptance remain open. Local
fixtures and passing component tests do not close those gaps. The development goal
and Stage 3 are therefore still OPEN; no commit, push, VM trial or production
readiness is authorized or claimed by this increment.


#### Normal revocation delivery to the local owner timer - 2026-11-29

`scripts/connector_normal_revocation_local.py` composes the existing normal-v2
package verifier through `inclusion_persistence.Repository.apply` with the existing
`OfflineAuthorityTimer`. The exact target/scope and dependency digest are supplied
fixture bindings. A valid package is retained before its effect is scheduled;
invalid signatures/quorums cannot become bare trusted event objects. Returned
snapshots must retain the existing independently supplied digest discipline.
The bridge returns no positive permission or registration.

The bridge supports only the model's already approved typed `DENY_NEW_USE` and
`TERMINATE_ACTIVE_USE` modes, mapped explicitly from the verified Federation field.
Other modes reject without reinterpretation. Duplicate receipt delivery uses the
original record digest as event identity and cannot restart completion grace.
The timer's revision is captured before storage and cannot be silently replaced
by a newer revision on completion. If scheduling fails after a commit, the
retained negative remains; recovery is required, not a positive fallback.

Ten new local tests cover both effects, exact original effective time, duplicate
receipt handling, insufficient normal quorum, corrupted signature, wrong scope or
target, mismatched validation time, unsupported model mode, cleanup failure with
retained ownership, and revision change during storage. The combined bridge,
normal-v2, inclusion-persistence, timer and model run passed **264 tests**; Ruff
passed. SQLite is used only in fresh test-owned temporary roots. No VM, real
revocation transport, real commissioning or native-provider result is claimed.
The existing python-protocol federation-directory selection includes the new suite.
Evidence and review diff:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-normal-delivery`.

#### R2 proposal: separately selected all-mode inclusion profile - OWNER REVIEW REQUIRED

**PROPOSED, not approved or implemented.** The earlier permission to use simulated
operators does not amend a frozen proof contract. The concrete boundary is:

- [The existing v2 parser](../../scripts/revocation_inclusion_v2.py) accepts only
  record version 2 and normal mode 2, and its verifier requires the normal group.
- [The approved local registry](../protocol/registries/revocation-inclusion-local-v2.json)
  pins the normal-revocation amendment and keeps runtime/live disabled.
- [Area guidance](../agents/AREA_GUIDANCE.md) forbids silently repairing historical
  v1 inclusion by omitting fields or reinterpreting field 39; its cycle-free leaf
  mapping is not approved. The [development profile](../protocol/federation-v0.1-development-profile.md#signer-authority-matrix-and-cose-kid-binding)
  already defines the three authority alternatives, but that alone does not extend
  the normal-only inclusion package to the other two.

**Recommended single decision:** approve a separate local successor profile
`nbsr-federation-revocation-inclusion-dev-v2` with the following bounded contract.
The name is proposed for explicit fixture selection, not a new runtime allocation.

1. Preserve the old registry, vectors, pins and default verifier unchanged. The
   successor keeps record version 2, package version 1, the existing closed package
   fields, size limits, full-canonical-record Merkle leaf, prior-checkpoint field 39
   with null proof-digest slot, detached signed inclusion proof, consistency and
   context-specific witness verification. Select the successor independently;
   never infer authority from the incoming profile string or downgrade on failure.
2. Dispatch only the record's signed mode: controller 1, normal 2, emergency 3.
   Controller uses a new explicit local named policy `target-controller-revocation-v1`,
   one `controller` group, 1/1 eligible `TARGET_CONTROLLER` signer with `REVOCATION`
   purpose, minimum one organization, `TypedRevocationRecord` / `REVOCATION_PUSH`,
   deny-only authority effect. Require the exact independently supplied controller
   identity/operator and target/scope entitlement; one arbitrary valid key is not
   controller authority. Normal retains `normal-revocation-v1`, 3/5 eligible
   independent authorities. Emergency reuses `deny-only-emergency-v1`, 2/5 eligible
   independent authorities and the existing deny-only restrictions. Do not combine
   signatures across alternatives or substitute global-trust governance.
3. Keep emergency nonterminal, `DENY_NEW_USE` only and validity at most 300 seconds;
   reject emergency grant or termination. Do not add new enforcement behavior to
   the Connector model: its bounded dispatcher remains the existing two typed modes.
   Keep governing eligibility, role-purpose, original issuer/target and exact
   record/scope/lineage bindings mandatory before any scheduled effect.
4. Preserve exact record bytes, retained denials, request/event bindings, monotonic
   checkpoints and the existing same-record reuse rule F=C. Retain applicable
   negative effects independently of an incomplete positive currentness view.
   No controller/emergency shortcut may use a fabricated semantic-threshold token
   or bypass signature, coverage, governing obligations or retained-state checks.
5. Reuse the current verifier/store/timer primitives behind explicit successor
   selection. Add valid controller, normal and emergency fixtures plus wrong-role,
   mixed-mode, insufficient-quorum, wrong-target, emergency-escalation, replay,
   rollback and delayed-dispatch cases. Test both profiles to prove old behavior
   unchanged. Use public deterministic fixture keys, simulated custody/clock and
   no runtime/live flags, VM execution, commit or push.

This approval would authorize the local successor implementation and tests only.
It would not close Stage 3, approve a general M1 verifier/native provider, change
real B2B commissioning, or alter the external-partner pilot. Those integration
and acceptance obligations remain visible. No successor registry or historical
protocol file has been modified in this increment.


#### R2 approval and local implementation evidence - 2026-11-29

**APPROVED:** the user answered "Po loqkan e aprovoj" to the concrete R2 proposal
above. This approves its five numbered points for local successor implementation
and tests; the historical proposal's pending label is superseded by this record.
It grants no runtime activation, VM trial, commit/push, production commissioning or
change to the external-partner pilot.

**IMPLEMENTED:** the new immutable-version registry is
[revocation-inclusion-all-modes-local-v1.json](../protocol/registries/revocation-inclusion-all-modes-local-v1.json),
selecting `nbsr-federation-revocation-inclusion-dev-v2`. The new
[verifier/fixture producer](../../scripts/revocation_inclusion_all_modes.py) reuses
the parent's common signature/inclusion/consistency/witness/replay engine. The
parent's normal-only authority checks and default entry point remain selected by
default; common checks were factored for reuse, not replaced with a second verifier.
Original registry bytes, parent pins and historical retained vectors are unchanged.

The successor dispatches exactly the signed authority alternative: controller 1/1
with independently supplied exact identity/operator/kid/target/scope; normal 3/5;
emergency 2/5 with nonterminal deny-only validity at most 300 seconds. It rejects
mixed alternatives, unknown modes, wrong-purpose signers, missing obligations and
unqualified common-control rosters. No global-trust policy substitutes for revocation.
The original v2 record bytes are the signed/logged identity; field 39 keeps its
prior-anchor role and full-record inclusion remains detached and authenticated.

The existing persistence coordinator now accepts explicit profile selection while
keeping its original default and encoded historical snapshot behavior. R2 uses a
distinct state type and profile-bound snapshots; default decoding cannot silently
import them. Existing negative retention, event binding, checkpoint monotonicity,
F=C reuse and uncertain-commit latching remain enforced. The existing owner-timer
bridge adds `deliver_r2` with explicit selection and no new lifecycle implementation.
Only its already approved typed DENY_NEW_USE and TERMINATE_ACTIVE_USE modes are
dispatched; emergency cannot acquire termination through that shared path.

**VERIFIED locally:** 231 tests passed across the R2 suite (68 cases), old v2,
persistence, normal delivery, threshold-container and witness neighbors. Ruff and
diff checks passed. The R2 CLI verifies five retained public packages under
`vectors/revocation-inclusion-all-modes-local-v1/packages.json`: controller and
normal deny/terminate, plus emergency deny. Tests include both witness policies,
wrong controller assignment, insufficient quorum, correctly signed emergency grant,
forbidden terminal/termination/lifetime expansion, corrupted signatures, wrong
purpose, mixed-mode substitution, profile/state confusion, rollback, replay,
SQLite reopen, uncertain writes, delayed dispatch and idempotent grace preservation.
The python-protocol profile selects both old and new vector checks and collects
the new federation suite; this is not a hosted CI result.

Retained failed attempts: the initial new suite had three test-fixture deepcopy
errors for non-pickleable public-key objects (fixed by copying only the mutated
validation dictionary). A broader run then had 267 passes and one missing-input
failure because the historical normal-vector file is excluded from the sparse
checkout; the old v2 CLI also reported its excluded package file missing. Both
files had skip-worktree flags. Exact HEAD blobs were materialized outside the
checkout, with only test resource paths redirected: all 39 normal-conformance
tests and all six historical v2 package checks passed. No excluded checkout file
was restored or test expectation weakened. Counts overlap earlier runs and must
not be summed indiscriminately.

Evidence, source/artifact hashes, temporary-materialization record and review diff:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-r2-all-modes`.
Reproduce R2 from
`C:/Users/bajra/Documents/Codex/2026-11-28/nbsr-connector-stage3`:

```powershell
python -m pytest -q -p no:cacheprovider tests/federation/test_revocation_inclusion_all_modes.py
python -m scripts.revocation_inclusion_all_modes --profile nbsr-federation-revocation-inclusion-dev-v2 --check
```

**Still open:** general M1 package/role/clock/transport qualification and the
unified native provider/end-to-end Stage 3 acceptance. This R2 implementation
removes the normal-only inclusion-contract barrier for local fixtures; it does
not establish commissioned sources, real timers, network delivery or production
readiness. The broader development goal and real-authority Stage 3 remain open.


### Local M1 package-binding validation (2026-11-29)

Implemented in `scripts/connector_bootstrap_local.py` under the existing R1.3
contract. Import checks canonical role entries, source-role digests and purpose
separation, source floor coverage/epochs, artifact envelope ordering, publisher
and status role bindings, the R1.5 clock map/initial-time role, and explicit HTTPS
transport bindings before external callbacks or any namespace/database write.
The lifecycle suite reuses `commissioned_package()` from the existing signed
Stage 3 flow instead of accepting an empty package as its positive fixture.

Focused verification: 159 tests passed across bootstrap, signed Stage 3 flow,
registration composition, paired currentness and source authority. Ruff passed
after fixing two import/name findings. No Rust sources or native readiness
flags changed. No VM/network trial, commit or push occurred.

This is structural validation, not completion of general M1: independent role
authorization, source-contract provenance, reference-content verification,
qualification evidence and the transitive dependency/cycle check remain the
mandatory semantic verifier's responsibility. The integrated positive still
uses pinned test commissioning and existing signed genesis verification.
Native positive-provider integration and separately authorized VM acceptance
remain outstanding; Stage 3 stays open.


### Local M1 genesis evidence binding (2026-11-29)

`verify_bootstrap_genesis` in `scripts/connector_registration_composition.py`
now joins the imported package to the existing signed KAR/ownership/delegation
verifier. It requires exact original artifact bytes/Refs, registration Scope,
package-derived context, six commissioned source identities/epochs/log roots,
cut/acceptance keys and validity, and the supplied publisher/status binding.
The signed-flow test invokes this bridge before namespace reservation. The
currentness and bootstrap paths share the existing genesis artifact mapping;
no second cryptographic verifier or coordinator was introduced.

The bounded genesis path rejects extra/negative/pending evidence rather than
ignoring it. This is not a change to R1's general retained-denial contract: that
general importer remains outstanding. Independent role authorization, source
contract provenance, reference-content checks, oscillator qualification and
transitive dependency verification remain separate incomplete M1 obligations.

Verification: 239 tests PASS across signed Stage 3 flow, bootstrap, registration
composition, signed authority, paired currentness and source authority; Ruff and
`git diff --check` PASS (existing CRLF warnings). Fourteen new negative cases
include source-role substitution, corrupt/mismatched artifacts, status key
substitution, negative/pending seeds, context mismatch, and genuinely signed but
ineligible genesis records. Existing allow/restart/rollback/cleanup cases pass.
One focused diff review found no further concrete defect in this bounded bridge.

Evidence and incremental diff: external local directory
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-m1-genesis/`.
Native positive-provider integration remains open. No VM trial, commit or push;
no Lab 8765 or benchmark 20k changes. Stage 3 is not declared closed.


### Signed commissioning for the local development role simulation (2026-11-29)

The existing bootstrap module now provides `verify_test_commissioning` only under
explicit `connector-commissioning-local-test-v1` selection. It uses existing COSE
verification with an independently supplied commissioner key. The signed approval
binds every package field except field 15 (its own digest); the separately signed
delivery binds the completed package digest and approval digest. Both signatures
must verify before import can reserve a namespace. This is a local test-channel
encoding, not a new Core/Federation allocation or deployment approval.

The existing signed-flow fixture now retains actual bytes for the three logical
references, each source contract, role eligibility, time-source identity and
oscillator qualification claim. The verifier resolves every digest and checks its
closed fixture payload against the signed package. Role eligibility binds exact
role fields and assigned source/domain/epoch/scope; time qualification binds the
approved numeric policy. Unknown or unused evidence rejects. Closed evidence
leaves reference no completed-package/context digest and perform no external fetch.
This supplies an acyclic development fixture graph, not an arbitrary deployment
evidence resolver. Qualification claims and independent roles remain simulated.

The same bootstrap -> signed currentness -> WAL publication/anchor -> registration
flow now invokes this verifier and the existing genesis bridge. No duplicate
signature verifier, coordinator, database adapter or VM launcher was added.
Seventeen new negative cases and one positive case cover signature/key/channel,
missing/corrupt/extra references and evidence, and signed but internally inconsistent
role/source/clock approvals. All rejection cases leave bootstrap storage empty
and never invoke namespace reservation. Existing restart/rollback/cleanup checks
continue to pass with the expanded commissioning package.

Validation: 445 tests PASS across commissioning/signed flow, bootstrap, genesis
composition, signed authority, currentness/source/status, publication/anchor, R2
all-modes and normal delivery; Ruff PASS. One scoped review retained the explicit
fixture boundary. Evidence and incremental diff:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-commissioning-fixture/`.

VM gate remains CLOSED: the native provider currently verifies the historical
normal negative path and keeps `registration_ready()` false. Native positive
governance/currentness/bootstrap/persistence composition and native R2 integration
are not established by these Python tests. No VM connection or trial was made,
no commit/push, and no Lab 8765 or benchmark 20k changes. Stage 3 stays open.


### Native signed-time measurement retention (2026-11-29)

The existing `connector_initial_time.rs` test-only verifier now exposes
`accept_measurement`, returning an opaque `VerifiedInitialTime` only after the
existing exact COSE, challenge, CID, role-validity and interval checks succeed.
The original one-shot API delegates to this same path. The retained object owns
the original observation, immutable drift policy and role-validity bounds; repeated
reads cannot manufacture a new measurement age. A stale reading, subsecond
monotonic rollback or expired role latches the object off permanently.

Three new native regressions exercise age retention, rollback and role expiry,
alongside the existing signature/binding/interval cases. Fifteen Rust tests pass
in the existing offline image with one build job, network disabled, 2 GiB memory
and the existing 120-second cleanup-inclusive supervisor. The initial run took
74.58 seconds and confirmed cleanup; a separate artifact-retention build records
the executable and hash. The CI-selection regression passes; rustfmt and diff
checks pass. Source snapshot hashes, commands, retained build result, binary hashes
and incremental diff are recorded under
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-time-retention/`.

This closes measurement retention within the native initial-time component only.
It does not authenticate deployment commissioning/NTS, supply runtime entropy,
or integrate the token into a provider-wide lifecycle. Native positive provider
and R2 integration remain outstanding, and `registration_ready()` remains false.
No VM execution, commit or push occurred; Stage 3 remains open.


### Native provider binding to signed initial time (2026-11-29)

The existing test-only `LocalAuthorityProvider` now accepts an explicit one-time
initial-time role binding and owns the opaque signed measurement. Installation
compares the complete supplied role: CID, Scope digest, kid, public key, validity
and drift policy. Neither a response nor a replacement measurement chooses this
role. The existing proof and enforcement engines are reused behind signed-clock
entrypoints which sample time both before verification and before application.
Caller-supplied-clock entrypoints reject once signed-clock mode is selected.

Provider-level UTC/monotonic floors and the failure latch survive measurement
replacement. The focused review identified one extra case: an already stale
measurement could otherwise be replaced without observing its confidence gap.
Installation now samples the retained measurement at the replacement instant
first. A regression covers that gap alongside replacement during valid confidence.
Other new tests cover seven role-field substitutions, expiry between verification
and application, subsecond rollback across replacements, legacy API bypass, and
missing role/measurement. Rejection preserves the existing owner; this bridge
does not invent a new admission or cleanup policy.

The final native authority target passes 49 tests (the first 47-test build remains
retained separately). Source snapshots, bounded build results, executable hashes
and the incremental diff are retained in
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-clock-provider/`.
The companion initial-time target and CI-selection regression are recorded in
that directory's final verification manifest. Formatting checks used
`rustfmt --config skip_children=true` on the changed files because a historical
KAR test module is sparse; the build snapshot materializes the exact Git blob
without restoring files over the checkout.

All builds use the existing offline image, one job, 2 GiB memory, no network, and
the existing 120-second cleanup-inclusive supervisor. The historical 41-test VM
runner profile is unchanged and does not establish coverage of these new tests.
M1 role provenance remains supplied; R2 and positive native registration remain
open. `registration_ready()` remains false. No VM trial, commit or push occurred.


### Stage 3 combined local audit and native implementation gate (2026-11-29)

This is a current coverage audit, not Stage 3 closure or production readiness.
The original 610 PASS / 12 FAIL invocation was recovered from the thread's
retained tool call `call_c5a3498629824809b30fcf21b5d930f4`. Its exact fourteen
pytest paths are retained in `suite.json` under the evidence directory below.
The same full selection now passes 700 tests, zero failures and zero skips.
The count increased because the selected files acquired additional tests; the
selection was not reduced or replaced with the historical 107-case subset.

All materialized tracked files and current nonignored untracked Stage 3 files
were copied from the existing worktree into an isolated source snapshot. All
20 files in `vectors/connector-registration-v1-counter/` were materialized from
exact HEAD Git blobs; original byte hashes are retained. Existing vector bytes
must match before copying. No generator, skip or expectation change was used.
The original worktree's sparse flags and files remain untouched.

A native genesis check initially could not compile because its historical KAR
module includes the sparse schema fixture `vectors/federation-v0.1-schema-proposal/
literal-fixtures.json`. The exact Git blob was added only to the snapshot; the
rerun passes 27 tests. No source fix was justified. The native signer inventory
already checks exact signer membership in `tests/support/connector_request_evidence.rs`;
older prose describing that as missing is historical and must not motivate a
second implementation. The checked result still is not a registration permit.

The runner's local suite initially reported three errors in the source-only copy:
it needs Git history for its pinned `38f485cf` inputs. The unchanged runner files
were hash/byte-compared and tested in the original worktree instead. This is a
local-only unittest suite, not `--run-vm`; both outcomes are retained. The full
fourteen-file Python suite is rerun in the materialized snapshot after resolving
these environment failures. See the final manifest for the final observed counts.

#### Current R01-R22 mapping

PASS below means the named local component/fixture obligation has passing evidence,
not that the entire row has passed through a native deployed registration path.

| Gate | Passing local evidence / reused implementation | Remaining native or deployment boundary |
| --- | --- | --- |
| R01 | `test_connector_stage3_local_flow.py`, `test_connector_registration_composition.py`: signed six-source genesis, publication, final coordinator recheck | Native complete verified view -> final registration result is absent; `registration_ready()` stays false |
| R02 | currentness/source/composition tests reject missing/wrong source and omitted negative input | Native composed positive and independently delivered negative effects are not joined |
| R03 | source-authority tests authenticate empty intervals and reject missing/invalid claims | Commissioned real empty-interval source and native consumer |
| R04 | source/anchor/publication tests preserve tuples/floors and reject forks/rollback | Unified native durable source-floor ownership |
| R05 | source tests reject incompatible signed dependency revisions | Native multi-domain view verifier |
| R06 | R2 all-modes suite checks controller, normal and emergency thresholds, purpose and effects | Native provider currently supports the historical normal negative path only |
| R07 | status/currentness/publication/timer tests retain and dispatch future withdrawals | Native scheduler plus final positive-view recheck |
| R08 | pair/anchor/receipt tests reject request/context/grant/namespace swaps | Native owner-bound transport-to-publication composition |
| R09 | bootstrap/signed-flow tests check independent test commissioner, reference bytes, wrong channel and lost state | General commissioning provenance remains outside the closed named fixture profile |
| R10 | anchor/publication tests exercise CAS, exact retry/conflict and reconciliation | Authenticated native anchor transport and real independent custody |
| R11 | publication tests retain four abrupt process-exit boundaries and recovery-only results | Native durable owner/provider startup and separately measured VM durability |
| R12 | publication/signed-flow tests reject restored local slots with a newer separate anchor | Independent real rollback domain; native storage adapter |
| R13 | publication/timer/coordinator tests reject stale positive completion and retain cleanup ownership | One native path must compose timed negatives, storage completion and owner transitions |
| R14 | native clock/initial-time interval boundary tests | Qualified deployment measurements; native full provider composition |
| R15 | native retained measurement and signed-clock provider tests prevent age reset, rollback and confidence-gap replacement | Runtime resume/monitor integration and independent source qualification |
| R16 | SQLite/publication/cleanup tests cover serialization, write failure, capacity and stale cleanup tickets | Real native disk-full and complete native cleanup integration; injected write errors are not full disk evidence |
| R17 | bootstrap tests reject context-bound status seeds; closed signed commissioning uses context-independent evidence leaves | General acyclic deployment evidence resolver / successor provisioning |
| R18 | native clock tests cover slow oscillator and invalid rho | Real oscillator qualification remains simulated |
| R19 | retained status tests preserve earlier authenticated withdrawal bytes and effects | Native governing/recovery composition |
| R20 | source and bootstrap semantic tests reject same-scope cross-source role substitution | Actual independently commissioned roles; native source verifier |
| R21 | publication tests retain immutable pending snapshot and deferred negative effects | Native durable successor plus final publication/admission gate |
| R22 | paired-currentness tests preserve State across retained heads and reject path/version swaps | Native paired-wrapper verifier and transport integration |

#### Concrete remaining implementation and dependency decision

Do not replace `SyntheticAuthority` with a genesis-only success or construct the
existing public test `Decision` from a callback verdict. The native request/evidence
checker and signer inventory already exist and should be reused. Its private
signature checks plus evidence-expiry upper bound do not establish complete
currentness, durable publication or all-mode governance. The existing native
normal-negative verifier/cleanup path must remain active while extending R2.

M3's SQLite WAL/FULL choice is already approved; this audit does not reopen it.
Its implemented storage/journal is Python (`local_history_sqlite.py` and
`connector_publication_local.py`). The Rust Cargo manifest/lock contain no SQLite
adapter dependency. Read-only inspection found no rusqlite/libsqlite3-sys/sqlx
source or crate archive in the existing host cache or the verified offline build
image's Cargo registry. A log confirms that registry directories exist; an absent
path was not treated as evidence of an empty cache.

Proposed next step, pending dependency-provisioning authorization: add a pinned
Rust SQLite adapter dependency for the native gateway, preserving the existing
WAL/FULL and watermark/PENDING/anchor/finalization contract and reusing its test
vectors. Recommend `rusqlite` with a pinned bundled SQLite build for reproducible
Windows/Linux tests. Resolve/review the exact version, transitive lock changes and
resource impact before building; no version is asserted selected here. Do not
invent an unsafe FFI adapter, substitute in-memory storage, or create an unreviewed
Python sidecar trust boundary to bypass the missing dependency. No Cargo manifest,
lockfile, dependency cache or network setting has been changed by this audit.

`AGENTS.md` states: "Reuse cached dependencies; an offline cache miss is not
permission to download." Permission to obtain/pin the native dependency is needed;
no credentials, real customer/operator assignment or VM access is requested.
This prerequisite alone will not finish the native provider: native paired/source
verification, R2 composition, durable publication and the sealed final authority
result still need implementation and tests before VM eligibility.

#### VM plan: blocked, not executed

Reuse `interop/nbsr-go-peer/connector/vm_pair.py` and its existing workers and
receipt/cleanup checks. Preserve the historical positive and 41-test authority
profiles. Add a separately identified Stage 3 profile only after native integration
is complete; do not merely relabel their existing evidence or lower expected tests.

Before requesting VM execution, finish the native gates above, rerun the full
materialized suite and affected native targets, then retain exact source+dirty
patch hashes, build-input hashes, Linux binary hashes and a locally validated
new-profile manifest. This source snapshot is not a deployment authorization.

After separate authorization, read-only host identity/resource verification comes
first. Run one bounded owned trial at a time using the existing supervisor and
runner. Exercise positive registration/renewal/application observation, valid
controller and normal denial/termination, emergency deny-only, invalid thresholds,
clock loss and recovery-only startup, stale backup versus independent test anchor,
negative arrival during pending publication, and cleanup failure/retry. Keep
simulated source/commissioner/clock/anchor roles explicitly named. Bind observations
to the exact scenario/attempt and keep trace IDs local to each trust boundary.

PASS requires expected service result (including zero service delivery for denied
new use), correct owner/authority transition, no stale positive commit, retained
negative/floors after restart, and final cleanup receipts from both hosts. Wrong
service outcome, accepted invalid authority/backup/time, leaked credential/private
destination, lost ownership, timeout, or missing cleanup receipt is FAIL or
UNCONFIRMED, never PASS. Check owned child process exit/reaping, worker sockets,
exact temporary paths, pending cleanup ticket/connection/owner counters and final
runner receipts against preflight inventory. Never kill unrelated processes or
clean benchmark resources. Cleanup injection must retain ownership until the
matching successful retry; both failed and final observations stay in evidence.

The VM trial is blocked by unfinished native integration and its artifact/profile
validation, as well as separate execution approval. No SSH, VM/SPHERE, deploy,
commit/push, Lab 8765 or benchmark 20k action occurred. Even all local checks plus a
future named-role VM pass would not prove real authority or B2B production readiness.

Evidence directory:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-full-acceptance/`.
`run-full-suite.py` verifies recorded vector hashes and executes the exact full
selection in `checkout/`; it does not generate vectors or contact any VM.

#### Native dependency authorization and SQLite prerequisite (2026-11-29)

The user explicitly approved native dependency preparation and the necessary local
downloads: "Po, përgatite varësinë native". This supersedes the dependency permission
block above only; it grants no VM, publication or runtime activation authority.

Selected [rusqlite 0.43.0](https://docs.rs/crate/rusqlite/0.43.0), exactly pinned,
optional, default features disabled, with bundled SQLite. `Cargo.lock` adds eight
packages and changes only the root package's dependency list among existing
packages; no pre-existing version/checksum was replaced or removed. The retained
`dependency-review.json` and `provisioned-cache-hashes.json` record the lock delta
and provisioned archives/index bytes. No old source-authority registry was changed.

`src/connector_storage.rs` is a test-only native adapter for the existing Python
`values_store` schema and primary/watermark slots. It requires WAL/FULL, rejects
implicit creation or mode migration when reopening, serializes with BEGIN
IMMEDIATE, rolls back known operation failures, and latches access after uncertain
COMMIT or unwind. Paths remain caller-owned fixture paths; opening another handle
is not an authenticated recovery operation. No anchor, sealed publication receipt,
positive registration or permission to clear an authority latch follows from this
storage primitive. Schema-name tests are not cross-language process interoperability.

Validation: `native-storage-retry.log/.json` records **6 PASS, 0 FAIL, 0 ignored**,
36.77 seconds including confirmed container cleanup. A bounded initial compile
expired at 80 seconds (exit 124); its partial task-owned cache was reused for the
successful attempt. The earlier CRLF shell-helper failure is retained separately.
All builds used the cached image with network disabled; downloads occurred only
during the explicitly authorized dependency preparation. Binary SHA-256:
`a08785afb7e26e83140b0cfae7208be9294900a78feb5e97c07380213ac019d0`.

This narrows the R12 storage-adapter gap, not the remaining native publication,
independent anchor, currentness verifier, R2 composition or final authority-result
gaps. Windows compilation and hosted CI are unverified. The VM gate and Stage 3
remain open. Commands, source hashes and the final full-suite rerun are retained
in the same combined-local-audit evidence directory.

#### Native currentness, publication/anchor and R2 composition (2026-11-29)

This local implementation supersedes the preceding statements that these native
components are absent. It does not supersede the approved R1/R2 contracts, the
remaining complete-provider gate or the separate VM authorization requirement.

- `crates/nbsr-transport/src/connector_source.rs` ports the existing signed cut,
  retained-head, Merkle consistency and exact assigned-domain/dependency checks.
  It reuses the native canonical codec and exact COSE signature primitive.
- `connector_currentness.rs` authenticates the paired publisher/status response,
  request/challenge/grant/state/proof binding, source coverage, retained signed
  withdrawals, freshness and same-cut/same-state rule. Its opaque result is wire
  evidence, not original governing authorization or a registration decision.
- `connector_anchor.rs` implements the existing R1.4 SQLite ledger CAS and
  duplicate/conflict semantics plus single-use signed receipt verification with
  deadline, monotonic attempt time and retained floor checks.
- `connector_publication.rs` reuses the approved snapshot/journal representation
  and existing native SQLite adapter: immutable PENDING, deferred original
  negatives, signed anchor reconciliation and durable finalization. Finalization
  returns `FinalizedRequiresFreshAuthority`; it never returns READY.
- `connector_authority.rs` extends the existing negative verifier through explicit
  R2 controller/normal/emergency selection. Exact selected policy, issuer, roster,
  scope, target, threshold and emergency restrictions are checked before reusing
  the existing owner/event/cleanup implementation. Legacy selection is separate.

The composition test uses an epoch-aligned version of the existing public
deterministic paired fixture, so currentness and R2 use the same logical UTC
interval. It persists an authenticated R2 package while an immutable snapshot is
pending, applies the verified event through the existing owner path, and proves
that a positive retry fails while the pending bytes remain unchanged. Controller
and normal termination retain the exact cleanup ticket until successful completion;
emergency denies new use while retaining the owner. Initial-time loss before
negative commit also rejects without losing ownership. The owner setup, source
commissioning, clock/anchor custody and snapshot semantic binding remain named
fixtures. No client/service traffic or real operator deployment was tested.

Positive composition separately verifies paired currentness, persists PENDING,
advances a separate local SQLite anchor, verifies its signed response and finalizes
without granting authority. Restart, stale restored predecessor, conflicting
transaction, expired/altered receipt and deferred-negative rejection are covered.
Existing retained publisher status in the watermark slot is **rejected**, not
ignored: native status-history storage/scheduling is not yet joined. The Python
status journal remains unchanged. Native source acceptance receipts and complete
genesis/currentness/governance-to-registration result composition remain open.
The existing native revocation log-proof horizon is still 0->1 or 1->2 leaves;
this change does not claim arbitrary log history support.

Focused review retained all legacy tests and found two concrete boundary checks
to make explicit: selected issuer class/operator validation for R2 and the total
64-KiB retained-status-artifact budget. Regression coverage includes issuer drift,
future signed withdrawal expiry/omission, wrong policy/mode/controller mapping,
below-threshold signatures and forbidden emergency termination/lifetime.

Observed validation after the final source change:

| Check | Result | Evidence log |
| --- | --- | --- |
| Native authority target, storage feature | 55 PASS / 0 FAIL / 0 ignored | `native-reviewed-after.log` |
| Native storage/currentness/publication target | 18 PASS / 0 FAIL / 0 ignored | same log |
| Independent fixture, R2/delivery and CI-selection neighbors | 82 PASS | `native-integration-python-neighbors.log` |
| Exact original fourteen-file full suite | 700 PASS / 0 FAIL / 0 skipped | `full-suite-native-integration.log` |

The full-suite helper checked the twenty original Git counter-vector hashes.
Compilation attempts with a missing integer annotation/helper imports were retained
alongside successful reruns; no test expectation or contract was weakened. The
final native run completed in 30.27 seconds with confirmed owned-container removal.
Native binary SHA-256:

- authority: `d4517bb0d8340951c30e2f6feb61478c9fd7e0cf98bf6a5a847ec84f8c128bfa`
- storage: `61ac77f3d18c1fce78333a61a41a74c75ef7267ddd0ea5f783ed79f69d83f585`

Logs remain under
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-full-acceptance/`;
final binaries are in its `binaries/native-reviewed-final/` subdirectory. The
turn-specific diff, source/fixture hashes and reproduction helper are under
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-integration/`. Earlier
shared `binaries/connector_storage-*` outputs were replaced by subsequent builds;
use the per-run final directory and exact hash, not that mutable earlier path.

VM eligibility remains blocked by complete native bootstrap/governing acceptance,
status-journal/scheduler integration, the sealed final registration result and a
matching validated runner profile. The preceding VM plan/PASS/FAIL/cleanup criteria
still apply after those gates and separate authorization. No VM/SSH/SPHERE, deploy,
commit/push, Lab 8765 or benchmark 20k action occurred. Stage 3 remains open and no
B2B production-readiness claim follows from these local fixture results.

#### Focused native integration review: journal readability (2026-11-29)

One concrete important defect was confirmed in the local publication journal.
The native CBOR encoder does not enforce the decoder's array/byte-string bounds.
Appending a 65th deferred event, wrapping an otherwise valid 18-KiB event, or
commissioning an otherwise valid 20-KiB seed could therefore commit a journal
that its own next read/restart rejected. The total 64-KiB check alone was insufficient.

The four journal write paths now share a small save check that decodes the exact
encoded state before replacing SQLite's primary slot. Unsupported capacity fails
before commit; no bounds are increased, history is not evicted, and retained state
is preserved. Three focused regressions failed before the fix and passed afterward;
they also check unchanged bytes, readable state after reopen, and pristine storage
following rejected commissioning. One scoped re-review confirmed all four writes
use this check. No other concrete defect was established in the integration diff.

Fresh local checks: focused publication selection **4 PASS** (before: 1 PASS / 3 FAIL),
then complete affected native targets **55 authority PASS + 21 storage PASS**, with
zero failures/ignored tests and confirmed owned-container cleanup. Rust formatting
and `git diff --check` passed. The unchanged Python suite's earlier 700 PASS is
historical evidence and was not rerun for this Rust-only fix.

Review-only and consolidated diffs, source/binary hashes and RED/GREEN/full logs:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-review/`.
Earlier integration snapshots/logs/binaries are preserved. No commit/push, VM/SSH,
Lab 8765 or benchmark work occurred. VM eligibility remains unchanged: native
bootstrap/governing acceptance, retained-status journal/scheduler, the sealed
positive registration result and the matching validated runner profile are still
open. Stage 3 is not closed and the full VM trial is not ready to start.


#### Native first-generation provider and VM conformance preparation (2026-11-29)

This entry supersedes the preceding *absence* claims for the native bootstrap,
status journal/scheduler and final registration adapter. Historical results and
remaining runtime/production limits above are retained. Stage 3 remains OPEN.

The closed `connector-commissioning-local-test-v1` path now composes the existing
signed approval/delivery fixture, original governing KAR/NOR/direct delegation,
six authenticated source cuts, paired currentness, signed initial time, SQLite
publication and separately stored anchor with the existing development Gateway's
REQUEST/PROOF owner transition. It does not export a production provider. Original
CRP-1 dependency pairs are preserved; the explicit registered-R2 constructor binds
that inventory and its hash instead of substituting the historical negative
harness's map inventory. Controller, normal and emergency KAR-targeted effects
then use the existing verified owner/event/cleanup path.

Native retained status now preserves signed history, future effective boundaries,
withdrawals past delivery expiry, same-revision conflict evidence and failure
latches. Both SQLite slots commit atomically; timed negatives and final owner
checks retain quota until confirmed cleanup. Native source acceptance receipts
reuse the existing signature and Merkle path verifier. Bootstrap import retains
VALIDATED_PENDING and its external namespace reservation on uncertain completion;
a missing local database cannot silently reinitialize the reserved namespace.

Focused review corrected trust substitution across sealed bootstrap/candidate
calls: all supplied source/status configuration and each used signer's complete
identity are pinned, excluding only advancing observation time. The regression
first proves the altered still-valid signer/status metadata would independently
verify, then proves the commissioned provider rejects it. Source-domain/epoch
joins are explicit. The publisher-status namespace is **not** the C6 source domain
(R1 seed definition above); a mistaken equality check failed three tests and was
removed, without changing the contract or fixtures. Journal reads enforce the
combined slot budget, and bootstrap checks encoded-record readability before
reserving its external namespace. Sequential VM workers invalidate the previous
completion marker before launch so an earlier exit cannot certify later cleanup.

Local acceptance and retained evidence:

| Check | Result | Log under evidence directory below |
| --- | --- | --- |
| Exact original fourteen-file Python suite, twenty original Git vector hashes checked | 700 PASS / 0 FAIL / 0 skipped | `full-suite-after.log` |
| Native storage/bootstrap/provider target, unfiltered | 78 PASS / 0 FAIL / 0 ignored | `native-final-corrected.log` |
| Native authority/R2 target, unfiltered | 55 PASS / 0 FAIL / 0 ignored | same log |
| Native control, genesis, initial-time, KAR, registration/cleanup, signature neighbors | 88 PASS / 0 FAIL / 0 ignored | `native-neighbors-final.log` |
| Independent Python fixture/R2/delivery neighbors | 82 PASS | `python-fixtures.log` |
| Changed composition and native fixture parity | 17 PASS | `python-composition-after.log` |
| Local runner contracts, including stale worker receipt regression | 26 PASS | `runner-final.log` |
| Packaged final binaries, exact inventory and cleanup, local container only | 78 + 55 PASS | `vm-binaries-final.json`, `vm-artifacts-final/*.local.log` |

Counts overlap across targets; do not sum them as distinct requirements. The first
full Python rerun retained 698 PASS / 2 FAIL from an undefined fixture-time variable;
the fixture call was corrected and its original rejection expectations retained.
Other retained failed attempts include two fixture-export/binding mistakes, a shell
line-ending failure, an invalid test-target name and Git-dependent runner tests
mistakenly run from the exported snapshot. Runner tests pass from the real Git
worktree. All bounded container attempts have confirmed owned-container cleanup.
No failed log was replaced by a passing run.

R01-R22 evidence delta (the earlier matrix is historical): R01/R02/R05/R08 now
have a sealed *first-generation* native owner path; R06 has all three registered
KAR-targeted modes; R03/R20 have native source/acceptance verification; R07/R13/R19
have retained native history, boundary polling and final owner rechecks; R09/R17
have closed-profile fixture commissioning/import; R04/R10/R11/R12/R21 have native
SQLite publication, fresh signed-anchor reconciliation, restart and stale-restore
rejection; R14/R15/R18 compose retained signed initial-time measurements; R16 adds
native atomic-write failure and cleanup retention; R22 composes authenticated
paired currentness. These are local named-fixture results, not a claim that every
R01-R22 deployment gate has closed. Generic successor/reprovisioning, arbitrary
revocation-log history, other registered target types, private-path/ACL deployment,
real crash/power-loss evidence, source qualification, and a live authority transport
remain separate. This provider deliberately handles a first-generation view;
recovery does not silently treat a stored view as fresh permission.

**Profile prepared at this point (execution recorded below):** `connector-stage3-native-conformance-v1`, selected
by `--stage3-tests`. It runs both complete native test binaries on each VM, with
78 and 55 exact test names, no ignored/filtered tests. It is **not** cross-VM
Connector/Gateway transport or a real authority deployment. Native owner transport,
source roles, logical UTC and separate anchor custody remain named local fixtures.
The historical two-VM positive transport and R1.5 profiles remain separate. Passing
this new profile cannot substitute for a later separately authorized composed
inter-host authority/traffic test or close Stage 3/B2B production readiness.

Evidence and complete diffs:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-completion/`.
Use `vm-artifacts-final/manifest.json`, not the earlier `vm-artifacts/` candidate:
the manifest pins HEAD plus dirty/untracked input hashes and exact binary hashes.
The recorded source commit alone does not identify these uncommitted binaries.
Final Linux x86_64 binary SHA-256:

- `rust-stage3`: `32b8e4fd2d057b89c9f043d32a52790630ece70d8fc92af0333cecdaf94e8b5d`
- `rust-authority`: `abc40ef7e77ba192b056806fb0fbc8cb2aeccae815ee5387687f9f105996ab2e`

Commands from `C:/Users/bajra/Documents/Codex/2026-11-28/nbsr-connector-stage3`:

```powershell
python -B C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-completion/reproduce.py full
python -B C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-completion/reproduce.py native
python -m pytest -q -p no:cacheprovider interop/nbsr-go-peer/connector/test_vm_pair.py
python interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts C:/Users/bajra/Documents/Codex/2026-11-29/connector-native-completion/vm-artifacts-final --stage3-tests
```

**At preparation time, VM execution had not occurred and required separate authorization.**
The subsequent authorized execution is recorded in the next entry; the following
paragraph retains the preparation plan and its original scope.
After approval, first verify host identity, pinned SSH host keys, x86_64 dynamic
loader/libc compatibility (retained `*.ldd`), available resources and exclusive
staging, without interacting with Lab 8765 or benchmark 20k. Then use the existing
runner with the same arguments plus `--run-vm`; retain its result and manifest.
PASS requires both hashes verified on both hosts, every declared test exactly once,
zero failures/ignored/filtered, no timeout, and confirmed cleanup. FAIL includes
missing/duplicate/unexpected output, stale completion evidence, signature/time/
restore-control regression, nonzero exit or uncertain cleanup. Work stops by 95s;
the shared cleanup deadline is 120s. Cleanup requires workers reaped, their current
exit receipts, an empty task-owned fixture directory, staging removed and absence
confirmed on both hosts. Unexpected leftovers remain visible and fail cleanup;
never replace them with zero counts or recursive deletion. No VM/SSH/SPHERE,
commit/push, deploy, Lab 8765 or benchmark work was performed for this entry.


#### Authorized native conformance on both VMs — retained result (2026-11-29)

**VERIFIED: PASS for `connector-stage3-native-conformance-v1`.** The user explicitly
authorized preflight, this native conformance profile on both VMs, evidence retention
and cleanup. This supersedes only the preceding unexecuted-profile status. Stage 3
development completion remains OPEN; B2B production and the external pilot remain
separate. No commit/push, Lab 8765 or benchmark 20k action accompanied the trial.

Source identity: base commit `ffe5cad0d2ef34df77401852c4e6b8c8f5fb47e3` on
`codex/nbsr-v3-wp0-wp1`, **with uncommitted changes**. Exact dirty/untracked build
inputs are pinned in `trial/result.json` under `manifest.source_sha256`; the base
SHA alone does not identify these binaries. The final prepared artifacts were
reused without rebuilding or replacing the verified manifest.

| Retained identity | SHA-256 |
| --- | --- |
| `rust-stage3` | `32b8e4fd2d057b89c9f043d32a52790630ece70d8fc92af0333cecdaf94e8b5d` |
| `rust-authority` | `abc40ef7e77ba192b056806fb0fbc8cb2aeccae815ee5387687f9f105996ab2e` |
| Build manifest (`build-manifest.json`) | `308a4f9385a29ba3dd5a1c9363eecd3cade896c8e6a0e92cdbebdd91cbca401a` |
| Executed `vm_pair.py` | `22184ccb46e3fa26ec94dc4c5736dd820b0215dcf8df095b148bdd08ffee18cb` |

Read-only preflight checked expected hostnames/network identities using strict
existing SSH host-key checks, x86_64, UID 1001, two CPUs, glibc 2.39 against the
binaries' 2.34 requirement, loader/tools and an executable `/tmp` mount. Available
memory was 3,539,072 KiB / 3,538,972 KiB and free disk 27,542,068 KiB / 26,777,296 KiB
(client/server), above the recorded 2-GiB memory / 8-GiB disk gates.

| Host | Complete native Stage 3 target | Complete authority target | Outcome |
| --- | --- | --- | --- |
| client | 78 PASS | 55 PASS | 133 PASS |
| server | 78 PASS | 55 PASS | 133 PASS |

There were 266 test executions across the two hosts, not 266 independent protocol
requirements. The runner required every declared test exactly once and zero failed,
ignored or filtered tests. Both remote artifact hash checks passed. All four SSH
worker exits were zero. Runner elapsed time including cleanup was **103.724272 s**,
within the 120-s cleanup-inclusive limit; it retained the 95-s work deadline.

Cleanup: both current worker completion receipts were checked; task fixture
subdirectories had to be empty before `rmdir`; both staging trees were removed.
A second independent read-only SSH check confirmed absence of
`/tmp/nbsr-connector-38f485cf-ac2ffc16546f` on both hosts and no visible process
executable/cwd link beneath that exact path. Combined with the four successful
worker exits, both runner and independent cleanup results are PASS. This is scoped
process/path evidence, not a privileged whole-host process or network audit.
No unrelated directories/processes were removed. Worktree status remained unchanged
and the final manifest was revalidated after the trial.

Evidence root (local, outside Git):
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-native-vm/`.

- `preflight.json`, `client-preflight.log`, `server-preflight.log`: identity/resource gates.
- `command.json`: exact working directory and executed command.
- `build-manifest.json`, `trial/result.json`: input/binary hashes, exact inventories,
  allowlisted per-target PASS receipts, worker exits, elapsed time and cleanup.
- `trial/redacted.log`, `runner.log`, `runner-exit.json`: retained execution receipts.
- `cleanup-verification.json` and both `*-cleanup-verification.log`: independent checks.
- `summary.json`, `evidence-sha256.json`: result summary and evidence-file integrity pins.

These receipts were checked against their retained hashes during documentation.
No raw worker diagnostics, secret material or new VM execution was needed to record
this result. The exact reproduction command is in `command.json`; replay would be
a new VM run requiring separate authorization and a fresh evidence directory.

#### Remaining development-track VM acceptance — not yet an executable full profile

The approved development track permits named simulated commissioner/source/clock/
anchor roles. A real customer, production credentials or independently commissioned
B2B authority are **not prerequisites for completing that development track**.
They remain prerequisites for the separate real-authority/production claim. This
scope distinction does not waive R01-R22 behavior or silently redefine Stage 3.

Do not repeat the 133-test-per-host profile as a substitute for the missing composed
proof. Reuse the existing Go/Rust two-host runner/transport, native genesis provider,
SQLite journal/status/anchor and R2 verifier. The native profile just executed runs
local conformance independently on each host: its owner transport and authority
inputs are fixtures, and it observes no real inter-host service request.

Before a composed VM trial, local integration must expose the verified provider to
the existing transport/owner path, carry currentness/status/revocation inputs through
that path, observe a test service, and produce exact per-scenario ownership/cleanup
receipts. `connector_genesis_provider.rs` currently limits its view to first-generation
registration; later publication/renewal and recovery must preserve retained floors,
not recreate a fresh genesis view. The registered R2 adapter currently binds KAR
targets and the native revocation proof horizon remains 0->1 or 1->2 leaves. Extend
only behavior required by the approved scope; unsupported inputs must reject and
cannot be counted as successful coverage. Qualify any further exclusions against
R01-R22 explicitly before a closure decision.

The following are acceptance bundles for the existing matrix, **not newly approved
wire allocations or a replacement protocol contract**. They require a locally
verified composed runner, pinned artifacts and separate VM execution approval.

| Remaining VM bundle | Reuse / prerequisite | Required PASS evidence |
| --- | --- | --- |
| 1. Registration and renewal (R01/R02/R05/R08/R22) | Existing two-host Go/Rust control transport and sealed native provider | Valid fixture governance/currentness yields exactly one registered owner; invalid authority rejects admission. Renewal preserves ownership/bounds without reconnecting. TLS/exporter identity binds the signed registration. Private-origin relay belongs to roadmap Stage 5. |
| 2. Delivered revocations and publication races (R06/R07/R13/R19/R21) | Existing R2 verifier, retained status scheduler, journal and exact cleanup tickets, connected to the transport owner | Valid controller/normal/emergency effects follow their exact semantics; insufficient quorum, wrong purpose/target/context rejects. Future-effective withdrawals, lost/delayed delivery and a negative arriving during pending publication cannot produce a stale positive commit. Termination retains ownership until exact cleanup; emergency remains deny-only. |
| 3. Restart, actual process crash and old backup restore (R04/R09/R10/R11/R12/R17/R21) | Existing SQLite slots/import and separate test anchor custody; add supervised process-boundary scenarios rather than only object reopen | Kill/restart the owned test process at declared commit/anchor/ack boundaries; retained bytes reconcile with a fresh authenticated anchor read. Restore an older connector backup while retaining newer anchor state: admission rejects. Missing/corrupt local state cannot rebootstrap a reserved namespace. Retry is idempotent and negative/floor state survives. A process crash is not a VM power-loss proof. |
| 4. Trusted-time and source-loss boundaries (R03/R14/R15/R18/R20/R22) | Existing signed initial-time interval/monotonic checks and source verification; controlled named test inputs | Expiry, backward/invalid monotonic samples, uncertainty/drift limits, source outage/omission/fork and stale checkpoints block new use, including between REQUEST and PROOF. Restoration does not reset age or erase latches/floors. Use injected test clocks; do not change VM clocks or host settings. |
| 5. Storage faults and lifecycle cleanup (R13/R16/R21) | Existing atomic-write/uncertain-commit and cleanup retry tests, connected to real owned processes | Failed/uncertain writes never grant authority or lose ownership. Lost close/ack and failed cleanup retain the exact ticket until confirmed retry. Test actual ENOSPC only in a separately approved bounded task-owned quota/filesystem; injected SQLite errors do not prove disk-full behavior and the VM disk must not be filled. Confirm child reap, task sockets closed, zero remaining owned resources and staging absence. |
| 6. Final evidence/closure review (all R01-R22) | Existing matrix, retained local results and new composed VM evidence | Each applicable requirement maps to an exact scenario, source/dirty-patch and binary hash, observed registration/owner result and cleanup receipt. Keep failed attempts, unsupported scope and fixture provenance visible. No unverified required row, stale positive result or uncertain cleanup can be marked closed. |

**Current gate:** native VM conformance is complete; the composed inter-host
acceptance profile and its local integration are not yet complete. More VM runs of
the same binaries alone cannot close that gap. Once the applicable composed bundles
pass and the existing R01-R22 development matrix is reviewed against evidence, the
development track can be considered for closure. Do not mark the overall real-authority
Stage 3 gate or B2B production readiness closed on fixture results; keep the external
pilot's independent-role requirements unchanged. This documentation step authorizes
no implementation, new VM trial, privileged filesystem setup or power-loss experiment.


#### Composed control trial and recovery work in progress - 2026-11-29

Current authorization covers local and two-VM development tests, scoped repairs,
and signed commit/push to `codex/nbsr-v3-wp0-wp1` after completion. Lab 8765 and
benchmark 20k remain excluded. No commit/push occurred in this increment. Stage 3
remains OPEN; production and externally commissioned authority remain unproven.

Scope correction: the existing
[operator-package roadmap](../superpowers/plans/2026-10-10-single-instance-operator-package.md)
assigns private-origin relay to Stage 5. Stage 3 requires persistent authenticated
registration and two control exchanges without reconnecting. The preceding row is
corrected; this does not waive R01-R22 or establish application readiness.

The opt-in `connector_stage3_live` target reuses existing TLS/framing, the Go
Coordinator, sealed native GenesisAuthority, SQLite/status/anchor and R2 enforcement.
The fixture TLS client key matches the signed KAR identity. Same-owner renewal
preserves the original statement/session/generation; the existing Gateway checks
prior ACCEPT digest and counter. Pending renewal does not replace committed ownership.
The Go gateway-policy pin and commissioned source/clock roles remain named fixtures.

Retained evidence directory:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-composed/`.
The seven local cases passed. `vm-allow-first/` retains a failed VM attempt: the Go
helper used a wildcard bind while the runner required the selected client interface.
Its residual fixture files were inventoried/hashed and removed only after checking
no owned process remained. The VM-specific bind correction has a Go regression;
no result assertion was relaxed.

Successful composed sessions and cleanup receipts are retained in `vm-allow-bound/`,
`vm-proof-clock-loss-bound/`, `vm-renew-clock-loss-bound/`, `vm-bad_exporter-bound/`
and `vm-r2-controller-bound/`, with independent cleanup checks. Normal mode's first
attempt (`vm-r2-normal-bound/`) timed out waiting for client readiness before the
server worker started; both staging directories were removed. Any retry remains a
separate result. Normal/emergency completion and final aggregation are pending here.

These sessions use real inter-host Go/Rust control and TLS exporter verification.
They do not qualify real authority endpoints, establish private-origin relay or
production readiness. Process-boundary recovery, R21 safe-successor publication
and final applicable R01-R22 acceptance remain open. Earlier component-only VM
results are not substitutes for those remaining checks.

#### Final named-fixture development acceptance - 2026-11-29

This entry supersedes the preceding **in-progress development** status only.
**Stage 3 development acceptance: PASS for the explicitly selected first-generation,
KAR-targeted profile with simulated operator roles.** The user authorized completion,
two-VM tests, repairs and signed publication on the development branch. This is not
closure of the real-authority deployment/production gate or the independent external
pilot. B2B is **NOT production-ready**. NBSR's B2B operator assignment is unchanged;
the customer gains no operator role from these tests.

The retained [machine-readable evidence](2026-11-29-connector-stage3-development-evidence.json)
binds base commit `ffe5cad0d2ef34df77401852c4e6b8c8f5fb47e3`, every relevant dirty or
untracked build input, exact binary/test inventories, each VM result and independent
cleanup checks. A base SHA alone does not identify this build. Its source archive is
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-composed/final-native-source.zip`,
SHA-256 `300a621cbc569e68c0c81c149fbda18d24fdd4ee2107552f99e4c1abaa86d8f5`.
The published commit records this implementation; the archive retains exact build
bytes independently of Git checkout line-ending conversion. Manifests retain their
historical pre-commit base and are not rewritten to pretend binaries were rebuilt.

| Binary | SHA-256 |
| --- | --- |
| `rust-stage3` | `fab1e66fcec18427fe2d2bac75b8fe43c40100220e85a29a032fc6723eef5d6a` |
| `rust-authority` | `865eb13ed2ffa2147016f072dc5e4580fe6c7cd5ac35c8f7ffba281424313d1a` |
| `rust-stage3-live` | `e94279e0c804f9f29713f0a1dfe835665597b6361dc2766e620a42c5ff92dee4` |
| `go-connector` | `dc566efa9a930db76233c655c945f2a054905837d4c36d7ec7b2b09eddf33dde` |

The native provider now supports same-owner renewal, fresh-anchor-confirmed retry,
process-boundary recovery and a bounded safe successor after a verified R2 negative.
The latter keeps the in-flight candidate immutable, retains original verified packages,
reconciles a late acknowledgment only for recovery and anchors the next negative view.
It never clears denial or restores eligibility. The new explicitly selected
`connector-commissioning-local-test-v2` fixture authenticates each source's artifact
allowlist inside its signed source-contract leaf. Legacy v1 bytes and default selection
remain unchanged; v1 rejects this extension. This is a test commissioning profile,
not a Core/Federation allocation or deployment authorization.

The same fixture assembly serves native recovery and live control. Four declared
process-exit phases (before PENDING, after PENDING, after anchor advance, after
finalization) reopen only through fresh signed time/anchor checks. A fifth scenario
restores both older logical SQLite slots while retaining the newer separate anchor
and rejects admission. Actual `SQLITE_FULL` is induced with SQLite's page quota on
the task-owned database; both previous durable slots survive. No host disk is filled,
and neither process exit nor logical restore claims physical power-loss durability.

##### Applicable R01-R22 evidence mapping

All rows below are PASS **within the named development fixture scope**. `S` means
the complete `connector_storage` target (82 tests); `A` means the complete
`connector_authority` target (56 tests). Both run unfiltered on each VM. `P` means
the exact original fourteen-file Python suite (700 tests, no skips, twenty original
Git counter-vector files hash-checked). `L` means the selected real Go/Rust control
case across the two VMs. Counts overlap; they are not counts of unique requirements.

| Requirement | Exact retained test/scenario and observation |
| --- | --- |
| R01 | S `native_commissioned_provider_reaches_owner_and_rechecks_interruptions`; L `allow`: one owner, registration and renewal on one TLS/exporter-bound connection |
| R02 | S `native_commissioned_six_source_genesis_rechecks_governing_bytes_and_currentness`; P `test_source_declared_negative_cannot_be_omitted_from_state`: missing/omitted/wrong-scope inputs reject |
| R03 | S `native_source_authenticates_empty_cut_and_rechecks_retained_currentness` and `native_source_rejects_signed_wrong_bindings_empty_log_claims_and_roles`: signed zero-root interval only |
| R04 | S `native_source_consistency_rejects_extra_nodes_and_checks_non_power_of_two`; P `test_append_consistency_and_revision_floor`, `test_cut_time_boundaries_and_same_cut_immutability`: no floor rollback or equivocation acceptance |
| R05 | S `native_source_complete_set_requires_exact_dependency_join`; P `test_join_cannot_combine_different_commissioning_scopes`: individually signed incompatible views reject |
| R06 | A `r2_modes_reuse_existing_owner_denial_and_cleanup_path`, `r2_mode_and_controller_assignment_cannot_be_substituted`, `r2_rejects_selected_issuer_class_and_operator_drift`: insufficient quorum, wrong purpose and forbidden emergency effects reject; independent R2 Python negatives and all three L modes |
| R07 | S `native_status_journal_retains_boundary_markers_across_restart`, `native_currentness_rechecks_retained_signed_withdrawal_boundary`; P `test_authorized_wrapper_cannot_erase_retained_effective_withdrawal`: original effective boundary retained |
| R08 | S `native_anchor_rejects_signed_binding_time_and_signature_failures`, `native_currentness_matches_twenty_existing_python_signed_cases`: challenge/context/namespace/pair substitutions reject |
| R09 | S `native_bootstrap_reuses_signed_python_commissioning_and_independent_pins`, `native_bootstrap_import_preserves_pending_and_external_namespace_reservation`: self-trust/swapped binding/reimport rejects |
| R10 | S `native_anchor_commit_reopen_retry_and_stale_writer`, `commissioned_fixture::process_crash_recovery_rechecks_native_provider`: exact PENDING retry needs fresh authenticated predecessor read; changed candidate cannot replace it |
| R11 | S `commissioned_fixture::process_crash_recovery_rechecks_native_provider`: four owned child exits at declared boundaries, fresh recovery, no restored live owner |
| R12 | Same S test, `restore-old`: both old logical slots restored, separate newer anchor retained, no registration callback/admission |
| R13 | S `commissioned_fixture::pending_r2_negative_requires_anchored_safe_successor`; A `r2_commit_rechecks_signed_time_and_retains_owner_on_failure`; L `proof-clock-loss`, `renew-clock-loss` and three R2 cases |
| R14 | S/A `authority::clock::tests::age_boundary_and_monotonic_rollback`, `outward_rounding_cannot_hide_a_three_second_window`: exact age/rounded-width boundaries |
| R15 | A `signed_clock_replacement_cannot_hide_provider_monotonic_rollback`, `signed_clock_replacement_cannot_hide_unpolled_staleness`; retained local initial-time neighbor target tests single-use challenge, rollback and unchanged-measurement age |
| R16 | S `competing_writer_is_rejected_without_poisoning_retry`, `storage::sqlite_full_preserves_both_durable_slots`, `native_publication_capacity_reject_keeps_readable_retained_negatives`; A exact termination/cleanup tests; L confirms no release before worker/socket receipts |
| R17 | P `test_context_bound_status_seed_and_duplicate_namespace_reject`; S authenticated bootstrap/context derivation and namespace reservation |
| R18 | S/A `authority::clock::tests::slow_clock_uses_rate_error_denominator`, `rejects_invalid_rate_bounds_and_utc`: conservative interval and singular-rate rejection |
| R19 | S `native_status_history_retains_expired_delivery_and_rejects_disappearing_negative`: original retained bytes/effects survive signature-window expiry without accepting unrelated history |
| R20 | S `native_source_acceptance_binds_exact_leaf_role_and_inclusion`; P `test_same_scope_source_b_acceptance_key_cannot_authorize_source_a`: exact source/domain/epoch role pin |
| R21 | S `commissioned_fixture::pending_r2_negative_requires_anchored_safe_successor`: controller/normal/emergency negative during PENDING, unchanged old candidate, late ack recovery-only, omitted denial rejects, exact fresh covered successor anchored, owner remains denied until cleanup |
| R22 | S `native_currentness_matches_twenty_existing_python_signed_cases`; P `test_different_log_predecessors_do_not_change_state_digest`, `test_mixed_or_invalid_signed_wrapper_rejects`: State independent of proof path; wrapper/version swaps reject |

##### Final execution and cleanup

Evidence root: `C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-composed/`.
`final-preflight.json` records host identity, UID, interface, architecture, glibc,
CPU, available memory and disk on both hosts. Final component conformance is
`vm-final-native/`: **82 + 56 PASS on each VM (276 executions)**, no ignored or
filtered cases. It includes real process exits/restore and actual quota-induced
SQLITE_FULL on each host; component execution is not claimed as network delivery.

All seven final cases passed with final binary hashes in `vm-final-<case>/`
(`vm-final-r2-normal-retry/` for normal): `allow`,
`proof-clock-loss`, `renew-clock-loss`, `bad_exporter`, `r2-controller`,
`r2-normal`, `r2-emergency`. These use real inter-host QUIC/TLS/exporter control.
Authority delivery is supplied signed fixture input to the native verifier; the
test does not deploy external source/publisher/anchor services. Local owner and
socket observations are joined by the supervisor, with no exported common trace ID.

Every final run has `result.json`, `redacted.log`, and independent cleanup evidence:
both workers exited, exact owned staging roots are absent, and `/proc` has no
owned executable or working directory under those roots. Live cases additionally
prove both socket releases and zero owned registration state before exact ticket
confirmation. Limits remain 95 seconds of work and 120 seconds including cleanup.
No VM clock, global network, Lab 8765 or benchmark 20k settings/resources changed.

Earlier failures remain retained: wildcard client binding (`vm-allow-first`),
normal-mode client-start timeout (`vm-r2-normal-bound`) and emergency-mode SSH-start
timeout (`vm-r2-emergency-bound`). A final normal-mode staging attempt
(`vm-final-r2-normal`) failed before either worker started, with cleanup confirmed;
the runner retained only the failure class, so the precise transport cause is not
established. Its separately retained retry uses identical artifacts and limits.
The binding fix has a focused Go regression;
startup uses compressed artifact transfer and refuses to launch without its
remaining work budget. No assertion/deadline was weakened. The original failed
cleanup flags are retained; exact residual inventories/corrective cleanup and
later independent absence checks are separate evidence, never substituted zeros.

Local final gates: P **700 PASS**, S/A **82 + 56 PASS**, seven live loopback cases,
**31 runner contracts**, **7 fixture-parity/CI-selection checks**, **78 R2 Python
neighbors**, five independent R2 package checks, Cargo format and scoped Ruff PASS.
The prior unchanged native-neighbor run (88 PASS, including initial-time tests)
remains separately identified in the preceding evidence entry. An initial R2 CLI
invocation omitted its mandatory `--profile` and rejected without running; the
explicit-profile rerun passed. Historical RED/compiler/fixture failures remain in
the evidence root; no original counter vector was regenerated or skipped.

Reproduction from the development worktree (reuse the provisioned environment):

```powershell
Set-Location C:/Users/bajra/Documents/Codex/2026-11-28/nbsr-connector-stage3
$e = 'C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-composed'
python -B "$e/run-full-suite.py"
python -B -m unittest discover -s interop/nbsr-go-peer/connector -p test_vm_pair.py
python -B -m scripts.revocation_inclusion_all_modes --profile nbsr-federation-revocation-inclusion-dev-v2 --check
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts "$e/final-artifacts-native" --stage3-tests
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts "$e/final-artifacts-allow" --composed-case allow
```

The first command deliberately uses the complete isolated checkout with original
Git vectors and this increment's changes. VM commands above validate locally only.
For a separately authorized rerun add `--run-vm --evidence <new-directory>`, selecting
the matching per-case artifacts. After commit the manifest's historical base SHA
will intentionally differ: verify the retained source inventory against the new
checkout, then make a **new** manifest/artifact directory; never rewrite historical
evidence or bypass the provenance check. Build/test shell scripts and bounded
supervisor commands are retained beside the artifacts, with their logs/receipts.

Further deployment work requires real C1-C6 endpoint/role assignments, independently
qualified M1 commissioning, M3 custody and M4 time, separately approved real-authority
execution and evidence/cleanup. These remain UNSELECTED/UNVERIFIED where previously
unfilled. Generic reprovisioning, arbitrary history/target support, physical power-loss
and Stage 4/5 reconnect/application relay are not silently included in this gate.

##### CI follow-up: preserve frozen build authority and historical evidence

Commit `832b4d6d73af30b3f51c0b02b896980b4679f8cf` was SSH-signed, locally verified
and GitHub Verified. Its first hosted [Project checks run](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/46295082783)
exposed three acceptance problems despite the passing local/VM functional tests:

1. The optional SQLite dependency changed the transport manifest/lock, which the
   historical lifecycle authority pins prohibit. The implementation now uses the
   separate `crates/nbsr-connector-stage3` conformance package and lockfile. It moves
   the storage/live entry targets and includes the existing authority target and
   source helpers; it does not fork the verifiers. Transport `Cargo.toml` and
   `Cargo.lock` are restored exactly to their frozen bytes. No registry pin changes.
2. The retained trust-admission fixture includes historical source hashes for two
   helpers intentionally extended by R2. Equating those old hashes with the current
   builder contradicts their snapshot meaning. The check now pins the **entire
   original fixture**, still requires every generated artifact/semantic output to
   match, and permits provenance differences only for those two reviewed helpers
   plus the reproduction checker itself. Historical bytes are not regenerated.
   Regressions reject changed historical pins, changed artifacts and any unreviewed
   source difference. The CLI and test reuse the same verification function.
3. Clippy treats an authority-only decoder and three cross-target event helpers as
   unused in other integration targets. Narrow dead-code annotations document their
   actual conformance consumers; no runtime check or rejection is disabled.

The isolated package is explicitly selected by CI, including format checks,
dependency fetch/cache keys and unchanged-lock checks. The new focused regression
also enforces the original transport build pins. No benchmark source or settings
were changed. A first local baseline/CI check hit omitted sparse-checkout files;
the affected original Git inputs were materialized only in the isolated checkout,
and the same checks passed without changing their expectations. The container has
neither clippy nor rustfmt installed: those attempts are retained as unavailable,
not PASS. Installed host rustfmt checks passed on the complete checkout; hosted
Clippy remains the authoritative follow-up check on the published revision.

Current evidence is the `ci_followup` entry in the existing
[evidence register](2026-11-29-connector-stage3-development-evidence.json). Earlier
binary hashes and VM results above remain historical, not overwritten.
Evidence root:
`C:/Users/bajra/Documents/Codex/2026-11-29/connector-stage3-composed/ci-fix/`.
The new source archive SHA-256 is
`cf8caa2a182cc4a7ed64b87555fa82ea74c3a8b3259beba00d07590dabd5d1b9`, based on
`832b4d6d73af30b3f51c0b02b896980b4679f8cf` plus the exact recorded working inputs.

| New binary | SHA-256 |
| --- | --- |
| `rust-stage3` | `1dd20149ab6db678ed6ccac90198818d50f00a94fd0b1349c247a4983e4f02ae` |
| `rust-authority` | `500058e5bf1678fd1e5b9bd1ebad6d7a6dc93b3df62bbd93db49ec7e1ca5a896` |
| `rust-stage3-live` | `328dfe503369eab3e5c05c899df93b8ec4847e8e196c9bca995d59ba1fc8fec5` |
| `go-connector` (unchanged) | `dc566efa9a930db76233c655c945f2a054905837d4c36d7ec7b2b09eddf33dde` |

Validation after isolation: original fourteen-file suite **700 PASS**, with the
same twenty original counter vectors; **90 focused Python checks**, **31 runner
contracts**, **82 + 56 native tests** and **7 local live cases**. The new binaries
then passed the unfiltered native targets on both VMs (**276 executions**) and all
seven inter-host cases. Every new run retains both cleanup receipts and independent
staging/process-absence checks in `vm-final-<case>/`. The R01-R22 mapping above still
applies to the same shared implementation and now has separate build provenance.
These results close the named development profile only; real commissioning,
production readiness, the external pilot and Stage 4/5 remain separate.

Use the reproduction commands above with `$e` set to this `ci-fix` evidence root;
use `crates/nbsr-connector-stage3/Cargo.toml` for the optional native storage/live
builds. Never pass that feature to the frozen transport package. Keep historical
manifests immutable after commit; new reruns require a new manifest matching the
selected checkout and the same verified build bytes.

The next [hosted run at `dc674df6`](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/46298184279)
exposed two CI wiring omissions: the new test command inherited the transport-only
`benchmark-harness` feature, and the closed repository dependency inventory lacked
the two new package manifests. The corrected command selects only the native
storage feature. The inventory now explicitly pins both reviewed package files;
unknown files and digest changes still reject. Four focused regressions reproduced
the failures before the fixes and passed afterward; the CI/repository-safety
neighbors passed **83/83**, with scoped Ruff and diff checks passing. Logs are
`ci-wiring-red.log`, `ci-wiring-green.log` and `ci-wiring-package.log` under the same
`ci-fix` evidence root. This follow-up changes no compiled Rust/Go source, dependency
bytes or VM artifact, so the preceding final VM evidence remains applicable.

The subsequent run at `cbb0d97a` found the same missing-file setup in the separate
ISP-adapter inventory fixture. Its fixture now copies the two registered Stage 3
files; no assertion or adapter policy changes. The unchanged tests reproduced
**9 FAIL / 3 PASS** before this one-line setup fix and **12 PASS** afterward.
All inventory consumers and CI neighbors then passed **95/95** locally; retained
logs are `inventory-fixture-red.log`, `inventory-fixture-green.log` and
`ci-wiring-all-consumers.log`. Compiled inputs and VM results remain unchanged.

That run also reached Clippy and identified two additional cross-target-only
methods, `from_registered_r2_supplied_test_trust` and `VerifiedInitialTime::interval_for`.
Their bodies and callers are unchanged; function-scoped dead-code annotations now
identify the storage/live and composed-authority consumers, matching the earlier
annotations. Host format checks pass. This lint-only
source delta is covered by the next hosted build/tests; the retained VM binaries
and their exact historical source hashes are not relabelled as a rebuild of this
revision. No runtime branch, verifier rule, manifest or dependency byte changed.


### 2026-12-01 local Stage 4 reconnect follow-up

The local expiry/reconnect increment reuses the Stage 3 native provider and
Go/Rust loopback control harness. The same Connector process and Gateway run two
TLS sessions with distinct exporter contexts; the expired registration cannot
restore eligibility, and a new verified registration is required after exact
cleanup. Authority/time/anchor sources remain explicitly labelled fixtures.
See the [approved plan and execution receipt](../superpowers/plans/2026-12-01-connector-stage4-local-acceptance.md)
for 86+56 native passes, eight live cases, negative attempts, source/binary hashes
and cleanup evidence. This adds no VM evidence, production authority or Stage 4
active-work/credit closure and does not revise historical Stage 3 results.
