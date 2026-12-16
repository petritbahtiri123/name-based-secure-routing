<!-- Publication derivative; original SHA-256 50f1b60304db34962faa93f7bffa0bbee2f8eeb7ee5ff26e515a2aec33b8964e. Personal attribution replaced by role label. Historical approval and result claims refer to the original local artifact, not a new action. -->

# Single-instance operator package implementation plan

> This plan preserves the October acceptance ledger and later dated amendments. Its 2/10 checkpoint is not the current count of development evidence. See the [implementation and evidence map](../../implementation-evidence.md) for the December Stage 3 through 11 records. Those development results do not close the production or customer-pilot gates.

## Current milestone alignment — approved counter amendment, 2026-10-10

This section supersedes earlier progress counts and stage-placement statements below;
those records remain historical. The original ten stage boundaries are retained.
**Stages 1 and 2 are complete within their contract/offline acceptance boundaries
(2/10).** Ownership approval and the exact interface inventory close Stage 1.

Current runtime decision checkpoint:
`docs/reviews/2026-10-11-stage3-runtime-decision.md` maps Stage 3 acceptance to
actual code and retained evidence. The development registry still disallows
runtime/live-trust activation; the verified event producer remains a documented
packaging boundary. Review the proposed provider contract before promoting
fixture receipts or test-only coordinators into runtime authority. No new stage
completion or implicit approval follows from the local loopback/CI passes.

Full-model correction (user approved after pause/security review, 2026-10-11):
`docs/reviews/2026-10-11-registration-provider-contract-proposal.md` supersedes the
controller-only proposal. One operator does not remove applicable federation
obligations. No fallback from threshold-required governance to controller authority
is supported. Preserve controller, normal 3/5 and emergency 2/5 semantics and exact
dependency governance; runtime registration remains unavailable until all applicable
modes are authenticated and enforced. The full acceptance matrix is
`docs/reviews/2026-10-11-registration-full-model-acceptance.md`. The implemented isolated
slice checks native signatures under fixture trust, not live registration authority.
Injected clock uncertainty and any 64-entry test inventory are test inputs only.
Real provenance, safe restart, clock policy and runtime activation remain gated.

Stage 2 supplies versioned one-service configuration and offline preflight, with
459 scoped tests passing (101 configuration + 358 unchanged neighbors). See
`docs/reviews/2026-10-10-gateway-text64-correction.md` for current evidence and
limitations; the counter amendment report remains a historical checkpoint.

| Stage | Deliverable and acceptance boundary | Depends on / current evidence |
|---|---|---|
| 1 | Freeze control/authority contract, Go/Rust ownership seam, gateway location and interface/vector inventory. | Offline profile, 103 CRP tests, 24 scenario mappings, independent bytes and 34 counter transitions exist. Ownership approved; exact interface/file inventory reconciled in the profile. |
| 2 | Strict versioned configuration schema, secret-free example and side-effect-free preflight; reject ambiguous or unsafe config with zero DNS, dial, writes or credential creation. | 1; offline schema/preflight accepted after gateway text64 correction; 101 tests plus neighbors. References remain unverified; no readiness claim. |
| 3 | Persistent authenticated outbound registration and destination gateway ownership; two control exchanges without reconnect, one accepted owner, no premature READY. | Partial: development codecs/coordinators and isolated Go/Quinn TLS/exporter loopback exist, with signed-authority and timer fixtures plus CI selection. Real authority/revocation-provider composition and runtime timer delivery remain open; fixture conformance does not close this gate. |
| 4 | Reconnect, lease, revocation and resource bounds under disconnect/backpressure; confirmed cleanup or visible failed ownership. | 3; offline model evidence is a reference, not runtime acceptance. |
| 5 | Relay one authorized GET / flow to one private origin, preserving existing 4096-byte limits and zero origin traffic for rejected requests. | 2–4; no arbitrary HTTP or multi-service expansion. |
| 6 | Compose local client, authority and destination runtimes with explicit enrollment, configured trust, real clock and truthful readiness. | 2–5; fixture providers remain labelled. Real provider installation is Stage 9. |
| 7 | Docker packaging, startup supervision, bounded shutdown and redacted diagnostics using approved cached inputs. | 6; image/build/start authorization remains separate. Proposed packaging deadlines need validation here. |
| 8 | Reproducible local acceptance and runbook: two start/request/stop cycles, negative matrix, rollback and zero owned residuals. Finish A. | 7; affected CI and authorized Docker smoke required. |
| 9 | Real identity/provisioning and pilot installation, persistent signer custody, rotation/recovery and renewed Stage 8 acceptance. | 8 plus provider decisions and machine authorization. |
| 10 | One bounded customer pilot with exact host, service, trust, limits, abort owner and rollback approved before traffic. Finish B. | 9; operator acceptance and retained failures required. |

### Acceptance evidence ledger at 294e492 (no milestone promotion)

This ledger reconciles the ten stages above against repository sources pinned to
`294e492e07fb34fe72fad19d606b59e2b949715a`. It supplements this existing plan;
it does not replace its contracts, dependencies, approval gates or historical
records. **Stages 1-2 remain complete only at their offline boundaries: 2/10.**
Stage 3 remains partial. No later package or pilot acceptance follows from CI.
All source, CI and remaining-gap observations in this pinned ledger are historical;
see the separate integration checkpoint below for successor work.

Evidence labels: **model/fixture** means supplied trust, clocks or simulated
ownership; **runtime component** means executable library behavior without a
complete installed package; **unverified** means the required acceptance receipt
was not established by this reconciliation, not proof of absence everywhere.
Paths below are repository-root-relative unless linked. The CI mapping is source
inspection of [the runner](../../../scripts/ci/check.py) and
[Project workflow](../../../.github/workflows/ci.yml), not a fresh collection run.

| Existing stage / acceptance criteria | Concrete source and test cross-reference | CI and retained evidence | Remaining closure boundary |
| --- | --- | --- | --- |
| **1: control/authority contract, ownership seam, interface/vector inventory** | `nbsr/connector_registration_offline.py` and `tests/protocol/test_connector_registration_vectors.py`: deterministic exporter/Authority fixtures; Go/Rust ownership remains the approved split above. | `python-protocol` selects `tests/protocol`; `node` selects `node-connector-vectors`. [Historical CRP manifest](../../reviews/2026-10-10-connector-registration-offline.json) retains commands, failures and exit results. Its earlier 0/10 label is historical, superseded by this plan's current alignment. | **Offline contract accepted**, not a live authority or registration producer. Preserve frozen bytes and separate registry/profile approval from activation. |
| **2: versioned one-service config, no external effects, reject ambiguity** | `deploy/single-instance/validate_config.py` returns `CONFIG_VALID_OFFLINE`, `ready=False`, `references_verified=False`; `test_validate_config.py` includes `test_valid_config_is_not_readiness`, no-effects audit and actual REQUEST text64 compatibility. | `python-core` explicitly selects that test file. [Gateway correction record](../../reviews/2026-10-10-gateway-text64-correction.json) retains the corrected historical command/exit/cleanup record and earlier failure. | **Offline implementation accepted**. Identity/reference authenticity, resolved-origin validation and runtime binding are not preflight results. |
| **3: two exchanges on one connection; reject wrong identity/service/delegation/generation; one owner and safe removal** | `interop/nbsr-go-peer/connector/coordinator.go` and `coordinator_test.go` implement development interfaces and synthetic Authority/exporter fixtures. `tests/test_connector_control_model.py::test_c01_two_exchanges_same_session` and binding/stale-owner cases are mock checks. | `go` explicitly selects `connector_development`; `rust` selects connector registration/control targets; `python-core` selects the control model. `connector-loopback` is a separate opt-in profile, not implied by default Project success. | **Model/fixture plus bounded component evidence; runtime acceptance unverified.** Authenticated governing/currentness producer, runtime timers and actual accepted-registration ownership remain necessary; no premature READY. |
| **4: reconnect/backoff/lease; revoke across idle/connecting/credit/active work; bounded queues; control-plane outage; confirmed cleanup or visible ownership** | `nbsr/connector_control_model.py`, `tests/test_connector_control_model.py` and Go coordinator tests exercise synthetic lifetimes/denial. `tests/federation/test_local_history_sqlite.py::test_restored_history_does_not_resurrect_halted_connector_cycle` adds Permission/freshness-loss cases using real SQLite restore with the synchronous model. | `python-core`, `go` development tests and the explicit SQLite command below. [SQLite ledger](../../reviews/local-sqlite-history-prototype.md) records lifecycle scope and 181 local tests. | **Model/fixture**, not runtime reconnect, event delivery or active-child cancellation. Require real Stage-3 owners, no ambiguous replay, exact enforcement semantics, resource saturation and authenticated freshness behavior. Authority child-process cleanup is a separately owned front, not duplicated here. |
| **5: exact authorized flow to configured private origin; reject without origin traffic; bounded response; no repeat after disconnect** | `deploy/isp-federation-poc/origin-connector/main.go` still has `private-origin`/`8080` constants and 4096-byte limits. `main_test.go` tests wrong requests before resolution and ambiguous/out-of-subnet answers. | These files were read at the pin. No explicit origin-connector command was found in the inspected Project runner's Go module list; module-wide adapter tests must not be counted as this directory's tests. Config-v2 collection/results and integrated relay receipts are **unverified**. | The existing config-v2 Patch 1 is a **proposal with its approval gate**, not implemented by this ledger. Preserve v1, zero resolve/dial rejection, literal private dial, bounded response and no duplicate origin request. Stage closure depends on 2-4 and authenticated dispatch through the outbound registration. |
| **6: initial enrollment/fresh authority; loopback proxy; unready on stale/revoked/missing validation; reject fixtures in pilot mode; no live state after restart** | `client/nbsr-go-client/internal/authority/runtime.go` resets readiness and validates on `StartPersisted`. `runtime_test.go` includes freshness/restart and real HTTP/2 tests, with fixture enrollment, memory floors and supplied clocks. | `go` runs the client module's `./...`; Project run below passed both OS jobs. This is **runtime-component behavior tested with fixtures**, not a verified operator composition root or provider installation. | Compose the actual client/destination/configured trust boundary after 2-5; retain explicit fixture labels. Require failed validation to keep readiness false and no restored grant/session/credit. Package-level receipt is **unverified**; Stage 9 providers remain separate. |
| **7: cached-input preflight; authenticated readiness; bounded redacted logs; supervised kill/stall/stop; no forbidden mounts/ports/startup pulls** | `deploy/isp-federation-poc/supervisor.py` is an existing fixture-bearing PoC supervisor, not the proposed single-instance package. `deploy/single-instance/validate_config.py` supplies only offline preflight. | `python-core` covers config tests; Demo Lab component workflow success below is separate from package acceptance. No single-instance startup/kill/stall receipt or complete package test mapping was established here. | **Unverified package acceptance**, dependent on 6. Require immutable approved inputs, true readiness, bounded diagnostics and exact owned-process outcomes. Existing demo lifecycle improvements are reusable evidence, not an installed-package certificate. |
| **8: two immutable start/request/stop cycles; negative matrix; origin isolation; idempotent uninstall; rollback without lost floors/identity; CI plus authorized smoke** | This plan's Stage-8 checklist remains the acceptance recipe. SQLite restore tests and PoC supervision are prerequisite checks, not tests of that complete recipe. | Project/Performance Lab/Demo Lab run records below are verified. **No qualifying Stage-8 two-cycle, isolation, rollback/uninstall or Docker-smoke receipt was verified.** Whole-package selection/collection mapping remains unverified. | Depends on 7. Retain each negative outcome, exact source/image/config identity, zero owned residuals or explicit uncertainty, unrelated-resource preservation and fresh authority on compatible rollback. Do not equate green CI with Finish A. |
| **9: real persistent identity through two restarts; wrong-account/corrupt/missing refusal; single-winner initial enrollment; rotation/revocation/delegation/recovery; rerun Stage 8** | `client/nbsr-go-client/internal/identity/signer.go` explicitly labels `MemorySigner` test-only. Authority runtime tests exercise the client boundary with supplied providers; they do not establish deployed signer custody. | `go` selects the client module, but a real-provider installation/rotation/recovery receipt was not established here. Platform storage/library evidence must retain its own narrower scope. | **Unverified real-provider integration**, dependent on 8 and approved provider/installation decisions. No plaintext/ephemeral fallback or automatic regeneration; preserve floors and require machine authority for installation/ACL tests. |
| **10: approved customer topology/limits; actual outbound delivery and interruption/revocation/stop; no duplicate request/residuals; operator restart/rollback and explicit accept/reject** | No customer-specific implementation/test/receipt is identified by the inspected material. Reuse Stage-8 acceptance only after Stage-9 provider qualification; do not substitute the PoC supervisor or fixture connector. | No pilot CI/test mapping or operator acceptance receipt verified. The three CI successes are not pilot executions. | **Unverified pilot**, dependent on 9, the final security-audit gate below and exact host/service/trust/traffic authorization. Record versions, maxima, failures, ownership and operator disposition; skipped/partial work cannot close Finish B. |

#### SQLite progress is integrated, with its limits retained

The [existing SQLite ledger](../../reviews/local-sqlite-history-prototype.md)
remains the detailed coverage record; do not create a second competing history.
`scripts/local_history_sqlite.py` consumes the canonical Repository/verifier.
`tests/federation/test_local_history_sqlite.py` includes process-exit simulation,
the six decision-boundary parameter cases and the two halted-lifecycle cases.
Those last cases require a new session/decision for the positive control and keep
the old model halted after inputs recover. Restored history alone grants nothing.

`python-core` explicitly selects `inclusion-persistence-sqlite-local` (SQLite plus
canonical persistence neighbor) and `inclusion-persistence-sqlite-lint`.
`tests/ci/test_sqlite_history_selection.py` guards those commands and is selected
through `tests/ci`; `python-protocol` also selects the federation directory.
The old isolated report's missing-CI/NOT-RUN statements are historical, not the
source state at this pin. The ledger records 181 tests in 8.27s and Ruff on sources
materialized from `78f442e...`; that is a retained local report, not a new run here.
The coordinator additionally verified 33-case collection and real imports; the
raw collection/local supervisor receipt was not independently read for this
reconciliation. Do not infer that cardinality from the number of test functions.

Supplied Permission, identity, clock and expected digest remain fixtures. SQLite
process-exit testing is not power-loss durability, production currentness,
independent rollback protection, runtime registration or active-child cleanup.
Recent invalid-reporting and weekly-source tooling are separate improvements;
they do not replace package receipts or alter the stage count.

#### Verified hosted run records and remaining verification

GitHub run metadata at the pinned SHA reports `completed/success` for:

- [Project checks 44194304389](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/44194304389): all seven returned jobs succeeded (Python, Go and Rust on Ubuntu/Windows, plus node-policy).
- [Performance Lab checks 44194304434](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/44194304434): workflow success, not a measured benchmark or package acceptance.
- [Demo Lab component checks 44194304336](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/44194304336): workflow success, not a customer installation or two-cycle acceptance.

This read-only reconciliation did not execute collection, tests, lint, builds,
Docker or traffic. Job logs/per-test hosted counts were not inspected; workflow
success and source selection are distinct observations. Before pushing a change,
include its relevant tests in the applicable CI profile/workflow and verify actual
selection/collection in that same change, recording results and failures. A source
mapping here is not a substitute for that check.

The next evidence updates belong in these existing stages: origin-target
implementation under 5 after confirming its scope approval, explicit config-to-readiness composition under 6, and
receipt-backed package acceptance under 8. Retain approval gates, dependencies
and historical failures. Verify each missing receipt and current source ownership
before advancing a criterion; this ledger authorizes neither execution nor push.

#### Integration checkpoint at 72fc4c1d (2026-11-18)

The table above is a retained reconciliation at `294e492`, not a claim that
later work is absent. Comparison through
`72fc4c1d3b3ac48716c4868379a28687fa0c6f11` found six successor commits and no
change to this plan's base blob. The affected successors are recorded here:

- Stage 2 adds eight non-materializing input tests (directory, symlink, four
  Windows file attributes and two UNC syntaxes). Local Windows Python 3.14
  passed 155 config tests; a temporary attribute-mask mutation was detected.
  The existing whole-file `python-core` CI selection includes them.
- Stage 4's [SQLite ledger](../../reviews/local-sqlite-history-prototype.md)
  now records four real idle-child cleanup cases under fixture authority loss,
  including visible ownership after failed cleanup and explicit stop retry.
  Its 185-test local result is recorded on a lifecycle precursor, not asserted
  to be latest-tree equality. This narrows the earlier child-cleanup gap but
  does not establish process-tree cancellation or authenticated runtime authority.
- ZIP/post-close tooling and the deferred Linux-appliance/container direction
  are separate successor work. They do not close a delivery milestone.

Hosted run metadata at the exact successor SHA confirms completed/success for
[Project 44223201497](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/44223201497),
[Performance Lab 44223201474](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/44223201474)
and [Demo Lab 44223201488](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/44223201488).
These are workflow outcomes, not independently inspected per-test counts or
package/pilot acceptance. The baseline remains **2/10; Stage 3 partial**.


### Explicit final security-audit gate (user approved, 2026-10-11)

Once local plug-and-play is functional, complete a comprehensive security scan
before any real pilot. Validate findings against reachable behavior and the threat
model; fix verified issues, retest and obtain independent review before proceeding.
Ongoing focused security checks continue during implementation. This gate does not
promise zero vulnerabilities or authorize a pilot, deployment, credentials or
security-setting changes. Retain findings, dispositions and validation limitations.

### Approved Stage 1 decision: component ownership

October 11 reconciliation: stages 1–2 remain complete within their offline
acceptance boundaries; Stage 3 remains partial and stages 4–10 have no new
acceptance evidence. The bounded positive-revision correction is recorded in
`docs/reviews/2026-10-11-connector-zero-revision.md`. Earlier stage counts and
no-loopback statements below remain historical. All subsequent connector work
is local and uncommitted; the published HEAD does not contain these additions.

The original Stage 1 requirement is: “Select the narrow Go/Rust ownership seam
and gateway location.” Earlier text deferring that selection to Stage 3 is
superseded. Selecting it is a contract decision; implementing it is Stage 3.

**Approved by the user:** the Rust/Quinn destination gateway owns the
service-keyed registration table, serialized authority-revision commit check,
accepted handles, quota/dependency ownership and transport cleanup. The Go
origin connector owns outbound attempts, retry/correlation and renewal through
narrow injected transport and authority interfaces. Python remains an offline
reference oracle. The gateway is the logical destination role; its configured
endpoint belongs to Stage 2 and packaging/deployment to Stages 7 and 10. This
introduces no additional gateway daemon or Go internal-package import bypass.

The user approved this division and proceeding to Stage 2. The exact inventory
in `docs/protocol/connector-outbound-profile.md` is synchronized with the existing
offline oracle and selected future Go/Rust implementation/test files. Stage 1's
contract gate is closed; this does not assert live authenticated registration.
Real producers, clocks, cleanup workers and transport integration remain later
runtime gates. Registry/carrier allocation remains an explicit reviewed pre-wire
gate before Stage 3 activation; offline UNALLOCATED values are never wire IDs.
Publication remains optional and separately authorized, outside the ten stages.

### Verified reuse map, October 11

The Go device client already has identity/storage, resolution, flow/session and
proxy libraries with tests. Its test-only Windows SCM gate and retained DPAPI
restart evidence must be reused; they do not establish a complete installed
demo-client service. Existing Rust destination admission/session/channel owners,
Python Name/control-plane services, demo authority/client, gateway planning,
Kubernetes manifests and ISP adapter also remain reuse candidates. “Server” is
not a new role allocation: distinguish Name/control-plane authority from the
destination Edge transport and the customer-network origin connector.

See `docs/reviews/2026-10-11-role-reuse-ci-inventory.md` for source-backed roles
and stage-specific acceptance gaps. Ordinary Go CI selects unit tests but does
not run SCM installation/restarts; the existing full Task 4 secure-route process
test skips without its three explicit environment inputs, which current CI does
not provision. Deployment manifests and simulated gateway checks are not live
Kubernetes/ISP/cloud acceptance. This clarification changes no approved stage
boundary, trust allocation, deployment selection or completion count.

The authorized CI follow-on selects the existing seven offline gateway CLI
tests alongside their library neighbors. Local 65-test gateway and 24-test CI
scopes pass; hosted execution remains unrun. This strengthens reusable planning
tool coverage without marking installed startup/rollback or a future stage
complete. Evidence: `docs/reviews/2026-10-11-gateway-cli-ci.md`.

### Approved development-only Stage 3 slice

Subsequent approval selects `connector-registration-development-v1`, ALPN
`nbsr-connector-dev-1`, independent connector envelope version 1, six messages
24576..24581 and connector-local register/renew action 24576. This is a separate
development registry/package, not a Core/Federation authority change. See
`interop/nbsr-go-peer/connector/README.md` and
`docs/reviews/2026-10-10-connector-development.md`. The Go development package
uses the existing interop module's strict internal CBOR codec; production client
integration remains future work. Rust modules compile only inside new integration
tests. Stages 1-2 remain 2/10 complete; fixture success does not close Stage 3.
The subsequent Go callback adapter and Rust cleanup-ticket composition preserve
ownership across cancelled waits and require exact confirmation before release.
See `docs/reviews/2026-10-10-connector-stage3-code-checkpoint.md` for the consolidated
code-only inventory. Actual backend termination and live provider bindings remain
unimplemented; no new timeout or active-work grace policy has been selected.

The later explicitly authorized loopback slice now tests the existing coordinators
over real Go/Quinn TLS with temporary isolated Ed25519 certificates and confirmed
endpoint cleanup. See `docs/reviews/2026-10-10-connector-loopback.md`. Registration
authority, revocation events and authority time remain fixtures; signed provider
integration and real authority timers remain Stage 3 gates. No origin traffic,
runtime installation or additional stage completion follows from this test.

The subsequent offline signed-authority adapter verifies genesis COSE fixture
records against explicit signer/digest inventories and registration-only action
24576 in the selected development profile. Its current receipt binds request,
peer, session and revision; monotonic logical time prevents expiry resurrection.
See `docs/reviews/2026-10-10-connector-signed-authority.md` for 444 passing scoped
tests, five explicit exclusions, failures and independent review. This has no
live coordinator integration, authenticated revocation receipt or real timers.
Stage 3 remains partial and stages 1-2 remain 2/10 complete.

The authorized offline timer slice now composes labelled test events with the
existing mock model, without new lifetime policy. One sampled injected time per
explicit poll drives effective-time dispatch, expiry and non-restarting drain;
stale owner/session/revision and unrelated dependencies are isolated. See
`docs/reviews/2026-10-10-connector-authority-timer.md` for 432 scoped passing tests
and retained review regressions. Signed-fixture verification and timer behavior
can now be exercised offline. They are not a verified revocation producer or a
Go/Rust runtime provider. Real receipt production still requires the unfrozen
packaging/threshold boundary to be approved; any live clocks/providers/network
validation also needs explicit scope authority. Further pure fixture composition
does not itself require a new protocol/lifetime decision.


> **For agentic workers:** Use `superpowers:executing-plans` to implement one
> approved, bounded task at a time. This is a proposed plan, not approval of new
> protocol semantics, platform identity design, credentials or publication.

**Goal:** An operator can configure one existing private HTTP service on one
Docker host and an enrolled device can reach its NBSR name through an explicit
Go proxy, with bounded startup, shutdown, restart and rollback behavior.

**Architecture:** Two logical operator roles remain distinct even on one host:
the Source Operator enrollment/authority service and the authenticated
destination transport/connector. A native device client owns identity,
freshness, sessions and the loopback explicit proxy. The origin address exists
only in operator-side configuration. Reuse the frozen authority and transport
interfaces; do not turn the demo fixture assembly into production by renaming it.

**Tech stack:** Existing Go client/authority libraries, Rust/Quinn transport,
stdlib Go origin connector, Docker Compose. No new runtime dependency is
proposed for the first patch.

**Spec:** project owner's 2026-10-10 delegated brief and the proposed scope below;
the repository's approved protocol documents remain authoritative. This plan
is a decomposition for review, not a replacement protocol specification.

## Scope and constraints

- User-selected topology: the first service is inside the customer's private
  network. For a product requiring no inbound port forwarding, propose a new
  authenticated outbound reverse connector from that network to a reachable
  edge. Its design must cover service registration, reconnection, revocation
  and bounded resources. The existing per-request origin child is not this
  capability. Resolution remains a control-plane lookup; client traffic goes
  to the resolved edge. This is a design proposal, not implemented behavior or
  permission to configure real networks. Defer implementation until the CI
  authority review checkpoint; patch 1 below alone cannot deliver this topology.

- First service profile: one operator-configured private HTTP endpoint,
  initially the existing bounded `GET /` profile. This does not yet support
  arbitrary web applications, streaming, WebSocket, POST, HTTPS-to-origin,
  arbitrary paths or responses larger than 4096 bytes.
- Suggested first target: Linux Docker operator host plus native Windows
  explicit client, because Windows enrollment-state persistence exists.
  This is a platform proposal, not a claim that a production Windows signer
  or installer is complete. Linux/macOS device clients require separate
  persistent-identity work; do not add plaintext or ephemeral fallback.
- Preserve Core/F75/P1F/P2D, initial-enrollment-only semantics, signer purposes,
  independent grant verification, freshness and the authority-generation floor.
- No new package implementation is mixed into CI commit `f6400959`. Its clean
  federation authority mismatch remains a separately scoped blocker; see
  `docs/CI_VALIDATION_2026-10-10.md`.
- No public image/binary publication, registry credentials, credential
  generation, machine security changes, device DNS/routes or paid deployment
  are authorized by this plan. A future installer/service-account test needs
  its own explicit machine-level authorization.
- Local checks use existing caches, offline dependency settings, at most two
  workers, 95-second work cutoff/120-second cleanup budget, 8 GiB starting disk,
  6 GiB floor, 2 GiB disk-growth stop and 2 GiB RAM reserve. No Docker startup
  is needed for patch 1.
- Kubernetes, transparent routing/TUN/DNS, multiple origins, HA and WAN capacity
  are later gates. A single-instance acceptance result establishes none of them.

## Repository evidence and actual gaps

| Area | Existing implementation | Gap for the requested package |
| --- | --- | --- |
| Origin connector | `deploy/isp-federation-poc/origin-connector/main.go`: fixed `private-origin:8080`, exact `service-a.nbsr.test:8080`, `GET /`, 4096-byte request/response caps, 3-second operation, one private IPv4 result and literal-address dial | Target/name/port are fixture constants; only status 200 and complete bounded response accepted. It is a stdio child per request, not the architectural outbound-connector state machine. |
| Runnable topology | `deploy/isp-federation-poc/compose.yaml`, `Dockerfile`, `supervisor.py`: seven-service isolated PoC, bounded children, non-root/read-only containers, immutable local image inputs | Builds/imports demo and test fixtures; generated runtime paths and per-run state are unsuitable as durable operator installation. Do not ship its workload/private-origin fixture as the user's service. |
| Explicit Go access | `client/nbsr-go-client/internal/adapter/proxy`, `internal/resolution`, `internal/session`; demo assembly supplies a loopback proxy and secure-route owner | Runnable assembly in `demo/internal/client/assembly.go` uses fixture bootstrap, fixed `NowUnix`, synthetic identity/state values and demo service inputs. A non-fixture composition root and config are missing. |
| Enrollment and ACP | `internal/authority/runtime.go`, `source_operator_runtime.go`, HTTP clients and file idempotency store implement frozen interfaces | Operator CLI, configured issuer/key providers, transactional bootstrap authorization and real policy/initial-enrollment adapters must be supplied. Inspected concrete enrollment/bootstrap implementations in this runtime area are tests. |
| Device persistence | Windows `storage_windows.go` and `enrollment_state_windows.go` validate paths/ACLs, lock state and use DPAPI for the integrity blob; `ClientRuntime.StartPersisted` requires fresh validation before Ready | Non-Windows implementations return `ErrStorageUnsupported`. Durable enrollment state contains a device key reference; it does not by itself supply a persistent device signing-key provider. `internal/identity/signer.go` labels `MemorySigner` test-only. |
| Destination process | `crates/nbsr-transport/src/bin/wp8_interop_server.rs` has runtime-admission and hashed demo-backend-map seams | Interop readiness/credential handling and demo service/launcher restrictions are not a non-fixture operator entrypoint. Avoid exposing credential-bearing readiness as health output. |
| Health/lifecycle | PoC supervisor watches owned children and terminates/waits/kills them; health script checks files/listening sockets | Health file existence is not current authority readiness or end-to-end route success. Durable restart, fresh readiness, operator shutdown and rollback need package-level proof. |

Historical design READMEs and status headers contain older “not started” claims;
the Tranche 2B implementation ledger and current source show substantially more
library implementation. Conversely, those library results do not prove a
deployable non-fixture product. Preserve historical evidence; reconcile only
documentation directly touched by each subsequent patch.

## Approach selection

1. **Recommended: build out the existing bounded connector and production library
   seams, then add a separate operator composition root.** Small local tests can
   establish each boundary; existing PoC remains an explicit regression control.
2. Package the current seven-service demo unchanged. This is quickest for a
   demonstration but does not meet real-service, durable-identity or non-fixture
   requirements, so it is not the operator package.
3. Implement a general outbound connector, all device platforms and Kubernetes
   together. This introduces several architectural contracts and is deferred.

## Review focus

- Untrusted request names/headers must never select an origin or extend network
  reach. Invalid input must cause zero resolution/dial attempts.
- DNS ambiguity/rebinding and configuration mistakes must fail before origin
  access; dial only the validated literal private address.
- Missing/corrupt/wrong-user identity and expired freshness must keep the device
  unready, including after restart. No identity regeneration fallback.
- Crash or shutdown during an in-flight request must not replay an ambiguous
  operation or leave an owned child/connection running.
- Rollback/uninstall must not erase or roll back authority floors, identity,
  unrelated resources or operator data. Unsupported state versions fail closed.

## Patch 1 — configurable bounded private-origin target (proposed next patch)

**Files:** Modify `deploy/isp-federation-poc/origin-connector/main.go` and
`main_test.go`; document the new opt-in contract alongside
`PRIVATE_ORIGIN_FIXTURE.md`. Keep Go source in the existing compiled file so
the Dockerfile's explicit `main.go` build does not silently omit a new file.

**Interfaces:** Add `parseOriginConfig(raw []byte) (originConfig, error)` and
`runConfigured(ctx context.Context, input io.Reader, output io.Writer,
config originConfig, resolver resolver, dialer dialer) error` in `main.go`.
Keep the existing `run(..., cidr string, ...)` as a legacy fixture wrapper,
so existing callers retain exactly their old behavior.

The proposed local-only schema `nbsr-origin-config-v2` has exactly
`schema`, `private_cidr`, `service_authority`, `origin_host`, `origin_port`.
The current `nbsr-isp-origin-config-v1` remains accepted with exactly its two
fields and maps to the current constants. No v2 field may be silently defaulted.
Keep the 1024-byte config cap and reject duplicate/unknown keys, trailing JSON,
missing fields, noncanonical private IPv4 CIDR, zero/out-of-range port, and
invalid authorities/hostnames. Define hostname syntax as lowercase ASCII DNS
labels (1–63 characters each, total at most 253, alphanumeric ends, internal
hyphens permitted), no trailing dot, IP literal, scheme, path or userinfo.
`service_authority` is that name plus an explicit decimal port 1–65535.

Keep existing request/response limits, method/path, success-status and deadlines.
Forward the validated request unchanged; upstream virtual-host rewriting and
TLS are separate later features. An operator's selected origin must accept the
configured presentation Host for this first profile.

- [ ] Add `TestOriginConnectorConfiguredPrivateTarget`: configure
  `reports.private.example:8080` to `reports-backend:9000` within `10.42.0.0/24`.
  An injected resolver returns `10.42.0.7`; a recording dialer backed by an
  in-memory connection must see exactly `tcp4`, `10.42.0.7:9000`, once. A complete
  small 200 response is returned byte-for-byte. The existing constants cannot
  satisfy this test, establishing a meaningful RED before implementation.
- [ ] Add table regressions for malformed/duplicate/unknown configuration;
  wrong Host/method/path and body framing; zero/multiple/out-of-CIDR answers;
  oversized/incomplete/non-200 responses; cancellation and origin timeout.
  Invalid configuration/request must produce no resolver/dialer call and no
  response bytes. Resolution rejection must produce no dial. Closed connection
  and bounded completion must be asserted for cancellation after the origin
  dial; changing the arbitrary input-reader lifetime is outside this config patch.
- [ ] Verify v1 produces the same fixed target/authority and retains existing
  negative tests. Do not use v2 to relax the old fixture configuration.
- [ ] Run focused RED, implement only the config/target seam, run focused GREEN,
  neighboring connector tests and scoped review. From the connector directory:
  `go test -mod=readonly -p=2 -timeout=30s main.go main_test.go` and
  `go vet -mod=readonly main.go main_test.go`, using provisioned offline caches.
- [ ] Report exact results before broader wiring. This patch alone does not
  claim NBSR end-to-end delivery, enrollment, production readiness or a package.

## Ordered gates after patch 1

Each gate below is a separate design/test-backed patch series. Interfaces that
change authority or persistent key handling require scoped design review before
implementation; do not infer their approval from the connector patch.

### 2. Define and validate a non-fixture installation contract

- [ ] Create `deploy/single-instance/config.schema.json`, a secret-free example,
  `validate_config.py` and `test_validate_config.py`. Version the operator role,
  approved profile/issuer references, one service identity/name mapping, endpoint
  bindings, mounted secret references, persistent directories and image digests.
  Origin target fields belong only to the destination-side config. A standalone
  `check-config` operation must perform no network access, writes or credential
  generation. Keep the explicit-proxy client config origin-free.
- [ ] Acceptance: malformed, duplicate, unknown, fixture-marked and incomplete
  inputs fail closed; absent secret references fail preflight without printing
  values; a supplied valid one-service configuration passes without starting
  Docker. Define the schema and migration behavior before adding live consumers.

### 3. Close the identity and enrollment deployment decisions

- [ ] Specify the native Windows persistent device signer behind
  `identity.Signer`, distinct from enrollment-state integrity protection.
  Review purpose separation, Ed25519 compatibility, account binding, key
  references, recovery and non-export/logging behavior. Do not silently choose
  plaintext, `MemorySigner`, machine-scoped DPAPI or a different identity model.
- [ ] Supply configured Source Operator implementations for
  `BootstrapAuthorizer`, `InitialEnrollmentService`, request-key resolution and
  result signing. Reuse transactional idempotency; no auto-approve enrollment
  and no implicit reenrollment operation. Operator provisioning is explicit and
  consumes separately authorized credentials rather than generating them on boot.
- [ ] Acceptance: one initial-enrollment winner; replay/ambiguous restart remains
  closed; corrupt or other-account state fails; exact identity survives two
  process restarts; Ready stays false until fresh ACP validation. Non-Windows
  clients explicitly report unsupported persistent storage. Service/ACL tests
  are a later authorized gate, not actions for this laptop now.

### 4. Add non-fixture operator and client composition roots

- [ ] Proposed entrypoints: `client/nbsr-go-client/cmd/nbsr-operator` and
  `cmd/nbsr-client`, with small new internal config/runtime adapters that reuse
  `authority.ClientRuntime`, `NewSourceOperatorRuntime`, resolution, session and
  proxy ownership. Preserve demo modules and their regression fixtures.
- [ ] Use a real injected clock, independently verified service/authority inputs,
  configured TLS trust, real signer providers and explicit endpoints. A client
  proxy may listen only on loopback in this first package. No origin address,
  bypass route or fixture fallback enters client configuration.
- [ ] Add a separately reviewed destination operator entrypoint/config consumer
  around the Rust transport, preserving runtime-admission validation and the
  exact service-to-connector binding. Do not relabel `wp8_interop_server` or
  expose fixture credential/readiness blobs to clients or health consumers.
- [ ] Acceptance: valid enrollment and authority permit one exact name/port;
  wrong service, revoked/expired grant, stale generation and unavailable ACP at
  restart fail closed. No private-origin request occurs before admission.
  Persist no live grants, sessions, channels, credits or streams across restart.

### 5. Establish live health and bounded lifecycle

- [ ] Add runtime-owned liveness/readiness state: config and persistent store
  loaded, trusted identity active, required listeners serving and current
  authority ready. Remove readiness on child loss, fatal store failure or
  freshness loss. Files/ports alone are not readiness or proof of authorization.
- [ ] Bound SIGTERM shutdown within a proposed 15-second container grace:
  withdraw readiness, stop new admissions, drain for at most five seconds, then
  cancel/reap remaining owned work. Preserve durable identity/idempotency/floors.
  Surface nonzero failure if cleanup cannot be established.
- [ ] Acceptance: kill each owned component, withhold origin progress and stop
  during a request; no stale Ready, duplicate request retry, surviving child,
  occupied listener or leaked quota. Restart requires fresh validation. Keep
  diagnostic fields bounded and free of keys, bodies and origin details.

### 6. Package one Docker-host installation

- [ ] Add separate `deploy/single-instance/compose.yaml`, Dockerfiles and runbook
  consuming the validated config and externally provisioned secrets. Prefer
  separate authority and destination roles; the connector is an owned child of
  the destination role, and the private service already exists outside the
  package. Do not include a synthetic workload or origin fixture in the shipped
  path. Final image/process split follows gate 4 interfaces.
- [ ] Use immutable local/approved image references, non-root/read-only runtime,
  bounded resources, scoped writable state, a private origin network, only the
  required authenticated ACP/QUIC ingress, and no Docker socket mount. No build
  step runs on normal startup. Publishing images remains separately authorized.
- [ ] Acceptance in an authorized disposable environment: install from an empty
  package-owned directory using supplied identity material, enroll the explicit
  client, reach one real private test service by NBSR name, and show the same
  client cannot directly reach the origin. Wrong-name and unauthorized requests
  must leave the origin request counter unchanged. Retain source/image/config
  hashes and cleanup evidence; no throughput claim.

### 7. Make stop, uninstall and rollback predictable

- [ ] Record exact package/project/resource ownership and state/config versions.
  Stop/uninstall removes only the package's running resources; preserve durable
  identity and state by default. Explicit destructive purge is a separate action.
  Repeated stop/uninstall must be idempotent and leave unrelated resources intact.
- [ ] Roll back compatible image/config versions without rolling back signed
  authority floors or reusing old live authority. An older binary that cannot
  safely read current state must refuse startup. Design migration/backups before
  introducing a state-schema change; do not restore stale state to force success.
- [ ] Acceptance: interrupted install leaves no half-ready runtime; restart uses
  the same identity; an upgrade failure returns to the prior compatible image
  with fresh ACP validation; an incompatible rollback fails closed; unrelated
  volumes/networks/files survive uninstall.

### 8. Release and later platform gates

- [ ] Only after clean-checkout CI and one-service acceptance, design versioned
  binary/image publication, provenance, signing and registry permissions as a
  separate release workflow. No credentials or publication job is part of CI.
- [ ] Next decide Linux/macOS native identity persistence, then Kubernetes
  lifecycle/storage/network policy. Treat transparent device DNS/routing as a
  separate platform integration with its own bypass and uninstall proofs.

## Handoff

The next proposed implementation is **patch 1 only**, with the configured-target
success test and zero-dial negative cases above. No operator-package code,
credentials, containers, services or platform settings were changed while
preparing this plan. Review the service profile and initial platform proposal
before implementing the broader package gates.

## Recovered original direction (2026-10-10; proposals only)

This addendum preserves the preceding plan as history. Published source is
`fb587d76fe2cf691a9caa9c278f4db4da46298b4`, verified by CI run38060957353 (7/7).
The earlier configurable one-request target patch is supporting work; it cannot
by itself deliver the original persistent outbound role. No runtime or deployment
approval is implied by this addendum.

### Recovered sources

The parent supplied the July26 statement: “Origin connector-i krijon tunnel
outbound drejt destination gateway-it.”
[Original statement](https://chatgpt.com/c/6a625ce1-f75c-83eb-93fd-7e868470b36e?messageId=4c575030-d0a1-5b37-b5da-b658880e2832).
[Topology context](https://chatgpt.com/c/6a625ce1-f75c-83eb-93fd-7e868470b36e?messageId=cef2b71a-eaf5-495b-9790-21d3b86b8bb7)
separates name resolution and tunnels, with clients/servers behind distinct
gateways and ideally no public address or inbound service port on the origin.
[NBSR Node packaging](https://chatgpt.com/c/6a625ce1-f75c-83eb-93fd-7e868470b36e?messageId=f3904e45-4509-505a-ae66-79051989babd)
groups resolver, authoritative names, registry, route controller, policy engine,
tunnel gateway and federation client while separating name/data failure domains.
The [August30 one-request PoC](https://chatgpt.com/c/6a88ba55-2ab4-83eb-8aea-9cd77934aa8c?messageId=d061182d-c801-4aba-b0af-8f9ea782e912)
was architecture-approved/implementation-pending at that date. These are recovered
excerpts supplied by the parent, not an independently reread full transcript or
new blanket security authorization.

Current V3.6 and protocol terminology remain governing. Earlier V3 directive
sections11.4 and19.1 supply connector lifecycle and Node packaging history.
`nbsr/protocol/states.py` implements the frozen connector transitions; failure,
retry and drain mapping must be reviewed without inventing new transition edges.

### Reuse, adapt, missing

| Category | Evidence | Boundary |
| --- | --- | --- |
| Reuse | `interop/nbsr-go-peer/wirepeer/client.go`, `session.go`, `internal/transport/quic.go` | QUIC/TLS, framing, proof-bound handshake, exact RouteGrant checks and credits. Existing APIs initiate source/client flows; they do not authorize service publication. |
| Reuse | `client/nbsr-go-client/internal/session/{types,manager,rotation,application_stream}.go` | Bounded ownership, current/draining generations, quotas and recovery patterns. Device/source-specific authority and proof bindings are not connector identity semantics. |
| Reuse | `crates/nbsr-transport/src/quinn_adapter.rs` and session/credit tests | Independent destination admission, stream isolation and revocation cleanup. Connector availability cannot bypass admission. |
| Reuse | `nbsr/protocol/states.py`, `nbsr/two_operator_lab.py:DestinationConnector`, `docs/protocol/wp7-two-operator-isp-lab-decision.md` | Frozen lifecycle and exact owner/capability/privacy model. The Python connector explicitly performs no network I/O. |
| Adapt | `deploy/isp-federation-poc/origin-connector/main.go` and tests | Strict target containment, literal-IP dial and bounded I/O can serve a later data adapter. The stdio child handles one request; renaming it does not create a persistent tunnel. |
| Adapt | `client/nbsr-go-client/demo/internal/client/{assembly,transport_wire}.go` and transport `Readiness` | Replace fixture clock, identifiers and credential-path composition with explicit providers. Reuse primitives without copying crypto. Credential-bearing readiness is not public health output. |
| Adapt | `deploy/isp-federation-poc/supervisor.py` | Reuse bounded process ownership/cleanup patterns; preserve the one-shot demo separately from durable installation. |
| Missing | Persistent connector and destination-gateway registration/dispatch | Service-bound registration, live readiness, freshness/expiry, reconnect revalidation, stale-registration removal and revocation propagation. Not found in inspected current-branch paths; no exhaustive all-branches claim. |
| Missing | Production identity and package composition | Connector issuer/delegation/key-provider contracts, safe provisioning/rotation, persistent installation and recovery. Device enrollment-state persistence alone is insufficient. |

### Requirements and open decisions

Established requirements: connection originates in the private service network;
origin details remain out of client config; name/data failure domains stay
separate; both peers authenticate; service/operator/gateway scope, freshness and
revocation remain enforced; destination admission stays independent; queues,
streams, retries and cleanup are bounded; reconnect does not replay ambiguous
application work. `docs/protocol/originset-compatibility-authority-decision.md`
requires explicit service-bound delegation: reachability or TLS alone is not
ownership or publication authority. The PoC GET / and4096-byte limits are not
the product's universal application protocol.

Decisions before runtime implementation:

1. Gateway placement/reachability and allowed egress. LAN origin is selected;
   public/operator gateway placement remains a proposal. An in-LAN edge can
   reach the origin directly but is a different deployment option.
2. Connector identity, signer purpose, authorized issuer and service delegation.
   No implicit reuse of device credentials or route grants as publication rights.
3. Registration/lease/revocation wire contract and data-stream initiation roles.
   No invented Core message IDs, ALPN changes or role reversal. Existing client
   source-bidirectional APIs do not establish reverse-serving authorization.
4. Go/Rust composition and package location. Go internal-package boundaries must
   be respected; prefer a narrow shared transport seam over copying/moving broad
   security code. Identity/state persistence requires its own reviewed contract.
5. Retry/liveness/lease/drain limits, queue rejection and exact failure mapping
   onto frozen connector states. No unbounded retry list or premature READY.

### Proposed first persistent milestone

Approve a small control contract and deterministic vectors for one connector,
one service, one destination gateway and one live connection. Then implement a
**control-lifecycle-only local harness**: outbound dial, mutual authentication,
explicit authorized service binding, READY after acceptance, idle reuse,
disconnect detection, bounded backoff/re-authentication, expiry/revocation and
bounded stop. It does not yet forward arbitrary customer traffic or constitute
a production daemon. Test credentials belong only to the labelled harness.

Proposed files, not created: `docs/protocol/connector-outbound-profile.md` and
connector-control vectors/tests first; if Go is selected,
`client/nbsr-go-client/internal/connector/lifecycle.go` and `lifecycle_test.go`;
a narrowly reviewed `interop/nbsr-go-peer/wirepeer/connector.go` seam/tests if
needed; separate config/preflight/harness recipe under `deploy/connector-lifecycle/`.
Gateway implementation placement depends on the composition decision. Any
pinned Rust-source change needs separately reviewed versioned source authority.

Acceptance criteria:

- Strict side-effect-free preflight: invalid config causes zero dial/write;
  valid check performs no DNS/network, credential creation or Docker startup.
  Check secret references without logging values; config-valid is not READY.
- A real authenticated loopback connection survives two control exchanges.
  Wrong peer/service, expired/revoked delegation or stale generation never
  becomes READY. Connector presence cannot replace destination route admission.
- Observed disconnect withdraws readiness/registration before bounded retry.
  Fake-clock tests prove retry limits; reconnect reauthenticates/revalidates,
  drops stale live state and never replays prior application work.
- Queue saturation fails predictably at the chosen bound. Revocation while
  idle, connecting or backpressured prevents new work and releases ownership,
  following the approved failure/transition contract.
- Cancel/stop at every phase closes owned streams/connections and joins tasks
  within the reviewed deadline; no live registration, listener or reservation
  remains. Name-plane failure must not imply unlimited data-plane authority.
- Later authorized Docker smoke verification uses verified cached image digests,
  no pulls/build-on-start, isolated private-origin networking, no published origin
  port and exact owned teardown. Retain source/image/config hashes and counters.
  This proves local reproducibility only, not NAT/WAN or production readiness.

The next separate milestone may attach one bounded origin flow through this
persistent connection using the existing strict forwarder. No runtime, secrets,
network settings, authority pins or images changed during this gap analysis.

## Consolidated completion roadmap (2026-10-10)

Accepted-history synchronization: see the connector profile's "Accepted chronology:
admission expiry is not universal transfer expiry" section for V3 section 14,
F93 (August 5), P2D (August 11) and Tranche 5/6 (August 24), including history links.
Preserving admitted work under its own authorization and bounded drain is already
decided. Mapping expiry is not connector-lease policy by analogy. The next proposed
mock task is to disambiguate Permission.expires into admission eligibility,
ongoing stream authority and a profile-bound completion/drain context, then test
admission-only expiry and authorized renewal continuity without replay. This is
not yet implemented or authorization for new runtime semantics. Both existing
lease_bounds_active variants remain exploratory until mapped to those meanings.

The connector profile's "Federation reconciliation and recommended binding"
section now governs interpretation of these stages. Reuse F61/F106 authority and
existing scoped delegation, COSE and dependency binding; do not create a parallel
trust/discovery system or presume new credential purposes are needed. Earlier
blanket revocation-cancels-everything language is historical and superseded by
mode-aware enforcement. The legacy fake verifier's immediate-cancel assumption
remains; the approved typed-event extension adds separate deny-new behavior and
does not turn legacy verifier failure into production outage-policy evidence.

This is the current ordering: **10 milestones total, 8 to the reproducible local
demo finish line and 2 further milestones to a bounded customer pilot**. The
earlier patch/gate numbering and handoff above are preserved historical proposals,
not additional milestones. In particular, configurable forwarding is now part of
milestone 5; the next task is milestone 1, not the old patch-1 handoff. The earlier
claim that the connector is a destination-owned child is superseded: the outbound
connector runs beside the private origin and dials the destination gateway. On
one Docker host those remain isolated logical roles, not proof of a real WAN.
The old CI blocker is historical; the recorded published baseline is fb587d76
with hosted run 38060957353 passing all seven jobs.

**Historical planning baseline:** source/evidence mapping and this roadmap are complete.
Transport, authentication/admission, bounded session ownership, Windows enrollment
state storage, the restricted one-request forwarder and PoC supervision already
exist as described above. **0/10 new package milestones are accepted complete.**
Existing library/CI passes are prerequisites, not a percentage of product
completion. This document authorizes neither implementation nor deployment.

**Finish line A (milestone 8):** from a documented, provisioned single-host
environment, supplied local images and explicitly supplied test credentials,
start the package, use a loopback explicit client to reach one named private HTTP
service through a persistent outbound connector, exercise failures, then stop,
restart and roll back with exact ownership evidence. The first application
profile remains GET /, complete 200 response, 4096-byte caps and the existing
bounded origin operation. Harness identity providers are conspicuously test-only.
No production signer, arbitrary web application support or customer deployment is
implied. An isolated test origin is permitted only in acceptance fixtures; it is
not shipped as the customer's service.

**Finish line B (milestone 10):** one explicitly authorized customer/service on
the selected supported platform and reviewed gateway placement, using real
service delegation and durable identity providers, passes the same safety tests
and a bounded real-network acceptance run. This is a pilot, not Internet-wide
production readiness, HA, universal NAT traversal or demonstrated capacity.
Unsupported application/platform needs require a separately scoped extension
before that pilot, not a silent relaxation of the profile.

For every implementation milestone: first retain the focused failing regression,
make the smallest contract-consistent change, run its focused and relevant
neighbor tests, inspect the diff and perform one scoped correctness/security
review. Record exact source/patch hashes, commands, failures, counts and cleanup.
Use the repository's provisioned offline caches and resource/time limits; no
cold builds or downloads. Stop on missing prerequisites. Commit/push, credential
provisioning, machine changes, Docker execution and external deployment require
their applicable explicit authorization. The roadmap itself adds none of these.

### 1. Freeze the outbound control and authorization contract

**Depends on:** current evidence; **status:** offline contract acceptance complete.
Current profile/interface inventory and draft-2 manifest are reconciled with the
approved ownership boundary. The current 103 CRP tests and 34 independent counter
transitions supplement the existing model/federation checks; no runtime claim.

Historical early checkpoint (superseded, retained for traceability):

> **Depends on:** current evidence; **status:** partial: approved mock-only model
> implemented and reviewed; protocol design decisions remain open.
> Review draft now exists at `docs/protocol/connector-outbound-profile.md`.
> It includes 16 planned acceptance cases and explicit unresolved failure-state,
> identity, wire, time/lease and ownership decisions. It is not an approved profile
> or completed milestone; executable vectors and runtime implementation remain pending.
> The isolated model now has 72 passing tests plus 13 frozen-state and 24 federation
> revocation neighbor tests (109 total); see
> `docs/reviews/2026-10-10-connector-active-work.md`. The earlier 49-test checkpoint
> remains in `docs/reviews/2026-10-10-connector-control-model.md`. These are partial model
> coverage of the 16 cases, not real authentication, asynchronous I/O or deployment
> acceptance. The 0/10 completed-package-milestone count remains unchanged.

Reuse V3.6, frozen connector states and OriginSet delegation rules. Produce
`docs/protocol/connector-outbound-profile.md` plus a vector/test manifest naming
the exact proposed control artifacts before runtime edits. Resolve connector
issuer/signer purpose, service/operator/gateway binding, registration generation,
lease/expiry/revocation, stream initiation roles, error-to-state mapping and
finite retry/queue/drain limits. Select the narrow Go/Rust ownership seam and
gateway location. New Core IDs, ALPN, state edges or pinned-source authority
changes need explicit versioned protocol review; do not invent them in code.

- [x] Review one success transcript and wrong peer/service, expired/revoked
  delegation, stale generation and duplicate-registration vectors. Each must
  have an unambiguous accept/reject and ownership outcome.
- [x] Approve the profile and exact interface/vector inventory. TLS possession
  alone must never imply service publication; destination admission stays
  independent. This is the first material-design approval gate.

Stage 1 closure is the approved offline contract and reviewed fixture inventory,
not authenticated live registration, allocated wire IDs or runtime conformance.

### 2. Establish safe configuration and side-effect-free preflight

**Depends on:** 1; **status:** offline acceptance complete. Implemented
`deploy/single-instance/config.schema.json`, `validate_config.py`,
`test_validate_config.py` and a secret-free example. Separate client, gateway and
origin-side fields; consume approved identity/trust references and finite limits.
Version the schema. Normal startup never invents keys, authority, default
passwords or enrollment permission. Named references are supplied explicitly; no referenced contents are read.
The example is illustrative, and this validator rejects pilot mode entirely.

- [x] Test duplicate/unknown/missing keys, invalid scope/limit/target, absent
  secret reference and unsupported schema. Assert zero DNS, dial, write,
  credential creation and container startup during check-config.
- [x] Accept a valid sample without exposing secret contents. Client config has
  no private-origin endpoint. Configuration validity is not live readiness.

The CLI accepts only stable, materialized local regular files and never follows
links/reparse/recall paths. It does not provide an atomic sandbox against concurrent
parent replacement; non-Windows callers must ensure a local filesystem. Structural
schema checks plus Python semantic checks are required. Reference existence,
authenticity and runtime binding are later gates. Origin hostnames are not resolved
or authorized here. No Stage 3 work has been implemented by this acceptance.
The original 420-test closure missed gateway identifier representation: its hex
example failed the approved REQUEST validator. The focused correction now uses
canonical text64 unchanged in all roles, with a cross-contract regression. Stage
2 closure is restored for its offline scope; prior reports remain historical.

### 3. Implement persistent outbound registration and gateway ownership

**Depends on:** 1–2; **status:** planned. Reuse QUIC/TLS, proof and framing
primitives; add the approved connector lifecycle and gateway registration seam.
The earlier proposed `internal/connector/lifecycle.go` and narrow wirepeer seam
are candidates, not a reason to violate Go internal-package boundaries. Milestone
1 selects exact implementation/test files before this task starts. No second
crypto stack and no relabeling of the source-client session as service hosting.

- [ ] A real authenticated loopback connection carries two control exchanges
  without reconnecting; READY follows accepted service registration only.
- [ ] Wrong identity/service/delegation/generation never enters the dispatch
  table. One service has the approved active ownership; duplicate/stale
  registrations behave exactly as the profile specifies. Stop removes it.

### 4. Prove reconnect, leases, revocation and resource bounds

**Depends on:** 3; **status:** planned. Extend the same lifecycle owners, reusing
existing quota/cancellation patterns. Withdraw stale registrations on observed
loss, reauthenticate and revalidate on reconnect, and expire authority at its
approved deadline even if the peer is silent. No replay of ambiguous work.

- [ ] Fake-clock tests exhaust backoff/retry/lease boundaries without sleeps;
  a reconnect cannot reuse stale registration or bypass fresh authorization.
- [ ] Revoke while idle, connecting, blocked on credit and actively serving.
  Deny-new-use withdraws selection/renewal but preserves only still-authorized
  existing work within its original policy/deadline. Terminate-active-use cancels
  affected work. Decode Core/federation enforcement semantically, never by numeric
  enum cast. Saturated queues reject at their configured bounds. Confirmed cleanup
  leaves zero owned resources; failed cleanup retains visible ownership and
  prevents takeover rather than claiming success.
- [ ] A lost name/control plane follows approved freshness semantics; it neither
  grants indefinite authority nor silently changes the independent data plane.

### 5. Relay one authorized flow to the configured private origin

**Depends on:** 2–4; **status:** planned. Fold the earlier configurable-target
patch and its detailed tests into this milestone. Adapt
`deploy/isp-federation-poc/origin-connector/main.go`/`main_test.go` as a bounded
forwarding adapter, preserve the legacy v1 fixture behavior, and bind gateway
dispatch to the accepted service registration through the outbound connection.
Only the origin-side configuration contains the backend target.

- [ ] An admitted exact name/port request reaches the configured private literal
  address once and returns the bounded response byte-for-byte through the tunnel.
- [ ] Wrong Host/name/method/path, unauthorized grant and stale registration
  cause zero origin requests; invalid/ambiguous/out-of-CIDR resolution causes
  zero dial. Oversized, incomplete and stalled origin responses fail boundedly.
- [ ] Disconnect after origin receipt does not automatically repeat the request;
  count origin requests and verify stream/credit cleanup. Keep the old fixture
  tests and strict limits intact. Broader HTTP support is outside this milestone.

### 6. Compose the local client, authority and destination runtimes

**Depends on:** 2-5; **status:** closed for the development profile (2026-12-12). Add the small explicit entrypoints
proposed earlier under `client/nbsr-go-client/cmd/` and the destination entrypoint
chosen in milestone 1. Reuse authority, resolution, session and explicit-proxy
libraries. Inject a real clock, configured trust and provider interfaces; keep
test-only providers in the labelled local harness. Preserve demo regression paths.

- [x] An explicitly supplied initial enrollment and fresh authority permit the
  exact service. Proxy binds loopback only. Expired/revoked authority, unavailable
  required validation and stale state keep readiness false after restart.
- [x] Production/pilot mode rejects fixture providers and missing durable signer
  support rather than falling back. No grant/session/credit survives restart.
  This does not claim milestone 9's real identity providers are implemented.

Evidence: [Stage 6 development run](../../reviews/2026-12-12-stage6-live.json). Operational signing, trusted time and customer deployment remain outside this closure.

### 7. Package bounded Docker startup, supervision and diagnostics

**Depends on:** 6; **status:** closed for local development (2026-12-12).

[Isolated KVM verification](../../reviews/2026-12-12-stage7-kvm.json)
completed the development checks on 2026-12-12 at `6a32b6be`. Both matrices
passed 4/4, all eight interruptions passed and all ten projects were removed.
The disposable guest was removed after the evidence disk was verified.

[Two-laptop verification](../../reviews/2026-12-12-stage7-laptops.json)
repeated both matrices and eight interruptions with a relayed gateway.
The additional network detach met the timing limits with relay supervision.
Direct UDP between hosts and silent packet loss remain unverified.

[Four-role evidence](../../reviews/2026-12-12-stage7-closure.json) covers
only disposable Stage 6 fixtures with one shared runtime image. The checks
below apply to that profile. Deployment secrets, persistent provisioning and
operational deadlines remain outside this acceptance.

Add separate single-instance Compose,
Dockerfiles and package lifecycle commands under `deploy/single-instance/`.
Reuse existing supervisor ownership patterns. The connector and private service
share only their required origin-side reachability; the connector dials gateway
egress. No origin host port, Docker socket or credential-bearing health endpoint.
Use approved local image digests, non-root/read-only runtime, bounded resources
and scoped persistent mounts. No build, pull or credential generation on startup.

- [x] Preflight rejects missing images/config/secrets before partial startup.
  Live readiness requires current authenticated registration and authority;
  port/file presence alone does not suffice. Logs redact secrets, bodies and
  private-origin details and have bounded retention.
- [x] In a separately authorized disposable environment, kill each component
  and stop under stalled work. Readiness withdraws and owned processes are
  joined within approved deadlines, with exact zero-survivor counters.
  The earlier 15/5-second timings remain proposals until milestone 1 approves
  consistent application and container deadlines.

### 8. Accept and document the reproducible local package

**Status:** closed for the development profile on 2026-12-13. Stage 9 is next.
The [tested revision](https://github.com/petritbahtiri123/name-based-secure-routing/commit/8f8a2e5c4743bad1527aa7ed34e26029d14685f9)
passed **11/11 hosted CI jobs** across four push workflows.
[Project checks](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/49032240691)
passed 7/7 (Go, Python and Rust on Ubuntu and Windows, plus Node policy).
[Demo Lab](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/49032240796)
passed 2/2, [Performance Lab checks](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/49032240714)
and [extended checks](https://github.com/petritbahtiri123/name-based-secure-routing/actions/runs/49032240759)
each passed 1/1. The authorized Docker trials below supply separate runtime evidence.

[Local two-cycle evidence](../../reviews/2026-12-12-stage8-cycles.json)
covers fresh disposable starts, application network isolation and cleanup.
[Local acceptance](../../reviews/2026-12-12-stage8-local.json) adds four
interruptions, repeated teardown and independent cleanup checks. Go tests
cover wrong name, expiration, saturation, on-disk identity and configuration
rollback with a retained fixture floor.

[Follow-up acceptance](../../reviews/2026-12-12-stage8-kvm.json) records
the corrected connector pin, Docker Desktop and isolated Ubuntu KVM trials,
including the earlier intermittent failure. Use check8 for this revision.
The VM ran all four roles on one host with a public fixture controller.

**Depends on:** 7. **Finish line A** covers the single-host development demo.
Record ownership before execution. Follow the preflight, supplied fixture and
image requirements, readiness checks, request, stop, restart and cleanup
procedure in the
[single-instance README](../../../deploy/single-instance/README.md).

- [x] Complete two start/request/stop cycles with immutable inputs, source,
  image and config hashes. Retain negative outcomes for revoked grants,
  silent origin, dropped tunnel, gateway loss and interrupted startup.
  Component tests cover wrong name, expiry and queue saturation.
- [x] Confirm direct origin isolation and repeated teardown with zero owned
  survivors. Preserve unrelated resources. Windows fixture tests require
  fresh authority after restoring compatible config and reject incompatible
  state without losing identity or lowering floors.
- [x] Verify hosted CI and authorized Docker smoke runs. Record prerequisites,
  cleanup and evidence limits. Missing resources still block execution.

**Open installation and rollback gates for the pilot**

- [ ] Verify a persistent installation with account-bound identity, preserved
  authority floors and package-owned uninstall across real process restarts.
- [ ] Roll back between two real package versions. Require fresh authority
  before use, fail closed on incompatible state and preserve identity, floors
  and unrelated resources. Repeat Stage 8 with the Stage 9 providers.

### 9. Close real identity, provisioning and pilot installation gaps

**Depends on:** 8 and approved deployment/key-provider decisions from 1;
**status:** development device-signing profile complete. Pilot gates remain open.
The selected Windows device target is an Ed25519 token or HSM through
[PKCS#11](../../../deploy/single-instance/README.md#stage-9-device-signing-contract-local-development).
The [post-review Ubuntu SoftHSM trial](../../reviews/2026-12-13-stage9-softhsm.json)
passed all seven named tests with two client restarts and verified cleanup.
The fixture covers enrollment, withdrawal on refresh, signed rotation,
revocation and recovery. Windows file-store concurrency and federation
delegation were tested separately. The client restart fixture used a
parent-retained floor within one guest boot. Keep the following real-provider
and installation criteria open.
The first integration boundary is
[identity.Signer](../../../client/nbsr-go-client/internal/identity/types.go).
[MemorySigner](../../../client/nbsr-go-client/internal/identity/signer.go) is test-only.
[Windows enrollment storage](../../../client/nbsr-go-client/internal/authority/enrollment_state_windows.go)
protects enrollment state independently of the device signing key.

Implement reviewed connector/operator key providers and
explicit service delegation, configured bootstrap/initial-enrollment adapters,
and the native Windows persistent device signer. Reuse DPAPI enrollment-state
storage and transactional idempotency without equating either with key custody.
Select recovery, rotation, account binding and package installation permissions
before integration. Limit the pilot to platforms with verified persistence.

- [ ] Real identity survives two process restarts; wrong-account/corrupt/missing
  state and unapproved issuer fail closed. No plaintext/test/ephemeral fallback,
  auto-enrollment or key regeneration. Concurrent initial enrollment has one
  winner; ambiguous restart cannot create a second authorization.
- [ ] Test rotation/revocation, service delegation scope and recovery without
  leaking keys or lowering authority floors. Service-account/ACL and installer
  tests require explicit machine authorization. Re-run milestone 8 with these
  providers before declaring the pilot package eligible.

### 10. Run and close one bounded customer pilot

**Depends on:** 9. **Status:** development rehearsal complete on Docker Desktop and Ubuntu KVM. **Finish line B** remains open.
[Local evidence](../../reviews/2026-12-13-stage10-local.json) covers six disposable projects, scripted roles and file rollback.
[Ubuntu KVM evidence](../../reviews/2026-12-13-stage10-kvm.json) confirms all six scenarios,
11 distinct grants and cleanup. The two successful matrices used fresh projects.
The [pilot decision record](../../../deploy/single-instance/ADMIN-QUICKSTART.md#regjistri-i-vendimit-pÃ«r-etapÃ«n-10)
tracks outstanding provider, installation, audit and customer approvals.
No customer traffic is authorized. Obtain approval for
the exact customer host, reachable gateway, trust/delegation, one compatible
service, permitted egress and operator responsibilities. Agree finite duration,
request/resource bounds, failure/abort criteria, support owner and rollback
before any traffic. Reuse the local acceptance suite and supplied immutable
artifacts; do not generalize the one-host result to WAN or capacity.

- [ ] Verify actual permitted outbound connectivity without exposing the origin
  inbound; record authenticated readiness and one service delivery. Test an
  agreed tunnel interruption/reconnect, expiry/revocation and bounded stop in
  that topology. Prove no duplicate origin request or residual owned resources.
- [ ] Retain redacted results, versions/hashes, failures, resource maxima and
  cleanup. Operator performs the documented restart and rollback. Close with an
  explicit accept/reject against agreed criteria and a list of limitations.
  Do not call a skipped or partially executed pilot successful.

### 11. Isolated end-to-end development verification

**Closed for the development profile only.** This follow-up leaves the ten
original milestones and the customer pilot gate unchanged.
The [Ubuntu Docker evidence](../../reviews/2026-12-13-stage11-development.json)
covers five data-path containers on three internal networks. One allowed
request reached the origin. Three active revocations prevented dispatch.
Direct access from the workload and both gateways was blocked. Each of four
interruption trials withdrew readiness with one request already pending.
All five projects were removed and their absence was checked independently.

The 16 scenarios include component and restart checks. They do not establish
16 independent end-to-end runs, cross-host isolation or production readiness.

### Optional distribution and work beyond these ten milestones

Registry publication is **not required** for either finish line: approved local
image transfer/import can serve the demo and pilot. If distribution is requested,
add a separately authorized release task after milestone 8 (and use pilot-ready
providers for a pilot release): versioned artifacts, provenance, signing,
secret/license scan, exact registry/digest and credentials approval, then verify
the published digest. Never publish harness secrets or imply a test image is a
production release. This optional task is excluded from the 10-milestone count.

Multiple origins/operators, arbitrary HTTP/streaming, other native platforms,
transparent DNS/TUN, Kubernetes, HA, sustained load and Internet-wide production
hardening remain separate future scopes. No dates or capacity promises are
assigned without evidence. Work sequentially; milestone 1 is the next bounded
deliverable, and each acceptance gate controls the next expenditure.

### One-pass roadmap consistency review

Follow-up approved and completed only at the mock boundary: one fake active-work
fixture now separates dispatch eligibility from active-owner lifetime, using the
two approved enforcement modes. B6/B7 are simulated; B8 rejects wrong enum types
without implementing a decoder; B9 covers stale owners, not future-effective
signed events; B11 is an instance-local latch, not durable revocation. B10 outage
policy remains unimplemented. Both lease/work variants are tested exploratory
fixtures, not two newly approved protocol policies. Accepted chronology already
separates new-use eligibility, admitted-work authorization and bounded drain.
The remaining model gap is mapping Permission.expires and renewal/completion grace
to those existing meanings; do not reopen transfer continuity as a new decision.
Wire-role/proof mapping and exact existing-purpose credential binding remain
integration decisions.
No stage count changes; no real trust, wire ID, credential or runtime change.

Reviewed once against the recovered direction and inspected repository evidence:
outbound topology and service authorization are owned by 1/3; lifetime and quota
failures by 4; safe origin access by 5; fixture separation by 6/9; side-effect-free
config by 2; supervised packaging by 7; reproducibility/rollback by 8; real
identity and customer authorization by 9/10. Dependencies are forward-only.
Historical patch numbering, child-connector topology and stale CI blocker are
explicitly superseded above. Milestone 8 permits labelled supplied test identity;
milestone 10 requires verified real providers. Optional publication is outside
the count. No runtime tests or deployment were performed for this roadmap edit.


### Local lifetime correction after publication

The historical Permission.expires gap described above is now corrected in the
mock: separate admission/active bounds, explicit finite profile-labelled grace,
and same-owner work renewal without replay. The removed lease_bounds_active
switch is historical test evidence, not a remaining real-policy choice.
125 local tests pass; see docs/reviews/2026-10-10-connector-lifetime-separation.md.
This patch remains uncommitted and is distinct from published c7abbc44's seven
successful CI jobs (run 38067741432). Stage 1 remains partial, 0/10 complete.
Real connector proof/purpose/credential mapping, profile provenance, outage-event
classification and runtime integration remain open. No next stage is authorized
by a passing mock test; no publication is included in this local iteration.


### Offline adapter follow-up

The next bounded stage-1 adapter slice is implemented locally: existing bilateral
COSE/authorization evidence feeds a one-owner fixture; existing federation outage
results gate new use separately from active work. Fresh exact-context recovery,
finite drain, dependency-scoped simulated incidents and failed cleanup are tested.
174 local tests pass with independent review clear; see
`docs/reviews/2026-10-10-connector-federation-adapter.md`. This remains uncommitted,
not a runtime connector authority implementation. Real identity/role mapping,
profile provenance, authenticated event delivery and shared ownership are still
required. Stage 1 remains partial; 0/10 complete. No next stage or publication.


Stage-1 review checkpoint: 13 additional mock tests now pass, 187 total; no model
code change. See `docs/reviews/2026-10-10-connector-stage1-checkpoint.md` for exact
coverage and the five remaining runtime/specification bindings. 174-test baseline
evidence is retained. Stage 1 partial, 0/10 complete; no next task or publication.


### Concrete CRP-1 proposal delivered for stage-1 review

The CRP-1 section in `docs/protocol/connector-outbound-profile.md` now specifies
candidate closed message bodies, exact exporter domain/context, live ownership,
correlation/idempotency, bounded leases and categorized deadline provenance,
verified-event dispatch boundary, errors, stream roles and proposed interfaces/files.
`docs/protocol/connector-registration-v1-vector-proposal.json` enumerates 24 finite
cases; it is a design inventory, not generated/verified wire conformance evidence.
Registration action, carrier/message IDs and any needed ALPN remain unallocated;
no registry or frozen authority changed. This is the concrete draft for approval,
not another request to prepare it later.

User direction accepts one service first with extensibility. Configuration and
core owner/quota/dependency operations are service-keyed; the outer first-slice
limit is one enabled service. A second-service pure-fixture criterion proves
isolation without enabling multi-service runtime or adding a plugin framework.
Unknown wire changes reject; changed fields/rights/proof semantics need a new
reviewed profile version. Existing service bytes remain stable when capacity is
expanded through separately approved configuration/capability work.

Decisions D1-D3 cover exact delegated right plus restrictive key pin, dedicated
exporter/correlation and one-owner failure handling, and explicit bounded profile
limits. Narrow direction approval is not numeric allocation or protocol activation.
Stage-1 final acceptance still requires those exact decisions, allocation review,
executable success/negative vectors and independent conformance checks. Current
187-test evidence remains unchanged; stage 1 partial, 0/10 complete. Runtime is
stage 3 and later; no implementation, credentials, commit or push in this draft.

### Approved offline CRP-1 execution checkpoint

The subsequent user approval covers D1-D3 offline specification/vector work only.
The CRP-1 pure coordinator/codec and a 24-scenario executable mapping now exist at
`nbsr/connector_registration_offline.py` and
`vectors/connector-registration-v1/manifest.json`. Final focused/neighbor result:
338 passed, zero failed/skipped, including a fresh rerun of the previous 187-test
scope. Node independently validates retained byte/transcript/exporter fixtures;
it does not independently execute the Python lifecycle scenarios.

The original proposal and earlier evidence are historical, not overwritten.
Service-keyed pins, ownership and dependency isolation remain explicit. No
registration lease is applied as a universal application/download timeout.
The offline four-operation no-eviction bound exposes an unresolved long-lived
replay-retention decision; it is not a new production reconnect policy. Registry
allocations, authenticated registration/event producers, production policy and
final stateful/wire conformance remain gates. Stage 1 partial; 0/10 complete.
See `docs/reviews/2026-10-10-connector-registration-offline.md` and `.json` for
failed regressions, reviewed fixes, exact source/artifact hashes and validation
limits. No live trust, networking, credentials, deployment, commit or push.

### October 11 reviewed local checkpoint

Five offline/development fixes and a fresh 19-case Go/Rust loopback pass are
recorded in `docs/benchmarks/OVERNIGHT_ROBUSTNESS_2026-10-11.md`. Latest scoped
results are Python 436 passes, Go 28 top-level passes, and Rust 23 passes plus
one default live ignore. Explicit live execution passed all 19 cases, with child
reap and UDP cleanup confirmed. This supersedes the earlier no-rerun checkpoint
for current-source loopback evidence only; historical records remain unchanged.
Stage 3 remains partial, with real authority/revocation and timers unproven.
