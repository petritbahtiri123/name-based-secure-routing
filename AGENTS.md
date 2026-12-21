# NBSR agent guidance

The isolated Stage 3 conformance crate uses `connector-storage-fixture` and the
opt-in `connector-conformance` feature, never `benchmark-harness`. Its reviewed manifest/lock hashes are
registered separately in `scripts/verify_wp8_repository_safety.py`; dependency
changes require reviewing those pins without changing the frozen transport inputs.

Start with the current task's verified checkout and authority. Use the
[handoff template](docs/agents/HANDOFF.md) before transferring work; a checkout
name or old checkpoint does not identify the active experiment owner.

## Read only the relevant area

The durable rules below apply to every task. Before changing an area, read its
applicable requirements in [area guidance](docs/agents/AREA_GUIDANCE.md), using
the matching heading. Paths in that document are repository-root-relative.
Do not load unrelated histories or evidence archives for orientation.

| Area | First focused check or reference | Required context |
| --- | --- | --- |
| SPHERE pacing | Focused checks in the existing methodology | [SPHERE paced diagnostics](docs/benchmarks/SPHERE_PACED_2026-10-19.md) |
| Lifecycle/admission | `tests/performance/test_b3_accept_window.py`, `tests/performance/test_linux_native_lifecycle.py`; commands below | [Admission](docs/benchmarks/B3_ACCEPT_WINDOW_DIAGNOSTIC.md), [close diagnosis](docs/benchmarks/B3_CLOSE_REASON_DIAGNOSTIC.md) |
| Connector mock model | `tests/test_connector_control_model.py` and named neighbors | [Area guidance: Project CI](docs/agents/AREA_GUIDANCE.md#project-ci) |
| Offline connector configuration | `deploy/single-instance/test_validate_config.py` and connector neighbors | [Area guidance: Single-instance offline configuration](docs/agents/AREA_GUIDANCE.md#single-instance-offline-configuration) |
| Development Go/Rust connector | Focused commands in `interop/nbsr-go-peer/connector/README.md` | [Area guidance: Connector development-only Go/Rust slice](docs/agents/AREA_GUIDANCE.md#connector-development-only-gorust-slice) |
| CI profiles | `docs/CI.md` and the affected `tests/ci/` contracts | [Area guidance: Project CI](docs/agents/AREA_GUIDANCE.md#project-ci) |
| Federation/registration/authority fixtures | Exact tests and neighbors under the matching area-guidance heading | [Area guidance](docs/agents/AREA_GUIDANCE.md); preserve historical pins and fixture-only limits |

Some tracked references may be absent in a sparse checkout. Check exact tracked
paths and skip-worktree flags before treating absence as a broken reference; do
not restore files or change sparse settings merely to follow this table.

These are navigation aids, not execution authorization. Verify the environment,
cache, command effects and resource bounds below before running any check.

## Scope and working method

- Follow the current task's authorization. This file does not authorize publication,
  infrastructure activation, dependency downloads, or security-setting changes.
- Inspect `git status --short` and `git branch --show-current` before editing.
  Preserve unrelated tracked and untracked work. Never use broad cleanup or staging.
- Work sequentially on the smallest evidenced problem. Start with relevant source,
  tests and the current evidence record; expand context only to resolve a specific gap.
- Add a focused regression for behavior changes, inspect the diff, and perform one
  scoped correctness/security review. Do not repeat expensive checks without a reason.
- Before every push, include the change's relevant tests in the applicable CI
  workflow/profile and verify that CI selects and collects them. Add or update
  CI wiring in the same change when needed; do not defer it to a separate CI task.
  Record the selection/collection check and actual test results in the handoff;
  an unexecuted check is not a pass. Preserve existing execution/resource gates.
- Keep diagnosis, implementation, measured results and hypotheses distinct. Report
  failed checks and incomplete validation. Commit, push and merge need task authority.

## SSH commit signing on the Windows workstation

For authorized commits, use the existing NBSR signing key with per-command Git
configuration. From the verified repository root in PowerShell:

```powershell
$signingKey = Join-Path $env:USERPROFILE '.ssh/id_ed25519_nbsr_signing'
git -c maintenance.auto=false -c gpg.format=ssh -c "user.signingkey=$signingKey" commit -S -s -m "Describe the change"
if ($LASTEXITCODE -ne 0) { throw 'Signed commit failed; do not push.' }
```

`-S` creates the SSH signature; `-s` adds the DCO sign-off required by
`CONTRIBUTING.md`. A sign-off alone does not satisfy verified-signature rules.
The key file can be used without a running SSH agent. Do not print or copy its
private contents, generate a replacement key, or change global Git/security settings.

Before pushing, verify the new commit with `git verify-commit HEAD`, using
per-command `gpg.format=ssh` and `gpg.ssh.allowedSignersFile` pointing to a
trusted allowed-signers file. If a temporary file is needed, create it from the
independently checked local `.pub` key and expected signer identity, then remove
only that task-owned file. Never derive trust from the commit being verified.
A signature header alone is not verification. Local verification and GitHub's
Verified status are separate checks; report a remote signature-rule bypass rather
than calling it verified. Signing or verification failure blocks the push.

Stage only explicitly authorized paths. This procedure does not authorize a
commit or push, rewriting published commits, amend/rebase of shared history,
force-push, or changing repository protection rules.

## Architecture and sources of truth

For direction, scope, milestone or readiness decisions, start with the
[project direction guide](docs/architecture/project-direction.md), then read the
linked authoritative sections and current evidence for the affected area. Reuse
context already checked in the task; routine small edits do not require rereading
the whole architecture or roadmap. The guide does not replace frozen contracts
or grant execution authority.

- `README.md` and `CONTRIBUTING.md`: overview, setup and contribution checks.
- `docs/architecture/NBSR_Protocol_Vision_V3.6.md`: architectural direction;
  `docs/protocol/status.md`: implementation and evidence scope. Read only relevant
  sections and verify status claims against code and retained evidence.
- `docs/protocol/`: frozen protocol decisions and terminology. Do not rewrite an
  approved contract, weaken authentication, or add fallback to make a test pass.
- `crates/nbsr-transport/`: Rust/Quinn transport, authentication and session boundaries;
  `src/bin/benchmark_support/`: benchmark-only lifecycle helpers.
- `nbsr/`, `services/`, `gateway/`, `policy/`, `verifiers/`: Python reference behavior,
  service/gateway integration, policy and authorization components.
- `vectors/` and `tests/`: deterministic protocol artifacts and regression coverage.
- `scripts/performance/`, `tests/performance/`, `docs/benchmarks/` and
  `evidence/performance/`: benchmark execution, validation, methodology and evidence.
  For admission work start with `docs/benchmarks/B3_ACCEPT_WINDOW_DIAGNOSTIC.md`;
  for close diagnosis use `docs/benchmarks/B3_CLOSE_REASON_DIAGNOSTIC.md`.

## Setup and focused checks

The explicitly selected `scripts/trust_admission_offline.py` composes Option C
with exact trust-bundle bytes for local fixtures only. Run its module without
arguments to check retained artifacts and run
`python -m pytest -q -p no:cacheprovider tests/federation/test_trust_admission_offline.py`
for the adapter. `--write` regenerates only its separate public-test fixture.
Keep historical threshold artifacts unchanged. Provenance, session authentication
and witness/transparency obligations are simulated, never runtime authority.
See `docs/reviews/2026-11-26-trust-admission-offline.md` for the approved limits.

Run commands from the repository root using an existing provisioned environment.
Check `pyproject.toml`, `constraints/dev.txt`, `constraints/runtime.txt` and the
crate's `Cargo.toml`/`Cargo.lock`. Rust uses edition 2024. Verify installed tools
and cache locations before building; do not silently install a toolchain.

Python metadata permits `>=3.12,<3.15`. README distinguishes recorded 3.12/3.13
test coverage from permitted 3.14. A focused check does not establish a fully
tested version matrix; preserve that distinction when reporting validation.

For an explicitly authorized fresh Python setup, the repository's documented command is:

```sh
python -m pip install --constraint constraints/dev.txt -e ".[dev]"
```

For the lifecycle/admission area, focused checks are:

```sh
python -m pytest -q -p no:cacheprovider tests/performance/test_b3_accept_window.py tests/performance/test_linux_native_lifecycle.py
python -m ruff check --no-cache scripts/run_b3_v2.py
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --features benchmark-harness --jobs 2 --test handshake
cargo fmt --manifest-path crates/nbsr-transport/Cargo.toml --check
```

Before Cargo commands, set `CARGO_TARGET_DIR` to the existing verified cache for
that platform. Reuse cached dependencies; an offline cache miss is not permission
to download. Run the exact regression first, then relevant neighboring checks.
`CONTRIBUTING.md` lists broader Python/Rust and vector checks for changes that need
those gates; do not run every repository-wide or deployment check for a small fix.
Demo/bootstrap scripts can regenerate credentials and start/build infrastructure;
read their effects and confirm they are within the task before running them.

## SPHERE two-endpoint operations

For a client/server SPHERE allocation, start with
`docs/benchmarks/SPHERE_CLIENT_SERVER_HANDOFF_2026-10-17.md` and recheck its source
snapshot against the deployed build. Keep reported results separate from verified
run evidence. A co-located controller changes measurement scope; the local Linux
watchdog does not prove remote cleanup or guard peer resources. Require independent
run-owned endpoint containment and original aggregate limits before execution.
Do not overwrite historical three-node or archived NOT_RUN records to imply success.

## Bounded local experiments and evidence

- On constrained development machines, default to at most two build jobs. Require
  at least 8 GiB free before a build; stop below 6 GiB or after 2 GiB disk growth.
- Bound each build/trial to 120 seconds including cleanup, stopping work by
  95-105 seconds. Use a supervisor that terminates the owned process tree/container,
  preserves logs and verifies cleanup. Never extend a failed run silently.
- Use a small controlled regression and a 16-client paired check before a justified
  larger run. Record every changed workload parameter and keep before/after tests
  otherwise identical. Explicit one-slot admission remains a comparison control.
- For slow host evidence collection, the lifecycle coordinator has an opt-in
  `--archive-collection` mode. See `docs/benchmarks/NATIVE_ARCHIVE_COLLECTION.md`;
  keep full archive inventories and the original live/offline outcomes distinct.
- Retain exact commit plus dirty-patch/source and binary hashes, commands, fixture
  identity, limits, result cardinality, failure markers and ownership counters.
  A base commit alone does not identify binaries built from uncommitted changes.
- Never weaken validators, discard failed attempts, substitute zero cleanup counts,
  or confuse handshake/admission failures with later close/ACK failures.
- A single-host Docker pass does not prove multi-host/WAN behavior, sustainable
  capacity, maximum throughput or production readiness. A 16-client pass does not
  establish a 4096-client fix. More admission slots are not a capacity guarantee.
- Read archive indexes/manifests and selected entries; preserve archives and avoid
  bulk extraction. Machine-specific restore indexes and task checkpoints can be
  outside this checkout: locate them from the task and verify their current state.
- Clean up only resources created by the task. Preserve existing images, volumes,
  caches and unrelated containers. Do not publish private keys, tokens or raw secrets.

## SPHERE SSH from the connected laptop

- Use the existing Windows OpenSSH aliases: `ssh nbsr-client` and
  `ssh nbsr-server`. Inspect the current user SSH config first; these aliases
  already route through `nbsr-xdc` and `sphere-jump`. Do not remove ProxyJump
  or assume the private VM addresses are directly reachable from Windows.
- Run from the connected laptop, not the cloud workspace. A successful Jupyter
  login does not establish workstation SSH or CLI authentication. Start with a
  bounded read-only hostname check using the existing identity and host-key checks.
- For authorized administrative work after logging into the test VM, use
  `sudo -i` (lowercase i). This does not authorize security-setting changes.
- If SSH fails, preserve the exact error and execution environment. Distinguish
  socket/connect failures from authentication failures and tool denials; do not
  bypass a denial, regenerate credentials, or alter network settings as a retry.
- Reachability and a generic process-name scan do not prove prior run cleanup.
  Verify the exact run receipts/process identities before another measured run.
  Do not overlap live dashboard collection with measurement until its transport
  and resource overhead satisfy the existing measurement gates.

## Maintain this guidance with the change

When a change alters setup/test commands, repository layout, verified workflows,
resource limits or evidence interpretation, update the relevant `AGENTS.md` and
related documentation in the same change. Verify referenced paths and commands;
state validation limits instead of claiming unrun success. Preserve useful nested
guidance and historical negative evidence.

When a milestone or its evidence boundary changes, update the affected status
record and the direction guide's milestone/source pointers in the same change.
Keep historical results and approval records intact; link the scoped successor
evidence and record remaining gates rather than promoting a fixture to readiness.

Keep durable rules here. Put transient run IDs, current worktree status and test
counts in an evidence record or task checkpoint, not routine edits to this file.
Review guidance relevance before finishing; do not rewrite it when nothing changed.
This is a per-change maintenance workflow, not a scheduled task.

Project `.codex` settings are not required for this guidance. Do not modify global
instructions, model settings, approval/sandbox/network permissions or credentials
as part of documentation upkeep. Codex loading behavior is described in the
[official AGENTS.md guide](https://developers.openai.com/codex/guides/agents-md/);
other agents may need explicit loading and have different instruction precedence.

## Isolated connector Docker fixture

The connector's opt-in Docker restart fixture is documented in
`interop/nbsr-go-peer/connector/README.md`. Only that isolated test mode permits
an explicitly pinned private IPv4 endpoint instead of loopback. Keep Docker
logging disabled for private fixture pipes, retain exact synthetic bindings,
require scenario-specific cleanup evidence before confirmation, and preserve all
existing resource guards. It does not activate runtime trust or READY.
For `--first-stop kill`, preserve the exit-137/PID-zero/no-OOM and removed-network-
endpoint checks. Never substitute a graceful Go cleanup marker after SIGKILL;
Gateway must retain the exact owner/ticket until distinct supervisor confirmation.
The `--first-stop network` variant changes only the trial Connector's attachment
to its trial network. Require unchanged process identity through disconnect/connect;
restored connectivity alone must not confirm cleanup or imply registration recovery.
For `--first-stop auto-network`, both local coordinator/socket cleanup and exact
Gateway ticket confirmation must precede the next fixture/session. The private
prior-session receipt is synthetic test IPC only; require unchanged Connector PID
and StartedAt across recovery and retain the default coordinator's no-reuse rule.
Automatic fixture runs allow at most five cycles/six sessions. Preserve each
cycle's ownership/receipt evidence and the existing 120-second cleanup-inclusive
bound; do not silently extend runtime or infer unbounded recovery from this trial.

## Development authority clock arithmetic

The R1.4 local anchor ledger is `scripts/connector_anchor_local.py`; its focused
checks are `tests/federation/test_connector_anchor_local.py` with
`test_local_history_sqlite.py` and `test_inclusion_persistence.py` in that directory.
It reuses the serialized storage interface in a dedicated local SQLite store;
never point it at an existing inclusion database or auto-commission on lookup.
Commit data escapes only after the transaction completes. Supplied gateway identity
is not TLS authentication; no signed receipt, independent custodian, private-path
adapter, gateway WAL/PENDING journal or production readiness follows. Preserve the
existing backend and historical rollback/uncertain-write evidence unchanged.

`connector_initial_time` is a separate test-only R1.5 bootstrap target. It reuses
the existing canonical CBOR, exact COSE signature verifier and clock interval
arithmetic. Its public deterministic signatures and `SuppliedInitialTimeTrust`
do not establish M1 provenance, qualified NTS, runtime entropy or registration
readiness. Run the focused target offline under the existing resource guards and
`tests/ci/test_connector_initial_time_selection.py`; Rust CI selects it explicitly.
Keep the historical 41-test VM profile unchanged; it does not cover this new target.

The development authority's R1 interval arithmetic is in
`crates/nbsr-transport/src/connector_clock.rs`, included by the existing
`connector_authority` integration target. Run that focused target with the
existing offline cache/resource guards. Supplied observations exercise integer
bounds and the existing failure latch only; they do not authenticate NTS, clock
qualification, bootstrap time or runtime readiness. Keep the original measurement
instant across reads; never reset age to make an interval pass.

## Pinned two-VM runner

The pinned positive two-VM runner is `interop/nbsr-go-peer/connector/vm_pair.py`;
local-only checks are `python -B -m unittest discover -s
interop/nbsr-go-peer/connector -p test_vm_pair.py -v`. Its adjacent README defines
overlay preparation and artifact provenance for base `38f485cf`. Default checking
and `--prepare` never contact VMs; `--run-vm` requires separate task authorization.
Preserve the historical SPHERE runner/artifacts, exact positive test selection,
synthetic-authority label and unconfirmed cleanup after missing remote receipts.
Local Python/mock passes do not prove compiled overlay or two-VM interoperability.

The same runner's explicit `--authority-tests` mode uses a separately hashed
`rust-authority` binary and checks the 41 native authority tests on each VM,
including all seven R1.5 regressions. This is component evidence with supplied
inputs, not cross-VM interoperability or real clock qualification. Record the exact
source commit plus transport/embedded-vector patch and build-input hashes; a manifest is not build
attestation. Keep default checks local, retain remote exit/cleanup requirements,
and run the adjacent `test_vm_pair.py` contracts selected by Go CI. The test target
embeds its existing public request bytes so no VM source checkout is required.

## Local Demo Lab

The separate P1 two-relay fixture is documented in
`docs/demo/p1-cross-gateway-telemetry.md`. Its explicit command is
`python scripts/demo/cross_gateway_telemetry.py`; focused tests are
`tests/demo/test_cross_gateway_telemetry.py` with `tests/test_name_relay.py`.
It opens only task-owned ephemeral loopback listeners and creates temporary
encrypted test-key files. Keep the 45-second cancellation deadline plus bounded
8-second cleanup (53 seconds total), real service-side
counts and closed public trace fields. Keep trace IDs local to each component;
only the test collector joins observations, with no on-wire trace identifier.
Each gateway runs in its own supervised subprocess; verify distinct identities,
zero remaining resources and reaped exits before success. It is a live Python
relay fixture, not a Core/Federation or production gateway claim. Do not
wire it to either Lab, VMs or benchmark controllers, or rewrite historical demo
evidence. Missing/failed cleanup must remain unconfirmed.
Always attempt gateway shutdown/reaping in `finally` even when client TLS close
fails or is cancelled; bound that close and preserve the failed trial outcome.
`--format terminal` presents measured public results in colored boxes. Interactive
output defaults to this view; redirected output and `--format json` remain raw
JSON. Keep expected policy/connect rejection visually distinct from a failed
test, and never expose private IPC diagnostics.

For `tools/demo-lab` and its setup/launcher wrappers, read
[Local Demo Lab guidance](docs/agents/AREA_GUIDANCE.md#local-demo-lab).
Historical demo verification pins remain separate from current-source receipts.

The read-only Demo Lab `status` command inventories recovery markers only;
absence never establishes cleanup, liveness or readiness. Preserve marker contents
and reconcile owners before restart. See the focused status checks in area guidance.

Dashboard lifecycle failures must attempt owned coordinator and HTTP socket cleanup;
socket closure alone never establishes scenario cleanup or permits lock removal.
Close the dashboard listener before potentially slow coordinator cleanup; preserve
cleanup attempts and uncertainty even when either operation fails.
A worker surviving the shutdown join must report cleanup uncertainty and retain UI
ownership for reconciliation; do not equate launcher failure with process exit.
A failed or interrupted shutdown join/worker inspection also leaves cleanup
unconfirmed; retain ownership and preserve the original failure for diagnosis.
Dashboard cleanup joins share one monotonic budget; expiry-thread survival or
inspection failure retains UI ownership. A wait budget is not a process-exit guarantee.
Track HTTP shutdown helpers before start and inspect all within the shared cleanup
budget; any surviving or uninspectable helper keeps UI ownership unresolved.
Permit at most one retained HTTP shutdown-helper attempt per server session;
reject repeats without discarding ownership, including after a failed start.

The isolated Docker harness `--cleanup-failure` option requires one auto-network
cycle. It injects a synthetic Gateway cleanup callback error, retains ownership
through explicit retry, rejects the stale ticket and withholds the next fixture
until exact successful confirmation. Preserve the bounded failed/retry-pending
observations; this is not evidence of a real backend cleanup failure.

The local anchor receipt verifier reuses canonical CBOR and COSE verification in
`connector_anchor_local.py`, with the same focused anchor tests. Supplied role,
clock window and retained floor are explicit inputs, not authenticated deployment
provenance. Preserve request/challenge binding, exclusive expiry, monotonic
attempt deadlines, single-use acceptance and rollback rejection. A verified
conflict receipt never authorizes publication. This synchronous verifier does not
provide network deadlines, namespace scheduling or a runtime clock adapter.

`LocalHistoryStorage.create/open(..., journal_mode="wal")` explicitly selects
WAL/FULL for the connector persistence prerequisite; existing callers retain
DELETE/FULL by default. Opening an existing database never converts its mode.
Keep the matching mode on reopen and retain WAL/SHM sidecars while active; copying
only a live main DB is not a valid backup. Focused checks remain
`tests/federation/test_local_history_sqlite.py` with inclusion-persistence and
connector-anchor neighbors. The WAL tests use bounded, reaped local child exits;
they prove process-exit recovery, not power-loss durability or runtime authority.

`scripts/connector_publication_local.py` provides
local R1.4 journal sequencing over the existing explicit WAL/FULL adapter. Run
`tests/federation/test_connector_publication_local.py` with anchor/receipt, SQLite
and inclusion-persistence neighbors. Its mandatory semantic verifier is supplied;
fixture callbacks do not authenticate governance or bootstrap. Keep immutable
pending bytes, exact receipts, finalized history and deferred negatives; refuse
capacity exhaustion without eviction. Reconciliation never yields READY. Fresh
source-history recovery and publication-time checks remain separate obligations.

R1.1 source proof prerequisites are in `scripts/connector_source_authority.py`.
Run `tests/federation/test_connector_source_authority.py` with transparency,
COSE and CBOR neighbors. Reuse the existing leaf/inclusion/consistency algorithms;
source-acceptance payloads are their own exact leaves, not revocation-record leaves.
Keep cut/acceptance roles and keys separate, complete assigned-domain joins bound
to one commissioning/scope, exact same-cut bytes immutable, and retained heads
independent of publisher input. Supplied assignments and trusted UTC are not M1
provenance. Receipt inclusion proves no original issuer authority or absence of
omitted updates; do not turn these results into READY or a registration permit.

The R1.2 status-history verifier is `scripts/connector_status_history.py`; focused
checks are `tests/federation/test_connector_status_history.py` with source-proof,
publication-journal, COSE and CBOR neighbors. Preserve exact retained withdrawal
bytes beyond delivery-signature expiry, gap-free revisions and original effective
times. `StatusConflict` identifies authenticated same-revision disagreement; the
runtime must durably latch scope unavailability, not treat it as a retryable miss.
This pure verifier supplies neither persistence nor typed event dispatch and never
authorizes a registration. Supplied trust/retained state do not prove commissioning.

The local publication journal now atomically retains verified status history,
deferred withdrawal bytes and a companion conflict latch in its dedicated WAL
store. Run the status-history and publication-journal tests with SQLite/anchor/
inclusion neighbors. Malformed unsigned/unbound replies must not create a conflict
latch; authenticated conflicts must survive reopen and later valid replies.
Verified-update persistence failure blocks that instance, including lost commit
completion. A false `status_unavailable()` is not READY: complete rollback-tail
recovery, fresh authority and typed runtime dispatch remain mandatory.

Publisher withdrawal polling uses `PublicationJournal.poll_publisher_effects`.
It only narrows new-use eligibility; do not feed it into the owner-revocation
scheduler, whose drain/termination semantics differ. Preserve original effective
times and durable observed-effect markers. An uncertain interval crossing the
boundary blocks new use without claiming a newly certain effect. Returned due
observations are idempotent, not a positive permit or a background dispatch loop.
Keep the existing control-model and authority-timer neighbors in focused checks.

R1 paired currentness evidence is checked by `scripts/connector_currentness_pair.py`.
Use its adjacent federation test with source/status/transparency/COSE/CBOR neighbors.
Require explicit R1 wrapper selection, independent publisher/status keys, exact
request/state/proof pairing and retained log heads. Source-declared negatives and
future refs must remain represented in State; publisher issue time covers every
domain. A PairedWireEvidence is not governing authorization or a permit, and its
expiry is only an upper cap. Inner governance, durable floors/negative observations,
transport budgets and final owner revalidation remain separate required checks.


R1.3 first-import sequencing is `scripts/connector_bootstrap_local.py`; run
`tests/federation/test_connector_bootstrap_local.py` with publication/anchor/SQLite
neighbors. It uses supplied commissioning and mandatory semantic/persistence
callbacks, not a full M1 verifier. Independent pristine proof must consume a
namespace reservation; missing files never imply first boot. Failed external or
reference persistence retains pending state, with no registration permission.
Only exact durable context/anchor confirmation permits COMMITTED_BLOCKED. Keep
successor/recovery and original governing verification outside this bounded
first-import path; tests with mock callbacks do not establish their correctness.


The development-only positive genesis join is
`scripts/connector_registration_composition.py`. Run its federation composition
suite and `tests/federation/test_connector_stage3_local_flow.py` with bootstrap,
source/status/pair/publication/anchor and signed-registration neighbors. Reuse the
existing Coordinator for final owner/revision/time checks. All six explicit source
domains and exact original signed governing artifacts must match; source signatures
cannot override governing checks. Negative/event-bearing candidates are rejected
by this bounded join, not interpreted as revocation or allowed to clear existing
effects. Its test channel, clock, exporter and custodians remain fixtures. Preserve
sparse-checkout missing-vector failures and verify exact Git blobs in a temporary
materialization instead of overwriting excluded files or weakening tests.


`scripts/connector_normal_revocation_local.py` joins the approved normal-v2
Repository verifier/store to the existing offline owner timer. Run its federation
test with revocation-inclusion-v2, inclusion-persistence and timer/model neighbors.
Require exact supplied scope/target and context/dependency bindings; capture the
timer revision before storage. Retain verified negatives before dispatch, keep
original effective time and record identity on retries, and preserve failed-cleanup
ownership. This bridge supports only the existing two typed model modes; it adds
no controller/emergency proof profile or runtime authority. Extending normal-only
inclusion requires a separately approved successor, not an edit to frozen parents.


R2 is the explicitly selected local successor implemented in
`scripts/revocation_inclusion_all_modes.py`. Use
`python -m scripts.revocation_inclusion_all_modes --profile nbsr-federation-revocation-inclusion-dev-v2 --check`
and `tests/federation/test_revocation_inclusion_all_modes.py`, with old inclusion,
persistence, normal-dispatch and threshold neighbors. Keep the default profile,
old registries/vectors and signatures unchanged. Reuse the shared inclusion engine
and snapshot coordinator; never select a profile from untrusted incoming bytes.
R2 snapshots require explicit Repository/decode profile selection and distinct
state types. `deliver_r2` preserves the existing timer's two typed modes, record
identity/effective time, revision capture and retained cleanup ownership. R2's
controller identity/operator/target/scope assignment is an independent supplied
fixture, not a signer self-claim. Emergency remains nonterminal deny-only for at
most 300 seconds. Runtime/live remain false; this is not native provider closure.

M1 bootstrap import now checks R1 package structure and internal role/source,
clock and transport joins before callbacks or storage. Reuse the signed-flow
fixture for lifecycle tests; an empty governance fixture no longer passes.
These checks do not authenticate role authorization, commissioning provenance,
clock qualification or the general evidence dependency graph. The mandatory
governance verifier remains responsible for those independent checks.

The local M1 genesis bridge reuses `verify_bootstrap_genesis` in the existing
registration composition module. Bind package artifacts and source/status roles
to independently supplied inputs before invoking the existing signed genesis
verifier. Its genesis-only path rejects negative/pending seed records; it cannot
replace commissioning provenance, typed revocation or general bootstrap recovery.
Run the signed Stage 3 flow with bootstrap/composition and signed-authority tests.

The explicit `connector-commissioning-local-test-v1` selection verifies the
existing signed-flow test commissioning approval and separate delivery envelope
using an independently supplied public key. Exact reference bytes and closed
role/source/time/oscillator fixture leaves must resolve; extra evidence rejects.
Its two-step approval excludes the completed package digest. These local labels
are not protocol allocations, deployment qualification or a runtime trust source.
Reuse the signed Stage 3 flow tests; do not duplicate the signature verifier.

The test-only native initial-time verifier also returns a retained
`VerifiedInitialTime` measurement via `accept_measurement`. Its fields remain
private: repeated interval reads keep the original measurement timestamp and
drift policy; rollback, expiry or stale confidence latches that object off.
The existing one-shot `accept` API uses the same signature/semantic path. This
object is not a provider-wide clock latch, commissioning proof or positive permit.
Run the existing `connector_initial_time` target and its CI-selection regression.

The native authority target now optionally binds an independently supplied
initial-time test role once. Installed opaque measurements must match CID, Scope,
kid, public key, validity and drift policy exactly. Signed-clock entrypoints
recheck time at event verification and application; caller-supplied-clock APIs
reject after binding. Replacement must first validate the retained measurement
at the replacement time; it cannot conceal an unpolled confidence gap. Clock
failure remains provider-wide even when a fresh measurement is supplied. Run
`connector_authority` and `connector_initial_time` separately under the existing
bounded offline supervisor. This is still supplied-test-trust negative enforcement,
not native M1 provenance, R2 support or positive registration readiness.

## Native connector storage prerequisite

The test-only `connector_storage` target requires explicit
`--features connector-storage-fixture`. It uses pinned optional rusqlite with
bundled SQLite and the existing Python history slot/schema names. Run
`cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1 --test connector_storage`
under the existing cache/resource supervisor. The dependency is absent from default
features; hosted Rust CI selects this target explicitly. Its tests use disposable
caller-owned roots and cover WAL/FULL, transaction rollback, writer contention and
uncertain-commit latching. They do not establish private-path/ACL provisioning,
independent rollback custody, power-loss durability or a complete native provider.
Do not enable SQLite in benchmark/runtime features or update historical source
authority pins merely to admit this development prerequisite.

## Native Stage 3 local composition

The optional `connector-storage-fixture` feature belongs to the isolated
`crates/nbsr-connector-stage3` conformance package, with its own lockfile. It reuses
transport source/test helpers without adding SQLite to the frozen transport
manifest or lockfile. Never refresh historical authority pins for a test dependency.
It also selects the authority target for native composition. Run the existing supervised offline Cargo command with
`--test connector_storage --test connector_authority`. Shared temporary-root and
public deterministic signing helpers are in
`crates/nbsr-transport/tests/support/connector_stage3_fixture.rs`. Retained native
fixture bytes are independently checked by
`tests/federation/test_connector_native_fixtures.py`, included in python-protocol.

`connector_source.rs` and `connector_currentness.rs` authenticate supplied source
cuts, acceptance receipts and paired publisher/status responses. The closed
`connector-commissioning-local-test-v1` profile in `connector_bootstrap.rs` binds
independent fixture approval/delivery evidence; `connector_genesis_provider.rs`
reuses existing native KAR/NOR/direct-delegation verification for first-generation
registration. Seal supplied trust and all used signer metadata across bootstrap
and later calls. Advancing observation time does not permit replacing trust.

`connector_publication.rs` now understands the existing status watermark format.
It preserves original signed withdrawals, future boundaries, authenticated conflict
latches and deferred negatives atomically with the primary journal. Never discard
or silently migrate either slot. Anchor finalization stays recovery-only; the
owner adapter rechecks current authority, durable state, clock and anchor freshness
at REQUEST/PROOF. Restart requires fresh signed time and anchor reconciliation.

R2 selection is explicit and separate from legacy normal enforcement. Controller
1/1, normal 3/5 and emergency 2/5 reuse the same owner/event/cleanup path; emergency
remains nonterminal deny-only for at most 300 seconds. Exact event evidence can
be retained before effects in the local composition fixture. The existing native
revocation proof horizon remains empty-to-one or one-to-two leaves. These fixture
passes do not authorize a runtime export or a VM trial. The explicit registered-R2
constructor binds the original CRP-1 REQUEST pair inventory and currently supports
KAR targets. Do not rewrite that inventory into the historical negative harness's
map representation or broaden the native proof horizon.

`interop/nbsr-go-peer/connector/vm_pair.py --stage3-tests` is a distinct native
conformance profile on each host, not cross-host authority interoperability. Its
`vm_pair_stage3.py` manifest binds dirty/untracked source bytes, binaries and exact
unfiltered test inventories. Default invocation validates artifacts locally;
`--run-vm` still requires separate authorization. Keep the historical positive and
R1.5 profiles distinct. Every sequential worker clears the prior completion marker;
cleanup requires worker exit and an empty task-owned fixture directory, then verifies
staging absence. Never recursively erase unexpected fixture leftovers to report
cleanup success. Run adjacent `test_vm_pair.py` from this Git worktree, because
historical overlay tests need pinned Git objects; exported snapshots lack them.
Native fixtures remain supplied-test trust. First-generation/KAR-target conformance
is not generic successor publication, deployment commissioning or Stage 3 closure.

The separate `connector_stage3_live` target reuses the commissioned fixture and
Go coordinator for opt-in registration/renewal and R2 control trials. Select
`vm_pair.py --composed-case <case>`; default is local manifest validation, and
`--run-vm --evidence <new-directory>` requires task authorization. Keep component
inventories separate from the one selected live test. Both workers must report
exact owner/socket cleanup before the retained gateway ticket is confirmed.
The only VM bindings are the existing test pair; never use wildcard binding for
this profile or log the private fixture handoff. This is control transport, not
the Stage 5 private-origin relay.

`connector_commissioned_fixture.rs` shares fixture assembly across live control,
process-exit recovery, old-backup restore and pending-R2 publication tests. The
R21 fixture explicitly selects `connector-commissioning-local-test-v2`, whose
signed source leaves bind canonical artifact allowlists. Keep v1 bytes/defaults
unchanged; v1 cannot authorize the R2 source extension. The bounded negative
successor retains original verified packages and never restores eligibility.
Retrying PENDING requires a fresh authenticated anchor read. SQLite page-quota
tests establish actual SQLITE_FULL without filling a host disk. Process exit
and logical backup restoration do not establish VM power-loss durability or
independent production anchor custody. Check new and historical fixture bytes
with `tests/federation/test_connector_native_fixtures.py`.

Historical trust-admission fixture source hashes remain snapshots. Its reproduction
check pins the whole original fixture and compares every artifact/semantic output;
only the explicitly reviewed R2 helper/provenance-checker sources may differ from
that snapshot. An unreviewed source change still rejects. Do not regenerate the
historical fixture to update its provenance. CI fetches/checks both separate Cargo
lockfiles; the frozen transport manifest and lockfile must match their original pins.


## Local Connector expiry/reconnect fixture

The opt-in `reconnect-after-expiry` case in the existing `connector_stage3_live`
target is loopback-only and uses the existing Go worker. Follow the connector
README for bounded execution and `NBSR_STAGE4_OUTPUT=text|json`; no VM runner
extension is implied. Default tagged Go and native storage CI suites collect the
deterministic regressions automatically. The one-second lease is an explicitly
named in-memory fixture, not a regenerated vector or changed contract. Retain
exact gateway-instance cleanup binding and unrounded signed-time lower bounds;
reconnect cannot clear revocation or failed-clock latches. Control-plane passes
do not establish native active-work/credit handling or whole Stage 4 closure.


The local registration/work bridge lives in the Go client session package under
`connector_development`. Run `go test -race -tags connector_development ./internal/session`
and `go vet -tags connector_development ./internal/session` from
`client/nbsr-go-client`, plus default session/proxy neighbors. CI selects tagged
client-session test/vet explicitly. Its supplied registration/work inputs and
wire helpers are fixtures, not native signed admission or a production permit.
Preserve the independent application-authority barrier, pre-reservation and
final-commit gates, retained registration generation/time/denial floors, and
failed-close ownership. Deadline-capable development clocks arm one timer per owner
for registration expiry and the next work bound. Clock-only fixtures poll explicitly.
The blocked-read timer regression runs with the tagged `./streamclient` tests. Revoke
all affected stream I/O before potentially blocking cleanup; do not release an
in-flight opener's pending ownership before it returns. No runtime constructor
installs this local gate, and no transport registry pins change.

The opt-in native reconnect harness accepts `NBSR_STAGE4_WORK_TEST`, a separate
same-platform client-session test worker. It correlates verified native owner
observations through private fixture IPC and waits for work cleanup before native
retirement. This proves local composition, not cryptographic stream authorization
or application QUIC delivery. Keep the default component tests separate from the
opt-in worker and retain both worker exit/socket/owner cleanup evidence.


Stage 4 local R2/work composition reuses the native signed-event verifier and the
optional client-session test worker. Pass only semantic verified effects through
private fixture IPC; reject unknown/numeric labels. Keep application admission
connecting distinct from pre-registration connection phases. Temporary source
outage withdraws eligibility without inventing revocation, but must preserve any
prior revocation latch, time floor and original work bounds. Test configured
pending/stream caps as well as credit exhaustion. Local fixture composition does
not install a runtime gate or establish authenticated application-event delivery.


The Stage 4 composed fixture obtains Service ID and canonical name only after
native NOR/request verification, then derives the Core ServiceDigest from the
canonical name. Keep the verified immutable identity separate from current owner
eligibility and application authority. Go checks it with the existing resolution
canonicalizer/digest helper before the development binding. Never hash Service ID
as a substitute or equate the two 32-byte identities. This private fixture IPC is
still not a runtime permit. Regressions: native_verified_service_name_binding_is_not_a_registration_permit
and TestDevelopmentNamedRegistrationRejectsMappingDrift, plus tagged session race
and the existing opt-in native R2/reconnect matrix.


The opt-in Stage 4 QUIC work worker is built from the existing Go demo module's
`internal/client` package with `connector_development`. Use only the local reconnect
case and `NBSR_STAGE4_QUIC_WORK_TEST`, never together with NBSR_STAGE4_WORK_TEST.
Run tagged streamclient/session race and default streamclient neighbors when
changing this composition. Preserve production constructor defaults. Its injected
clock and synthetic credential window are fixture-only; application/registration
expiry must remain independent. Real QUIC payload and P2D decoding do not prove
full Core destination admission or authenticated registration-to-work delivery.
Keep actual socket-rebind, child-exit, temporary-PKI absence and owner counters
as cleanup requirements; asynchronous driver release needs a bounded probe.


## Stage 4 local gateway admission composition

The isolated `connector_gateway_admission` target in `crates/nbsr-connector-stage3`
uses the unchanged transport crate as a path dev-dependency. Its test-only adapter
joins the exact native registration owner/currentness/time with existing Core-v1
RouteGrant signature and PoP verification before candidate channel reservation.
Run the target with `--features connector-storage-fixture --locked --offline`,
first filtered by `gateway_admission::`, then the complete target under the existing
resource supervisor. Check the named fixture with
`python -B -m scripts.check_connector_gateway_route_fixture --check`.
The fixture uses existing public Core test keys and does not replace frozen vectors.
Supplied issuer/session/destination mapping is development authority. These checks
are synchronous component composition, not authenticated HELLO, federated-v2,
credited P2D delivery, deployed authority, or Stage 4 closure. Keep those gates open.


## Guarded Connector P2D local successor

`accept_credited_session_stream_guarded` reuses the existing destination P2D path.
Its synchronous guard is acquired after the full preface under the session lock;
retain native ownership through credit/stream commit, release before network I/O.
Lock order is session then native authority. Guard callbacks must not reenter the
session or await. The original entry point still has its original Core-only scope.
The Connector composition must explicitly select the guarded entry point.

Opt-in loopback tests are in the isolated `connector_gateway_admission` target:
`-- connector_p2d:: --ignored --nocapture --test-threads=1`. They require task
authorization for local sockets and temporary test PKI, plus the existing resource
supervisor. `connector_p2d_transport` includes the original credited transport
integration suite without copying its implementation. Run it with one test thread.
The proposed authority successor is
`docs/reviews/2026-12-01-connector-p2d-authority-successor.json`; it is not active.
Historical registries remain immutable. Until a reviewed source commit and new
selector are authorized, current-source authority checks must not be advertised as
passing for the changed adapter. Local Core-v1 development evidence is distinct
from federated-v2, real commissioned authority, VM evidence and Stage 4 closure.

## Connector explicit-bind candidate (inactive)

The opt-in `connector-conformance` feature exposes `connector_connect_from` for
local conformance testing without `benchmark-harness`. Focused command:
`cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-conformance --jobs 1 --test connector_connect -- --test-threads=1`.
Use the existing platform cache and cleanup supervisor. Test sockets/PKI still
require task authorization. The new feature does not authorize VM execution.
The source/build draft is `docs/reviews/2026-12-11-connector-connect-from-authority-successor.json`.
It is inactive: historical current-source and isolated-package pins intentionally
remain unchanged and do not accept these candidate bytes. Do not refresh them or
select this draft to obtain a green gate before a separate activation review.

## Stage 4 split-process local and VM profile

The explicit-bind successor selects source commit
`77033aafe1a7fbea92d97bc10f3878f6c8570209` in
`docs/protocol/registries/core-v0.2-connector-connect-overlay.json`.
`assert_connector_connect_core_overlay` is the current selected-source check;
historical validators/registries keep their original pins. The earlier review
JSON retains its pre-commit draft fields plus a separate activation record.
This source authority is not commissioning or production runtime authority.

`interop/nbsr-go-peer/connector/vm_pair_stage4.py` reuses vm_pair supervision for
three development workers. Local mode uses Go registration, Rust source and Rust
gateway processes, with named authority/time fixtures. Build the existing live
target with `connector-storage-fixture,connector-conformance`. Rust source/gateway
worker tests are ignored unless explicitly selected; do not include them in an
unconfigured `--include-ignored` run. Existing ordinary/loopback targets remain.
The dedicated connector_connect regression is selected by the Rust CI profile.

`vm_pair.py --stage4-case <case>` validates a per-case manifest locally by default.
Only `--run-vm` contacts the configured hosts; this needs separate task authority.
Its preflight requires the known unprivileged identity, x86_64, 1 GiB available RAM
and 1 GiB /tmp space per VM before staging. Retain strict SSH host checks, exact
binary hashes and each of three completion receipts. Never remove staging when
any worker lacks its exit receipt. Do not forward active-work fixture IPC as
runtime authority. Local test success does not prove VM or Stage 4 closure.

The opt-in active-stream cases in the existing Stage 4 VM runner are
`pair-r2-controller`, `pair-r2-normal`, `pair-r2-emergency` and
`pair-disconnect`. Use the same approved VM pair and bounded supervisor.
The native registration verifier and Go stream owner share the client VM and
exchange fixture observations over private local IPC. Only ephemeral client TLS
material and the allowlisted responder endpoint cross the management channel.
The credited application stream crosses the VM network. Keep the private
handoff out of evidence. Check the two worker exits, both UDP ports and both
staging roots. A peer-issued QUIC connection close with an application error
tests remote disconnect; keep silent network loss and host failure separate.

The Stage 4 saturation and outage pair profiles use the same runner. For a local
two-process rehearsal use the loopback invocation in
`interop/nbsr-go-peer/connector/README.md`. Keep the 4-pending/8-stream fixture
limits separate from client defaults. Require all 64 peer credit slots, the
exact active-work deadline, rejected stale outage and retained signed R2 effects
in their respective cases. Retain the worker exit and UDP cleanup receipts.

## Connector Stage 5 local relay

For the opt-in single-request origin adapter and the isolated QUIC/TCP
matrix, follow `deploy/isp-federation-poc/PRIVATE_ORIGIN_FIXTURE.md`.
Run the standalone Go files explicitly. Keep the backend target on the
origin side. Judge denial and replay from the TCP sink counts, including
when the adapter reports a failed completion. This development fixture
uses an internal Docker network, private test PKI and logical lease time.

The opt-in Stage 5 pair supervisor is `interop/nbsr-go-peer/connector/vm_pair_stage5.py`.
Follow the split fixture instructions in the same document. Keep the local
matrix as the prerequisite and require separate VM authorization before using
`--verified-local`. Preserve the private handoff and report cross-host relay
separately from gateway-local HELLO/P2D and client-local origin TCP.

## Connector Stage 6 development client

Use the Stage 6 section in `deploy/isp-federation-poc/PRIVATE_ORIGIN_FIXTURE.md`.
Keep the explicit development client on service.example:8443 throughout.
Retain the historical Stage 5 HTTP fixture separately. Require both direct Go-to-Rust QUIC and
Connector QUIC for the Stage 6 pair. Keep temporary TLS handoffs off logs. Never
interpret a fixture pass as a deployed client or commissioned authority.
Use `--stage6 --profile development --enroll-initial` for v3. Preserve the v1 fixed-proof
record. Only the exact public Core test session seed may be staged by v2.
Require a fresh gateway challenge, rejection of a stale proof, separate
operator shutdown and failed admission on restart without the operator.
Do not enable pilot or production through this supervisor.
Build both development commands against the exact go-stage6 worker hash.
Keep v2 VM evidence historical and require matching v4 local receipts before
any separately approved v4 VM run. These commands launch fixture roles only.
Use original Git bytes for connector_gateway_route_development.json on both roles.
The --local-restart matrix is local only. Keep its two process generations
separate from the single-pair receipt and the real-clock rejection control.
The Stage 6 current-grant test is a separate local-only HTTP/2 and Rust
verification control. Follow PRIVATE_ORIGIN_FIXTURE.md for the explicit
native check. Keep the test issuer seed out of pair artifacts and VM lists.
A registered gateway time-window rejection is required with the old epoch.
The separate stage6-local-current-v1 profile uses scripts/stage6_local_current.py
and --local-current with a fresh digest. Keep it local, preserve v4 and the
original signed vectors, and never widen the 24-second currentness window.
See deploy/isp-federation-poc/PRIVATE_ORIGIN_FIXTURE.md for the paired and
native controls. Only the positive pair proves HTTP delivery.

For stage6-signed-matrix-v1 use the separate --signed-matrix procedure in
PRIVATE_ORIGIN_FIXTURE.md. Require matching local evidence before an authorized
VM run. Keep RouteGrant signing on the controller, send only signed fixtures,
and check all three R2 modes after stream admission and before origin dispatch.
A gateway 403 requires zero observed origin connections and requests. Preserve
the 24-second window, worker exit checks and both host cleanup receipts.

For stage6-live-development-v1 use the procedure in PRIVATE_ORIGIN_FIXTURE.md.
Keep the test device pin and issuer roles explicit. Require a separate enrollment
process, checked identity and generation floor, new authenticated HTTP freshness,
on-demand issuance and post-admission R2 delivery. Never reuse an old signed
matrix receipt. Use the fixed per-role bundle only for this profile and verify
each remote digest before execution. The Linux test snapshot lasts for one
supervised run. It cannot replace a production signing or storage provider.

## Stage 7 single-instance development trial

Use deploy/single-instance/package.py and the adjacent README for the bounded
local Compose profile. Preflight checks pinned fixture inputs and an existing
local image. The check and completed trial always have ready=false. Preserve
the offline validator and require separate authorization for fault injection.
Run the adjacent test_package.py and test_validate_config.py with the original
registration vectors and the connector test_vm_pair suite. The split address
profile inside Compose never authorizes SSH. Keep the per-role mounts separate.
Verify all four role exits and the project inventory after each interruption.
Use one new receipt per trial. An origin kill loses final sink accounting.
The shared Dockerfile and supervisor require a separately pinned local image.
For isolated guest checks retain both matrices, per-project postflight
and a verified off-guest receipt before disposal. Compare grant hashes over
decoded wire bytes on both sides. A hash of hex text is a different value.
Readiness events and 5/15-second test limits apply only to this fixture.

## Stage 8 two-cycle checks

Run the offline package and config tests together with the original Git vectors.
The python-core profile includes both suites. The opt-in cycles and accept commands in
deploy/single-instance/README.md require an authorized local Docker trial.
Keep owner records ahead of creation, preserve failed receipts, and require
a live listener plus routed success when checking direct network isolation.
Use the Go HTTP runtime fixture for configuration rollback and enrollment
version checks. Keep the retained test floor separate from deployment state.
The accept path also verifies repeated teardown and bounded fault handling.
Disposable projects cannot prove a durable restart or image rollback.
Use check8 with the separately pinned development connector for cycles and
accept. Preserve the Stage 7 check/trial artifacts and the original receipts.
A normal remote QUIC close can precede context cancellation. Always wait for
connection termination before advancing registration or releasing ownership.

## Stage 9 device signer checks

Use the PKCS#11 device contract and offline Go commands in
deploy/single-instance/README.md. Run the Windows process restart tests with
the original core-v0.2 vectors, development federation registry and connector
gateway route fixture. Keep the private key behind identity.Signer. A fixture
probe and retained test floor do not verify a token, account or pilot install.

The Stage 9 Linux software-token test requires connector_development and
softhsm_fixture together. Follow the disposable guest procedure in
deploy/single-instance/README.md only with explicit authorization. Never
initialize a host token. Check the exact test inventory locally with the
README command before repeating a guest trial. Keep the pinned module, original development
registry, skip rejection and cleanup checks. Two process restarts with
fixture state cannot establish hardware custody or persistent installation.

## Stage 10 local simulation

Follow deploy/single-instance/README.md for simulate10. Reuse check8,
the original artifacts and all Stage 8 interruption and cleanup guards.
Run the package, config and connector test_vm_pair checks with the original
Git fixtures. Retain both matrices and failed attempts. Role events model
responsibilities only. A temporary file rollback cannot qualify a customer
installation. Keep pilot authorization false and the external audit open.

## Stage 11 two-session development fixture

Follow deploy/single-instance/README.md for the opt-in stage11 action.
Keep the three new artifact pins separate from the Stage 6/8 inventories.
The worker uses the demo module replacements and the authority package
compiler path mapping to the worker directory for the federation registry.
A blanket -trimpath on the worker breaks that lookup. Check the ingress
receipt before outbound grant issuance and retain all failed trials.
Client and A share a process. The DNS gate runs on the controller.

For the separate SPHERE profile in deploy/single-instance/README.md use
`--stage11-split` only with the live development matrix. Require a verified
local result from the same binaries, runner and DNS fixture. The Compose
pins above still describe the original same-process client. Process
separation alone does not establish private origin isolation. Record a
direct access control separately, even when all four routed cases pass.

For the isolated five-container Stage 11 trial, use the separate Linux
worker selection documented in deploy/single-instance/README.md. Keep
the original package and pair pins unchanged. Require independent workload
completion, deny direct origin access from all three non-Connector roles
and retain pending request counts on interruption. Run the connector
test_vm_pair, package and Stage 11 DNS tests plus the tagged wirepeer
tests. A skipped container-only test in a host run needs separate evidence
from the isolated workload. Keep machine-specific SSH launchers outside Git.

The selective development diagnostic has two distinct modes. Only the
explicit --full runner uses the Rust destination and a registered Connector.
See docs/reviews/stage11-selective-ingress.md. Apply the conformance patch
only in a disposable source snapshot. Preserve historical transport pins.
Keep both policy controls, exact remote reset, post-decision frames, the
single-owner check and verified cleanup. This is a test issuer and a
one-use stream admission probe, not production credential invalidation.

For the remote selective trials see docs/reviews/stage11-selective/remote/README.md.
Keep the SSH-relayed cross-host results separate from direct UDP preflight
and retain the initial SPHERE cleanup failure with its recovery receipt.
