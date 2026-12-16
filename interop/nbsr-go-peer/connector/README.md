# Connector development fixtures

> See the [implementation and evidence map](../../../docs/implementation-evidence.md) for the December 2026 status and evidence. Statements below that leave Stage 3 open describe earlier checkpoints or production readiness. The later Stage 3 closure was for a named development fixture only.

This is the approved **code-only, in-memory**
`connector-registration-development-v1` slice. All Go source requires the
`connector_development` build tag; no runtime imports it. Its location in the
existing interop module permits reuse of the strict internal CBOR codec without
an import-boundary bypass or frozen dependency change. Production client
integration remains future work. The Rust modules compile only inside the two
new integration tests and are not exported by the transport library.

The separate registry is
`docs/protocol/registries/connector-registration-development-v1.json`.
ALPN is `nbsr-connector-dev-1`, connector envelope version is 1, and REQUEST,
CHALLENGE, PROOF, ACCEPT, REJECT, WITHDRAW use 24576 through 24581 respectively.
`CONNECTOR_REGISTER=24576` is a connector-local register/renew action; it grants
no publication, delegation, routes or application admission. Core/Federation
registries and signer purposes 14/6/11 remain unchanged.

Independent Go/Rust codecs consume the same 25 retained vectors: 6 accepted,
19 rejected. These are byte/schema checks, not live session interoperability.
Go takes explicit Clock, Dialer, Peer and Authority fixtures. Rust takes an
explicit service/principal policy, clock sample, authority receipt/revision
provider and transport fixture. Missing authority fails closed. Failed cleanup
retains ownership and cancellation blocks further messages before cleanup.

The one-service Rust owner permits one registration and two connection slots,
four completed results and one pending operation, with constant-size counters
and current-acceptance state. Go permits three explicit dial attempts with
fixture backoff of one and two seconds. A coordinator cannot reconnect or reuse
its session; a new coordinator requires a fresh session after cleanup.
Explicit `Poll`/`poll` drives timer cleanup. Retry keeps the original request,
ID and deadline with a new directional sequence; ACCEPT recovery requires a
prior proof transmission. Renewal retains the handle, checks the prior digest
and cannot resurrect expiry. There is no application-work implementation here.

Tests use labelled non-TLS exporter bytes and synthetic authority receipts.
Callbacks are not real verifiers, clocks or event producers. The cleanup adapter
below exercises asynchronous confirmation and cancelled waits, not real transport
cancellation. The test-only byte comparison is not a reviewed production crypto
primitive. No sockets, credentials, installed trust, origin traffic, readiness
state or durable storage are present.

Run from the repository root with provisioned caches, offline settings and the
AGENTS.md bounded supervisor/resource limits (at most two workers):

```text
go -C interop/nbsr-go-peer test -tags connector_development ./connector ./internal/cbor -count=1
go -C interop/nbsr-go-peer vet -tags connector_development ./connector
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --features benchmark-harness --jobs 2 --test connector_control --test connector_registration
python scripts/generate_connector_development_vectors.py --check
python -m pytest -q -p no:cacheprovider tests/protocol/test_connector_development_vectors.py tests/protocol/test_connector_registration_vectors.py tests/protocol/test_cbor.py
```

Set `CARGO_TARGET_DIR` to the verified existing platform cache before Cargo and
`PYTHONPATH` to the repository root for the generator. Exact commands, failed
attempts and final hashes are in the dated development review. Stage 3 remains
partial: authenticated transport composition, real authority provenance, real
backend timers/cleanup and independent live Go/Rust exchange remain outstanding.

## Asynchronous cleanup fixture adapter

`CleanupPeer` adapts a prompt, nonblocking callback backend to the existing
`Peer.Close()` contract. One private attempt remains owned until its callback
confirms success or failure. Pending/failure returns an error, so the serialized
coordinator keeps its peer/registration and rejects replacement or resumed proof.
After successful notification, the caller invokes `Coordinator.Close()` again
to apply confirmation. Callbacks never mutate the coordinator.

`WaitCleanup(ctx)` uses a channel notification; cancellation/deadline stops only
the wait. It never assumes the backend stopped or that quota is free. A failed
attempt needs explicit `RetryCleanup()`; pending work cannot be retried. Attempt
identity and first-result retention reject stale and duplicate callbacks. The
adapter creates no goroutine, timer, socket, retry loop or new deadline policy.
The injected backend must return promptly and retain/cancel its own resources;
this fixture does not prove a real backend will complete within a time bound.
Coordinator/start calls remain serialized; callbacks and waiters may be concurrent.

This reuses the existing terminal-before-cleanup and exact-owner rules. It does
not change deny-new versus terminate semantics, active-work grace, Rust cleanup,
or reconnect policy. The deterministic tests include cancellation while waiting,
controlled timeout, late/duplicate callbacks and failed-close ownership retention.

## Rust asynchronous cleanup composition

The test-only `connector_cleanup.rs` adds `CleanupTicket` for the existing Rust
gateway. `begin_cleanup` makes the exact connection terminal and retains its
ticket and owner/quota. A synthetic backend can complete a cloned ticket; that
callback only records the first result and notifies waiters. Repeated begin calls
return the same ticket, not a new backend dispatch. Dispatch and any backend-owned
resources remain the injected caller's responsibility.

Dropping `ticket.wait()` or selecting a caller-supplied deadline never releases
ownership. `finish_cleanup` checks the current private attempt, full session and
existing owner handle/generation before applying confirmed success. Failed
confirmation retains ownership; `retry_cleanup` returns a new ticket only after
an exact failed attempt. Stale/duplicate callbacks cannot release a later owner,
including after numeric connection-ID reuse. Synchronous close, expiry polling
and termination cannot bypass an outstanding ticket.

The waiter registers its notification before inspecting the retained result,
avoiding lost wakes. No worker, busy loop, timer, new backend deadline or active-work
grace is introduced. Rust/Go composition here remains synthetic; neither proves
actual transport termination or authenticated registration. See the consolidated
`docs/reviews/2026-10-10-connector-stage3-code-checkpoint.md` for exact validation,
uncommitted inventory and remaining runtime gates.

## Pinned two-VM positive runner (local preparation only until authorized)

The separate `vm_pair.py --authority-tests` profile runs the existing native
`connector_authority` integration-test binary on each VM. It is a component
regression check with supplied test inputs, not cross-VM traffic or authenticated
clock/source qualification. The positive registration profile below is unchanged.
Build the target offline with the existing cache/resource supervisor and place its
executable at `<artifacts>/rust-authority`. Its public request fixture is embedded,
so execution does not require the build machine's source path. Check the portable
binary locally without a source mount before any authorized VM execution.

From the repository root, with a new artifact/evidence directory:

```text
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts <artifacts> --authority-tests --record-artifacts
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts <artifacts> --authority-tests
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts <artifacts> --authority-tests --run-vm --evidence <new-evidence-directory>
```

Only the last command contacts VMs and still needs task authorization. The manifest
binds the base commit, tracked transport/embedded-vector patch and binary hash; it is an
operator build declaration, not build attestation. Preserve the full build-input
inventory and patch with evidence. Untracked transport sources reject. Do not
record a manifest for a binary built from different bytes. Source edits invalidate
the manifest. The runner requires all seven named R1.5 regressions, a 41-test
success summary and zero process exits on both hosts. It retains the shared
95-second work/120-second cleanup deadline and verifies remote worker exit receipts
before removing only the exclusive staging directory. Unknown worker diagnostics
are never copied to the public log. Missing receipts leave cleanup unconfirmed.
The local `test_vm_pair.py` contracts are selected by the existing Go CI profile;
CI does not run SSH or the VM mode.

`vm_pair.py` adapts the retained SPHERE `run-pair.py` and `test_overlay.py` for
`38f485cf332480e919b38f26abe9901a800e7a80`. It reuses the current Go/Rust test
workers, synthetic authority, registration/renewal and retained cleanup checks.
The historical runner and binaries are not modified. This is one positive
Connector-to-Gateway case, not the P1 two-gateway service demo or a real authority
provider. Docker restart/network/reconnect modes are not enabled by this runner.

Local checks from the repository root (no SSH, sockets, keys or worker execution):

```powershell
python -B -m unittest discover -s interop/nbsr-go-peer/connector -p test_vm_pair.py -v
python -m ruff check --no-cache interop/nbsr-go-peer/connector/vm_pair.py interop/nbsr-go-peer/connector/vm_pair_overlay.py interop/nbsr-go-peer/connector/test_vm_pair.py
```

Local overlay preparation requires a checkout whose HEAD is the exact pinned SHA:

```powershell
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo <pinned-checkout> --prepare <new-overlay-directory>
```

This writes only two source copies into the new directory. It never edits the
checkout. For a later authorized Linux build, apply those copies to an isolated,
fully materialized checkout at the pinned SHA. Keep the two overlay changes
unformatted so their exact normalized hashes remain reproducible. Use the existing
Go `connector_development` worker build and Rust `connector_loopback` target
documented below, with the existing offline caches, two-job/disk/deadline guards.
Do not run the tests while building. No build or VM pass is established by the
Python checks. Keep build logs and source inventory with the resulting artifacts.

Place `go-connector`, `rust-gateway` and the pinned
`vectors/connector-registration-development-v1/request.cbor` in one artifact
directory outside the build source tree. Then record the declared build inputs:

```powershell
python -B <runner-checkout>/interop/nbsr-go-peer/connector/vm_pair.py --repo <overlaid-build-checkout> --artifacts <artifact-directory> --record-artifacts
python -B <runner-checkout>/interop/nbsr-go-peer/connector/vm_pair.py --repo <pinned-checkout> --artifacts <artifact-directory>
```

Recording requires exactly the two expected tracked source edits and refuses to
overwrite a manifest. Checking validates the base, source/overlay hashes, all three
artifact hashes and exact request fixture bytes. Transfer checks keep the validated
manifest hashes; changed local files cannot redefine the expected remote bytes.
The manifest is an operator
declaration, not cryptographic proof of which sources produced a binary; it cannot
replace retained build provenance. Old retained SPHERE binaries must not be relabelled.

Only a separate, explicitly authorized invocation with `--run-vm --evidence
<new-evidence-directory>` contacts the existing `nbsr-client`/`nbsr-server` aliases.
It pins the historical host/eth1 identities, keeps strict SSH host-key validation,
uses unique private staging and selects only
`isolated_go_rust_control_registration`. Confirm topology and resource headroom
before authorizing that invocation. It does not configure routing or other services.

Work and cleanup share monotonic 95/120-second budgets. Remote workers have GNU
timeout guards; a remote exit receipt is required before removing a started
worker's staging. Lost SSH/receipt or failed local reap leaves cleanup unconfirmed;
the result retains the unique staging path for later authorized reconciliation.
Do not infer remote death from killing the local SSH process. Timeouts are failure
limits, not evidence of successful cleanup under a disconnected host.

`result.json` and `redacted.log` retain only validated public events, safe error
classes, provenance and cleanup outcome. Private fixture stdout is forwarded in
memory; arbitrary worker output and stderr are not persisted. This intentionally
limits failure diagnostics. A future VM run must retain failed receipts as well as
passes. `ready` always remains `NOT_ESTABLISHED`.

## Explicitly authorized loopback integration

`loopback_test.go` and Rust `tests/connector_loopback.rs` compose the development
coordinators with real quic-go/Quinn TLS 1.3 on IPv4 loopback only. The Rust test
is ignored by default; the Go worker skips without its parent-only environment.
No production module imports these test adapters. They retain separate connector
ALPN/exporter domains without changing the frozen Core transport.

With explicit permission for local sockets and temporary test certificates, first
compile the Go worker to a task-owned temporary executable, then set
`NBSR_CONNECTOR_GO_TEST` to its absolute path and run the ignored Rust test:

```text
go -C interop/nbsr-go-peer test -tags connector_development -c -o <temporary-executable> ./connector
cargo test --locked --offline --manifest-path crates/nbsr-transport/Cargo.toml --features benchmark-harness --jobs 2 --test connector_loopback -- --ignored --nocapture
```

Use the AGENTS.md resource guards and process-tree supervisor for each command;
build sequentially. The current-machine commands, supervisor source and all failed
attempts are retained with `docs/reviews/2026-10-10-connector-loopback.json`.
The harness generates one-hour Ed25519 test PKI in memory, passes only child-needed
material over stdin, and installs no trust or credential files. Never retain stdin,
private keys or TLS exporter output. Public process IDs/socket endpoints are evidence.

Authority and revocation remain exact-bound synthetic fixtures, and authority time
is the explicit logical sample 100; TLS certificate validity uses the real clock.
The test proves local control interoperability, not purpose-14 authorization,
signed registration delegation, verified event delivery, production timers, origin
access or Stage 3 closure. The existing deterministic callback/drop tests remain
separate evidence for stale/duplicate completion and failed ownership retention.

Final ACCEPT is acknowledged by the child's control-stream FIN before teardown.
Go closes its transport (joining its reader/handlers) and owned socket before owner
release. Rust waits endpoint idle, drops it, reaps the child and observes UDP socket
release before confirming its retained cleanup ticket. Deadline/forced-kill failure
is not a successful cleanup result. No automatic reconnect or active-work grace is
introduced by this control-only harness.

The development Go coordinator now latches an observed owner expiry in its
retained eligibility state through owner lookup, renewal begin and pending retry.
Rolling a fixture clock back cannot restore that expired acceptance. Ownership
remains retained for explicit cleanup. A subsequent observed-time floor additionally
rejects backward/out-of-range injected clock samples across coordinator paths,
including pending retry and authority callbacks; clock recovery cannot clear its
stop latch. This is still no application-work deadline or real clock provider.
Evidence is in `docs/reviews/2026-10-11-connector-go-expiry.md` and the successor
`docs/reviews/2026-10-11-connector-go-clock.md`; the older loopback binary/run
remains historical and was not rerun for this correction.

The Rust development gateway similarly observes supplied time at attach, handle
and poll. Backward/out-of-range time latches admission off across that serialized
fixture gateway while retaining connections and owner. Direct confirmed cleanup
and exact existing async tickets remain usable; later time cannot reopen admission.
See `docs/reviews/2026-10-11-connector-rust-clock.md`. This is not a live timer.

### October 11 reviewed local checkpoint

Five offline/development fixes and a fresh 19-case Go/Rust loopback pass are
recorded in `docs/benchmarks/OVERNIGHT_ROBUSTNESS_2026-10-11.md`. Latest scoped
results are Python 436 passes, Go 28 top-level passes, and Rust 23 passes plus
one default live ignore. Explicit live execution passed all 19 cases, with child
reap and UDP cleanup confirmed. This supersedes the earlier no-rerun checkpoint
for current-source loopback evidence only; historical records remain unchanged.
Stage 3 remains partial, with real authority/revocation and timers unproven.

## Explicit isolated Docker restart fixture

`docker_trial.py` runs two fixture sessions against one retained Rust Gateway
instance and endpoint. It stops and starts the same Go Connector container;
this is supervisor-driven process restart, not automatic coordinator reconnect.
Both sessions use logical authority time 100 and the same exact-bound synthetic
verifier. Only the expected fixture connection/session IDs vary. No protocol,
production authority, READY or application traffic is enabled.

Build Linux `connector-test` from this Go package with `connector_development`,
and `gateway-test` from Rust's `connector_loopback` integration target, using
provisioned offline caches and the AGENTS.md resource supervisor. The runtime
script does not build and uses `--pull=never`. Supply an existing compatible image:

```text
python interop/nbsr-go-peer/connector/docker_trial.py --image <verified-local-image-id> --artifacts <absolute-worker-directory> --evidence <new-absolute-evidence-directory>
```

The opt-in Rust test is `isolated_docker_connector_restart` (ignored by default).
Default Go/Rust loopback behavior remains unchanged. Docker mode pins one private
IPv4 endpoint, uses an internal network without published ports, read-only binds,
dropped capabilities and bounded containers. Generated test PKI crosses only
private attached stdin/stdout pipes in supervisor memory; Docker logging is
disabled. Never enable raw pipe capture or persist the private fixture line.

The Go worker handles SIGTERM through coordinator cleanup and reports socket
release. Rust retains an ineligible owner and pending cleanup ticket after remote
close; only the supervisor's observed zero exit plus Go cleanup marker permits
exact ticket confirmation. Those confirmations are test orchestration, not a
real authenticated backend-completion provider. The second fresh session must
reach generation 2 while Gateway StartedAt and Connector container ID stay fixed.
Both stops and final Gateway socket release are checked. Work stops by 95 seconds;
cleanup and inventory reconciliation must finish within 120 seconds.

Run `TestDockerAddressOptIn` and the existing connector/CBOR neighbors after edits.
Retain every failed trial, source/binary hashes, redacted logs and cleanup receipt.
Stage 3 remains open; registration at real authority is not established.

Add `--first-stop kill` for the abrupt-death variant. The first accepted Connector
receives `docker kill --signal SIGKILL`; the second session still stops gracefully.
Require exit 137, PID zero, no OOM, no Go graceful-cleanup marker and removal of
that container's network endpoint. Gateway observes QUIC idle timeout, retains an
ineligible owner/pending ticket, drains its connection and requires the distinct
supervisor `CONFIRM_KILL` before releasing ownership. A process-exit observation
is not a Go cleanup callback; local Go state after SIGKILL is unobservable.
Restart remains supervisor-driven with a fresh session on the same Gateway.
Keep graceful and killed evidence separate; this does not prove instantaneous
failure detection, durable crash recovery, real authority or production readiness.

`--first-stop network` disconnects only the accepted Connector from its task-owned
Docker network, waits for Gateway QUIC timeout/retained ownership, then reconnects
the same running process at its original IP. Container ID, PID and StartedAt must
remain unchanged. During a two-second post-restoration observation, Gateway must
receive no new QUIC connection and retain the same ineligible owner/pending ticket.
This bounded observation is not proof of indefinite absence of reconnects.
Network restoration does not authorize cleanup confirmation. The supervisor then
explicitly stops the original process, verifies graceful cleanup and confirms the
ticket, before restarting with a fresh session (generation 2). Distinguish restored
Docker connectivity from restored registration; this fixture has no automatic
reconnect loop. No Go-local ownership observation is inferred while it is running.

`--first-stop auto-network` uses the separate, opt-in
`TestDevelopmentDockerReconnectProcess` worker. After transport loss it closes
the old coordinator/transport/socket and reports local owner_count=0, then waits
on private supervisor stdin. The supervisor restores the network and observes a
two-second no-new-connection window while Gateway retains its old owner/ticket.
Only after local cleanup and Gateway connection drain does it confirm that exact
ticket. Gateway emits the next fixture with `PreviousCleanupSession` only after
releasing ownership. The worker checks this parent-only receipt against its old
session and requires a distinct nonzero next session before opening any new
socket/coordinator. Missing/wrong confirmation or failed local cleanup forbids
replacement. This receipt is test IPC, not a new wire message or real authority.

The same Connector PID/container and Gateway instance must reach generation 2 by default;
there is no process restart between sessions. Only the final session receives
SIGTERM. This is a bounded automatic recovery fixture with trusted
supervisor coordination, not a production reconnect loop or runtime activation.
Run `TestDockerReconnectGate` with the existing connector/CBOR checks; retain the
historical explicit-restart evidence separately.

Use `--first-stop auto-network --cycles 5` for five network-loss/restoration
cycles and six accepted sessions (generations 1 through 6). Cycle counts are
bounded to 1–5 in the supervisor and both workers; other modes require one cycle.
Every cycle repeats the exact previous-session receipt/local-cleanup gate and the
two-second no-new-connection observation before Gateway cleanup confirmation.
Reports retain all `network_disruptions` and `automatic_reconnections`, not just
the final state. Go's total worker timeout is 90 seconds; the unchanged supervisor
stops work by 95 seconds and includes cleanup within 120 seconds. Five successes
are not an unbounded retry, soak, capacity or durability claim.

`--first-stop auto-network --cleanup-failure` runs one bounded failure/retry cycle.
After actual transport drain and Connector local cleanup, the Gateway injects a
synthetic failed completion callback. The exact ineligible owner must survive
both failure and retry-pending states, each observed for two seconds without a
new QUIC connection. A late success on the failed ticket cannot overwrite its
result; after explicit retry, the old ticket is rejected as stale. Only successful
confirmation of the new exact ticket releases ownership and permits the next
private fixture/session. This tests supervisor-coordinated gating, not an actual
backend cleanup failure or rejection of arbitrary hostile connection attempts.
Authority remains synthetic; no production protocol or READY claim is added.

The `go` CI profile runs the eight stdlib supervisor unit checks via unittest
discovery, plus the existing tagged Go package tests/vet. Rust CI compiles the
ignored Docker target but does not execute it; live Docker trials remain explicit.

### Native Stage 3 composed control (explicit development fixture)

The existing Go coordinator and Rust sealed native provider share a real QUIC/TLS
connection for registration and renewal. The named cases are `allow`,
`proof-clock-loss`, `renew-clock-loss`, `bad_exporter`, `r2-controller`,
`r2-normal`, and `r2-emergency`. Authority sources, time, bootstrap and anchor
custody are explicitly supplied fixtures; this is not a production authority or
private-origin relay. Local trace/owner observations are joined by the test.

From the repository root, with provisioned caches and the existing supervisor:

```powershell
python -B -m unittest discover -s interop/nbsr-go-peer/connector -p test_vm_pair.py
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts <verified-artifacts> --composed-case allow
```

The second command checks the complete source/binary/test manifest locally. Only
after explicit VM authorization append `--run-vm --evidence <new-directory>`.
Use `--stage3-tests` instead for the separate unfiltered native conformance
profile on each VM. Do not report its component tests as inter-host exchanges.
Prepare manifests with `--record-artifacts` only after supervised builds and
exact binary test-inventory extraction; record dirty/untracked source hashes.

The live target is `connector_stage3_live` in the isolated
`crates/nbsr-connector-stage3/Cargo.toml` package with feature
`connector-storage-fixture`; its opt-in test is
`native_go_rust_commissioned_control`. The Go worker is built with
`connector_development` and selects `TestStage3ComposedProcess`. The VM profile
pins the existing test-pair addresses, checks both worker exits and socket/owner
receipts, and confirms the exact retained cleanup ticket. Keep the 95-second work
and 120-second total limits; retain failed trials and independently verify task
staging absence and no owned process afterward. No benchmark resources are used.


### Stage 4 local expiry/reconnect regression

The opt-in `reconnect-after-expiry` case reuses the native composed control test
and the same Go worker. It runs two real QUIC/TLS sessions on IPv4 loopback, in
one Connector process and one Gateway instance. It rejects VM/remote selection.
The named `short-lease` fixture sets a one-second requested lease before bootstrap
verification; original signed artifacts and frozen vectors remain unchanged.
Logical time advances without sleeping for the lease. The separately available
fixture time source supplies continuously verified samples; loss of clock
confidence remains terminal, and stale publication still denies registration.

From the repository root in a complete test checkout, using the provisioned
platform cache and existing 95-second work / 120-second cleanup supervisor:

```powershell
# Existing Go worker; choose a task-owned output path.
Push-Location interop/nbsr-go-peer
$env:GOTOOLCHAIN='local'; $env:GOPROXY='off'; $env:GOSUMDB='off'
go test -tags connector_development ./connector -run '^TestReconnectAfterRegistrationExpiry$' -count=1
go test -tags connector_development -c -o $env:NBSR_CONNECTOR_GO_TEST ./connector
Pop-Location
# Set CARGO_TARGET_DIR to the existing verified platform cache first.
$env:NBSR_STAGE3_CASE='reconnect-after-expiry'
$env:NBSR_STAGE4_OUTPUT='text' # or json for one JSON object per phase
cargo test --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture --jobs 1 --test connector_stage3_live -- --ignored --exact native_go_rust_commissioned_control --nocapture --test-threads=1
```

Set `NBSR_CONNECTOR_GO_TEST` to the absolute worker path before building/running;
the binary must match the local platform. `text` prints English PASS phases;
`json` emits structured phases with profile `connector-stage4-local-fixture-v1`.
The surrounding test runner and final control receipt remain text. No credential,
exporter bytes or private destination is emitted. This is control registration,
not application-service delivery or a production automatic reconnect loop.

The deterministic Go regression is collected by the existing tagged connector
suite. Native regressions are collected by the existing `rust-connector-storage`
CI command, including expiry, retained clock failure, stale publication and
retained R2 denial after cleanup. Live sockets stay opt-in. See the
[local acceptance record](../../../docs/superpowers/plans/2026-12-01-connector-stage4-local-acceptance.md)
for final local conformance evidence and the remaining authenticated runtime boundary.


To compose the native owner observation with the local Go stream/credit bridge,
set `NBSR_STAGE4_WORK_TEST` to an additional same-platform worker built with
`go -C client/nbsr-go-client test -tags connector_development -c -o <absolute-worker> ./internal/session`
from the repository root. The existing reconnect test waits for both workers and
work cleanup before retiring the native owner. Application wire/authority remain
labelled fixtures; the private IPC handoff is not an authenticated wire permit.
See the local acceptance record above for exact commands and evidence boundaries.


The same optional work worker supports local `r2-controller`, `r2-normal` and
`r2-emergency` cases. Set `NBSR_STAGE4_WORK_STATE` to `idle`, `connecting`,
`credit-blocked`, `active` or `active-close-failure` before the existing native
command. Connecting here means application admission pending. The harness rejects
a tampered signed event, applies the original native verified event, then passes
its semantic effect through private test IPC. It waits for work cleanup before
confirming the native cleanup ticket. The worker remains fixture application
transport, not authenticated application-event delivery; VM mode rejects this
optional worker. The acceptance record contains the complete 15-case receipt.


The composed worker now receives canonical name/Service ID from native verified
ownership evidence and checks ServiceDigest using the existing Go resolution
helper. It rejects mismatched name/service/digest/channel/work permission before
binding ownership. The native identity observation is immutable provenance, not
current eligibility or an application grant. The same local commands above cover
this binding; application wire/authority and private fixture IPC remain labelled.


For the separate real application-wire reconnect fixture, build the demo module's
`./internal/client` test worker with `connector_development` and set
`NBSR_STAGE4_QUIC_WORK_TEST` instead of `NBSR_STAGE4_WORK_TEST`. Select only local
`reconnect-after-expiry`; remote mode remains forbidden. It reuses wirepeer QUIC,
the real session ownership/credit code and the original Rust P2D decoder. The
application authority and Core channel context remain supplied fixtures; full
RouteGrant/PoP destination admission and private-origin delivery are not established.
See the Stage 4 acceptance record for commands, negative attempts and cleanup.


### Stage 4 supervised split-process profile

`vm_pair_stage4.py --artifacts <directory> --case reconnect-after-expiry --evidence <new-directory>`
runs three local processes using the existing runner supervisor. Artifacts are
`go-connector` and `rust-stage3-live`; the native live target requires
`connector-storage-fixture,connector-conformance`. Other cases are `r2-controller`,
`r2-normal`, `r2-emergency` and `renew-clock-loss`. Reuse provisioned caches and the
95-second work / 120-second cleanup supervisor. Authority/time are named fixtures.
The Rust source performs actual HELLO/RouteGrant/PoP/P2D; the same gateway provider
and owner from Go registration make the final admission decision. Source and
listener sockets are rebound to prove release, and all workers must exit zero.

Prepare/validate the two-host profile from the repository root (no SSH):

```powershell
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts <directory> --stage4-case reconnect-after-expiry --record-artifacts
python -B interop/nbsr-go-peer/connector/vm_pair.py --repo . --artifacts <directory> --stage4-case reconnect-after-expiry
```

A sorted exact `test-inventory.json` from the built native binary is required.
One `manifest-<case>.json` is stored for each selected case. Only add `--run-vm
--evidence <new-directory>` after separate authorization and fresh preflight.
The profile owns two client workers and one server worker, with separate exit
receipts, bounded phases and strict host/resource/hash checks. It does not touch
Lab 8765 or benchmark processes. Cleanup deletes only exact owned staging files;
missing worker completion or unexpected entries leave cleanup unconfirmed.
A local split-process PASS is not two-host evidence or production readiness.

### Stage 4 saturation and source-outage pair fixtures

The Stage 4 runner also accepts `pair-saturation`, `pair-outage` and
`pair-outage-r2-{controller,normal,emergency}` (one suffix per invocation).
The saturation fixture selects four pending admissions and eight active streams
on the existing manager. Its QUIC peer checks all 64 credit slots in epoch one.
The outage is an explicitly injected application-side source withdrawal. Native
registration and signed R2 verification use the existing development authority.
The stale outage targets the prior session. Recovery of a withdrawn source
requires a fresh registration, and explicit revocation remains latched.

For an offline Linux rehearsal, supply the verified Linux executable directory
and a new evidence directory to the existing runner:

```sh
python3 -B interop/nbsr-go-peer/connector/vm_pair_stage4.py --case pair-saturation --artifacts "$ARTIFACTS" --evidence "$NEW_EVIDENCE"
```

Repeat with each selected case and a new evidence directory. Loopback checks use
the same two Rust worker entry points, Go workers, TLS and receipt parser as the
pair profile. The remote launcher pins the client/server addresses separately.
For each case, the normal `vm_pair.py --stage4-case CASE` manifest gate applies.
Use `--run-vm` only for a separately authorized two-host trial.

### Stage 5 private-origin relay

The [development matrix and reproduction steps](../../../deploy/isp-federation-poc/PRIVATE_ORIGIN_FIXTURE.md#split-stage-5-fixture)
cover a single request over the registered QUIC connection. The
[two-VM record](../../../docs/reviews/2026-12-12-stage5-two-vm-origin.json)
includes the local prerequisite, binary hashes, sink counts and cleanup.
For this supervisor, supplying `--verified-local` starts remote work and
requires separate authorization.
