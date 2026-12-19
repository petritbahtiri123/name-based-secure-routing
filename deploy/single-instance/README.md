# Single-instance offline configuration

See the [NBSR Connector admin quickstart](ADMIN-QUICKSTART.md) for prerequisites,
configuration, status output and operational limits.

Run from the repository root in the provisioned Python environment:

```powershell
python -B deploy/single-instance/validate_config.py deploy/single-instance/config.example.json
python -m pytest -q -p no:cacheprovider deploy/single-instance/test_validate_config.py
```

Exit 0 emits `CONFIG_VALID_OFFLINE`, `ready: false` and
`references_verified: false`. Exit 2 emits a redacted `CONFIG_INVALID` diagnostic.
No reference is opened, no environment configuration is merged, and no key,
credential, enrollment, socket, subprocess, container or output file is created.
A valid configuration neither authenticates its identities nor proves readiness.

The input is a materialized local regular JSON file (maximum 64 KiB) under
stable operator-controlled directories. On Windows it must be on a fixed local
drive; UNC/device/alternate-stream paths, links, reparse points and offline/recall
files reject before descendant access. The path inspection is not an atomic
sandbox against concurrent directory replacement. On other platforms the caller
must also ensure the filesystem is local. If a synchronized file is a placeholder,
supply an already-materialized local copy; preflight does not hydrate it.

`config.schema.json` is the Pydantic-generated structural schema. The Python
validator additionally checks canonical endpoint spelling, nonzero identifiers,
private/loopback origin IP literals and matching service/gateway IDs across roles.
Canonical origin hostnames are accepted without resolution; this does not prove
private address classification or authorize a runtime destination. Stage 5 must
validate configured and resolved targets before origin traffic. URLs, userinfo,
link-local IPs and public origin IP literals are outside this offline slice.

Exactly one `origin.services` entry is accepted. Entries carry service and gateway
IDs; adding a second requires separate capacity approval, not service-specific
code. `client` contains no private origin endpoint. The example's repeated-byte
IDs and `ref:*` names are public illustrative inputs, not installed identities,
credentials or authority. References are bounded logical names only; no provider,
path, secret store or credential fallback is selected. Missing, empty, inline or
path-like references reject. Existence, contents, ACLs, provenance and verified
binding of supplied references remain runtime/provisioning gates.

The only mode is `offline`; pilot or unknown modes reject. The registration
limits preserve the approved 60-second maximum lease, 5-second exchange,
three attempts, 1/2-second backoffs, one owner, one pending operation, four retained
results and zero waiting registrations. A smaller configured attempt budget uses
only its applicable prefix of the approved backoff sequence. These fields cannot
extend admission authority, reset replay state or change active-work policy.
The initial HTTP profile remains GET / with 4096-byte request/response bounds.

This slice reuses the repository's Pydantic dependency and canonical-name check,
plus the existing strict JSON/closed-field pattern. It deliberately does not
instantiate `nbsr.config.Settings`: that service object merges environment/defaults
and exposes key-file loading, which are outside offline preflight. The existing
Go demo's fixture paths and pinned binary identity are not repurposed as production
configuration. No runtime wire values or deployment resources are allocated.

On this Windows laptop pytest needs a fresh task-owned directory via `--basetemp`
under the writable temporary root. Do not reuse a directory containing user data:
pytest owns and may remove its selected base directory. Test counts and exact
commands are retained in the Stage 2 evidence report.

Gateway identifiers use the approved registration `text64` contract in every
role: 1–64 ASCII characters, starting with a lowercase letter, followed by
lowercase letters/digits with single dot, underscore or hyphen separators between
nonempty components. They pass into REQUEST key 6 unchanged. They are not 32-byte
operator/service IDs; no case folding, trimming, hashing or truncation is allowed.
The example uses `gateway.fixture`. The previous numeric hex example was a
configuration-to-registration defect; old evidence is retained. A cross-contract
test inserts the example identifiers into the retained registration REQUEST and
runs the actual approved body validator. This checks representation, not authority.

## Stage 7 bounded Compose trial

[Development closure](../../docs/reviews/2026-12-12-stage7-closure.json)
covers the four-container profile. The [earlier three-container trial](../../docs/reviews/2026-12-12-stage7-compose.json)
predates independent service supervision. Neither authorizes pilot traffic.

The [single-guest verification](../../docs/reviews/2026-12-12-stage7-kvm.json)
used the same four roles inside a disposable KVM guest with no external NIC.
It added a baseline matrix before the interruption loop and repeated the matrix
after it. A temporary serial adapter delegated fixture generation to the
external controller. The commands below run with a local controller.
Both paths use the same stream, revocation and cleanup checks.

The [two-laptop trial](../../docs/reviews/2026-12-12-stage7-laptops.json)
placed the gateway on a second machine. Test relays carried QUIC datagrams
over SSH and guest serial. On relay network detach, waiting for a role to exit
took 5.27 seconds to withdraw readiness. Supervising the relay reduced this
to 0.22 seconds in the repeat. This extra check covers interface removal only.
The external adapters are outside the local Compose command below.

Use the repository Python environment and local Docker Compose with the
desktop-linux context on Windows or default on Linux. Supply the exact Linux
amd64 Stage 6 binaries and public fixtures from
[the artifact inventory](../../docs/reviews/2026-12-12-stage6-live.json).
Keep deployment secrets out. The signing fixture remains on the controller.
The reviewed image must already be cached under the digest in compose.yaml.
One shared Dockerfile uses the pinned interpreter and supervisor.py. The
isolated build context contains just these two files (Dockerfile and supervisor.py).
A different build digest needs review before changing either pin.
Startup never builds or pulls. TLS and signed development fixtures are
temporary exchange inputs. No operational credentials are provisioned.

From the repository root set $ARTIFACTS to the input directory and $OUT to
an existing fresh evidence directory. Use package.py, never bare Compose.
Check validates local inputs, image and network conflicts without starting
services. An overlap requires stopping the trial, leaving existing pools alone.

```powershell
python -B deploy/single-instance/package.py check --artifacts "$ARTIFACTS" --evidence "$OUT/check.json"
if ($LASTEXITCODE) { throw "preflight failed" }
# Only in a disposable local environment authorized for interruption tests.
foreach ($role in 'stop','application','gateway','connector','origin','operator','client','adapter') {
    python -B deploy/single-instance/package.py trial --interrupt $role --artifacts "$ARTIFACTS" --evidence "$OUT/final-$role.json"
    if ($LASTEXITCODE) { throw "trial failed for $role" }
}
python -B deploy/single-instance/package.py trial --artifacts "$ARTIFACTS" --evidence "$OUT/final-matrix.json"
```

The application, gateway and Connector share an internal transport network.
Only the Connector also joins the private service network. The historical
vm labels select address checks inside Docker. No SSH, host port or Docker
socket is exposed. Each non-root role uses a read-only root and input mount,
bounded tmpfs and disabled Docker logging. Per-run state is disposable.
The controller checks mounted bytes before supplying the signed fixture.

READY is a trial event for an authenticated stream on service.example:8443.
It requires persisted startup, registration on session two, a verified current
grant and native admission. Release, verified revocation, worker exit, clock
rollback before the epoch, expiry of the 24-second fixture window and stop
withdraw it. Injected child exits are confirmed by pidfd. This is a bounded
observation during the exchange, with no public health endpoint. Check and
completed runs always end with ready=false.

Require one HTTP 200 and zero origin connections for each of the three R2
cases, including denial on restart. Each interruption waits for one pending
request before withholding its response. Require one final request when the
sink survives. Killing the sink loses the final count. A killed container must
exit 137 without OOM. Normal completion and requested stop require four zero
exits. Trial limits are 5 seconds to withdraw and stop producers, 15 seconds
to confirm role exit, 75 seconds per supervisor, 95 seconds of work and 119
seconds overall. These limits do not set operational policy.

Require passed, cleanup_confirmed, four zero exit PIDs and zero remaining
containers, networks and attach clients for every trial. Check docker ps -a
and docker network ls with --filter label=com.docker.compose.project=<project>
from the receipt. Preserve failed receipts and never clean unrelated projects.

## Stage 8 two-cycle development check

Reuse the Stage 7 prerequisites and run the offline validator first. Keep
the original artifacts intact for `check` and `trial`. For `check8`, `cycles`
and `accept`, set $ARTIFACTS to a separate copy with only go-connector replaced.
The Stage 8 pin covers the development worker that handles a normal peer close
before QUIC publishes connection cancellation. The caller still requires
confirmed shutdown. See [VM evidence](../../docs/reviews/2026-12-12-stage8-kvm.json).

Reproduce the Linux worker with Go 1.26.5 and cached dependencies in a clean
LF checkout. Run in a disposable shell from interop/nbsr-go-peer with an
absolute path to the separate copy. Return to the repository root for preflight.

```sh
GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -mod=readonly -p 2 -tags connector_development -trimpath -buildvcs=false -ldflags "-s -w" -o "$ARTIFACTS/go-connector" ./connector
```

Choose a new directory under an existing local evidence parent. The runner
refuses to overwrite a previous run.

```powershell
python -B deploy/single-instance/package.py check8 --artifacts "$ARTIFACTS" --evidence "$OUT/check8.json"
if ($LASTEXITCODE) { throw "Stage 8 preflight failed" }
$RUN = Join-Path $OUT "cycles"
python -B deploy/single-instance/package.py cycles --artifacts "$ARTIFACTS" --config deploy/single-instance/config.example.json --evidence "$RUN"
if ($LASTEXITCODE) { throw "two-cycle check failed" }
```

The config is an offline validation input. Its references are never resolved.
The pinned Compose file and public fixtures supply the actual runtime settings.
Once the origin listens, a Python TCP check in the application container must
return `ENETUNREACH` before the Connector reaches that listener. A refusal,
timeout or missing receipt fails the trial. This checks network isolation in
the application namespace. The client binary itself uses the routed path.
Each cycle records the project and input hashes in `owner-N.json` before
container creation. Keep both owner records and both `cycle-N.json` receipts.
A failure can leave a partial set. Check the label from each owner record
using the Stage 7 postflight commands before considering any cleanup.

Require two distinct projects, the same source and configuration hashes,
eight distinct freshly issued grants, both complete matrices, and confirmed
teardown before the next start. Each cycle has the Stage 7 limits. These
disposable cycles do not exercise persistent identity, rollback or uninstall.

See the [two-cycle evidence](../../docs/reviews/2026-12-12-stage8-cycles.json).

## Stage 8 local acceptance

Run in a clean local checkout with the Stage 7 prerequisites above. Use the
repository Python environment, the Go version in the client module and cached
dependencies. Keep the original Git vectors and test fixtures materialized.
Use an existing local evidence parent and a **new** child directory per run.
No production identity, pilot credentials or externally reachable service is
needed. Do not build, pull or change network settings to bypass a failed check.

Use the Stage 8 artifact copy above and set $OUT from the repository root. Run the component
checks first. They cover proxy wrong-name rejection, signed grant expiry,
pending and active saturation, persisted restart and configuration rollback.

```powershell
python -B -m pytest -q -p no:cacheprovider deploy/single-instance/test_package.py deploy/single-instance/test_validate_config.py tests/ci/test_ci.py
if ($LASTEXITCODE) { throw "package checks failed" }
Push-Location client/nbsr-go-client
try {
    go test -mod=readonly -p 2 -tags connector_development -count=1 -parallel=2 -timeout=75s ./internal/authority ./internal/adapter/proxy ./internal/session
    if ($LASTEXITCODE) { throw "client checks failed" }
} finally { Pop-Location }
```

For an authorized local Docker run, use the following instead of running
cycles separately. Budget each project independently under the Stage 7 limits.

```powershell
$cfg = "deploy/single-instance/config.example.json"
$run = Join-Path $OUT "accept"
python -B deploy/single-instance/validate_config.py $cfg
if ($LASTEXITCODE) { throw "invalid offline config" }
python -B deploy/single-instance/package.py check8 --artifacts "$ARTIFACTS" --evidence "$OUT/preflight.json"
if ($LASTEXITCODE) { throw "preflight failed" }
python -B deploy/single-instance/package.py accept --artifacts "$ARTIFACTS" --config $cfg --evidence "$run"
if ($LASTEXITCODE) { throw "inspect partial receipts before retry" }
```

The runner starts and tears down a separate project for each row. Inspect
`owner-<row>.json` and `cycle-<row>.json` together. Keep negative receipts.

| Row | Required observation |
| --- | --- |
| 1 | One HTTP 200, three verified R2 denials, no direct route to the listening origin |
| startup | Only the origin starts. All three producers remain in created state and readiness stays false |
| silent | Withhold the response. A peer fails while the origin remains alive |
| tunnel | Detach the Connector transport network. Confirm its origin network remains, then drain explicitly |
| gateway | Kill the verified gateway container and require exit 137 without OOM |
| 2 | Repeat row 1 with fresh authority after cleanup |

For each pending-request interruption require one origin request, no client
success receipt and bounded withdrawal, producer stop and join. The tunnel
check covers an observed detach. It does not bound undetected packet loss.

Stop and uninstall here mean removing the disposable Compose resources.
Each project runs down twice with no volume purge. Check the project label
from the owner record against containers, networks and volumes after exit.
Never remove a resource on a name match alone. Preserve evidence and any
external identity or floor store. If cleanup is uncertain, stop and reconcile
ownership before retrying in a fresh directory.

The Go rollback test deliberately rejects a candidate checkpoint verifier,
reopens the same on-disk enrollment and restores the previous HTTP runtime
configuration. It requires new signed ACP freshness before acquiring authority.
An independently retained in-memory floor rejects regression. A separate
test rejects an integrity-signed future enrollment version before ACP.
This proves configuration rollback in the fixture. The Compose projects
do not share a persistent installation or test a second image version.

See the [local results](../../docs/reviews/2026-12-12-stage8-local.json).
The extra cleanup check used separately owned disposable resources and
verified their survival before their owner removed them.

## Stage 9 device signing contract (local development)

The selected target is an Ed25519 token or HSM through PKCS#11. The Go
[HTTP runtime constructor](../../client/nbsr-go-client/internal/authority/device_signer.go)
accepts a trusted binding and probe. This is an opt-in adapter contract.
Normal builds load no module, no account is provisioned, and the
development CLI and pilot configuration remain unchanged.

### Commissioning and lookup

- Provision the module path and SHA-256, canonical Windows account SID,
  exact token serial (16 bytes), opaque CKA_ID bytes, operator, profile and
  full device KeyRef through an authenticated installation record. Keep that
  record independent of the token search. Never treat a slot number, label,
  protocol key ID or self-reported token attributes as sufficient authority.
- The trusted adapter must verify module provenance and caller identity before
  access. Resolve exactly one matching token and one corresponding public and
  private key pair. Collect the actual binding independently. Refuse absent,
  duplicated, changed, unavailable or unreadable inputs. Disable signing if
  current authorization or revocation status is unknown.
- For this profile, require token-generated, persistent Edwards25519 keys.
  Check CKA_LOCAL and CKA_TOKEN, a private signing object with CKA_PRIVATE,
  CKA_SIGN, CKA_SENSITIVE, CKA_ALWAYS_SENSITIVE and CKA_NEVER_EXTRACTABLE
  true, and CKA_EXTRACTABLE false. Reject other private-key uses, including
  decrypt, unwrap and derive. Restrict use to device enrollment and ACP.
  A probe reports positive checks only after verifying all relevant properties.
- Use CKM_EDDSA in pure Ed25519 mode with absent parameters, without prehash
  or additional context. Sign exactly the existing purpose-bound bytes once.
  The adapter returns a scoped signer with no live session. Revalidate inside
  each operation and release its owned session even on cancellation or error.
  Unconfirmed cleanup blocks further use. Never export private material or
  place PINs, raw provider diagnostics or account details in receipts.
  See the [OASIS PKCS #11 v3.1 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/pkcs11-spec-v3.1.html)
  for Edwards key objects, attributes and EdDSA mechanisms.
- The runtime checks the pinned reference, SHA-256 of the raw public key,
  and each signature before HTTP transmission. Probe failure cannot select
  a second signer. Explicitly re-enroll for a replacement generation under
  approved rotation or recovery authority. Preserve prior floors and block
  stale generations. Never auto-create a missing key or reuse a device key
  for connector delegation, operator issuance, session proof or storage.

### Local verification and limits

From client/nbsr-go-client with the repository fixtures materialized, run

```powershell
go test -mod=readonly -p 2 -tags connector_development -count=1 -parallel=2 -timeout=75s ./internal/identity ./internal/authority
go test -race -mod=readonly -p 2 -tags connector_development -count=1 -parallel=2 -timeout=75s ./internal/authority -run '^TestDevice(Signer|Runtime|Store)'
go vet -mod=readonly -p 2 -tags connector_development ./internal/identity ./internal/authority
```

The Windows tests use protected temporary enrollment files, two fresh
processes and signed loopback HTTP/2 exchanges with one test authority.
The parent retains the fixture floor. The checkpoint verifier, token
observations and deterministic MemorySigner are test doubles. Independent
store handles compete for one enrollment. Loss of eligibility on refresh
withdraws readiness without advancing the floor. This is polling evidence,
not asynchronous notification from a device.

Keep the pilot gates open. Test the hardware vendor module, token removal, account isolation,
session cleanup, persistent key custody across restarts, issuer changes,
rotation, revocation, delegation and recovery before pilot use. Verify
installation and two-version rollback and repeat Stage 8 with real providers.

### Local transitions and Ubuntu SoftHSM

The Go command above includes TestDeviceSignerLifecycleFixture. It uses
test keys to prove possession of both keys for rotation. For recovery it
models one administrator approval for the exact candidate after revocation.
The fixture verifies signed enrollment results and switches the test key
resolver explicitly. The ACP handler denies both a replay and a previously
unused request signed by the superseded key. No replacement endpoint,
durable recovery authorization or new wire message is implemented.

Run the separate federation scope checks from the repository root with
`python -B -m pytest -q -p no:cacheprovider tests/federation/test_delegation.py tests/federation/test_delegation_graph.py`.
They check ownership, service, port, protocol, ancestry and parent revocation.
They do not provision a connector or authorize a device to delegate.

The [Ubuntu KVM record](../../docs/reviews/2026-12-13-stage9-softhsm.json)
binds the dirty sources, module, input packages and final binary to the
sanitized results. Seven selected Go tests passed with no skips. The Linux
test signer calls SoftHSM2 via Python ctypes in a fresh process per operation.
The PIN travels through private pipes. Three token keys signed for enrollment,
rotation and recovery. Two new client processes reopened the same enrolled
key and obtained fresh signed responses from a loopback fixture authority.
The parent supplied retained state to an in-memory store in each process.
Hiding the token directory during refresh withdrew readiness. A different
Linux UID was denied directory access. This does not test physical removal,
Windows SID enforcement, a guest reboot or a durable recovery service.

The post_review entry records the completed Stage 9 development profile.
The corrected binary rechecks KeyRef after reading the public key. The
runner requires all seven named tests and rejects substitutes, duplicates
and skips. The rerun passed with verified guest and host cleanup.
From client/nbsr-go-client, check the gate locally with
`python -B internal/authority/testdata/stage9_trial_test.py`.

For an authorized repeat, build from client/nbsr-go-client with the original
fixtures, provisioned caches and the repository resource supervisor.

```sh
GOWORK=off GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off go test -c -mod=readonly -p 2 -tags connector_development,softhsm_fixture -trimpath -buildvcs=false -ldflags "-s -w" -o "$OUT/authority.test" ./internal/authority
```

1. Set OUT to a fresh absolute output directory before building. Use a
   disposable Ubuntu 24.04 amd64 KVM guest with only loopback, no swap,
   core dumps disabled and tmpfs /run. Verify the recorded package hashes
   and install the three local SoftHSM packages inside the guest only.
2. Stage authority.test (0555) and internal/authority/testdata/stage9_softhsm.py
   plus stage9_trial.py as run.py (0444) in root-owned /opt/s9 (0755).
   Copy docs/protocol/registries/federation-v0.1-development.json under
   /opt/s9/nbsr.local/ preserving that relative path. Verify input hashes
   before use and record the new build digest.
3. Create a fresh root-owned /run/nbsr-stage9 (0711) with empty tokens and
   removed subdirectories (0700, nobody:nogroup). Write root-owned
   softhsm.conf (0444) there with just
   `directories.tokendir = /run/nbsr-stage9/tokens` and a trailing LF.
   Require directory access denial for daemon. From /opt/s9 run
   `SOFTHSM2_CONF=/run/nbsr-stage9/softhsm.conf timeout -k 2 37 runuser -u nobody -- python3 -I -B run.py`.
4. Require exit zero, all seven test names and S9_PASS ok. On every outcome
   check for remaining workers, remove only the owned tmpfs state and verify
   absence. Retain the report and manifest outside the guest, verify their
   disk digest and power-off, then remove the owned overlay and workspace.

## Stage 10 local role simulation

The development rehearsal passed all six scenarios on
[Docker Desktop](../../docs/reviews/2026-12-13-stage10-local.json) and in
[Ubuntu KVM](../../docs/reviews/2026-12-13-stage10-kvm.json). Both matrices
in the guest delivered one permitted request each. The three revocation
cases per matrix returned 403 with zero origin requests. Each interruption
of a pending request produced one origin request and no client success.
The guest used a host fixture controller over virtio serial. The commands
below cover local Compose only. Customer traffic remains unauthorized.

Use the Stage 8 Linux artifacts, original Git fixture bytes, pinned local
image and offline configuration above. Run only in an authorized isolated
Docker environment. The command includes the four Stage 8 interruptions.
Use a new evidence path and keep the original artifacts read-only.

```powershell
$cfg = "deploy/single-instance/config.example.json"
python -B deploy/single-instance/package.py check8 --artifacts "$ARTIFACTS" --evidence "$OUT/check10.json"
if ($LASTEXITCODE) { throw "preflight failed" }
python -B deploy/single-instance/package.py simulate10 --artifacts "$ARTIFACTS" --config $cfg --evidence "$OUT/simulation"
if ($LASTEXITCODE) { throw "inspect partial receipts before retry" }
```

The NBSR operator binds the fixture inventory. The admin stages a private
temporary copy. The customer can request the exercise and is denied rollback.
The observer compares the recorded results with the validated six projects.
These are scripted permissions within one controller. They do not authenticate
people or create separate OS accounts. The four isolated Compose roles remain
application, gateway, connector and origin. The application sandbox still
hosts the client and test operator processes together.

After the first matrix and four interruptions, with workers down, the admin
replaces the staged client with inert incompatible bytes. Require rejection
by digest, restoration of the original binary, then the complete second
matrix with fresh grants. No incompatible binary runs. This exercises file
rollback inside one trial. It cannot prove an upgrade between two signed
releases, crash recovery, or persistent service installation.

Check simulation.json for the ordered events, customer denial, candidate and
restored hashes, installation_removed and passed. Both ready and
pilot_authorized must stay false at completion. Inspect accept/owner-*.json
and accept/cycle-*.json as in Stage 8. Check project-filtered container,
network and volume inventories independently. A fresh second project does
not demonstrate in-place tunnel reconnection. Run the existing Connector
expiry and reconnect tests and the Stage 9 recovery tests separately.

## Stage 11 two-session development trial

Use the offline checks and isolation requirements above. The separate
`stage11` action requires the Stage 8 inventory with exactly three new
Linux/amd64 pins in `stage11_pins`. The historical commands and manifests
remain unchanged. From a complete checkout with the original Git vectors,
run the following with provisioned caches and the usual resource supervisor.

```sh
export GOPROXY=off GOTOOLCHAIN=local GOWORK=off
TAGS=connector_development,stage6_quic,stage11_quic
(cd interop/nbsr-go-peer && go test -race -mod=readonly -p 2 -tags "$TAGS" ./wirepeer ./internal/authority ./internal/transport ./internal/streamcredit)
python -B -m pytest -q -p no:cacheprovider tests/test_stage11_dns.py deploy/single-instance/test_package.py deploy/single-instance/test_validate_config.py interop/nbsr-go-peer/connector/test_vm_pair.py
python -B deploy/single-instance/package.py stage11 --artifacts "$ARTIFACTS" --evidence "$OUT/matrix.json"
```

Run the last command separately with `--interrupt startup`, `silent`, `tunnel`
and `gateway`, each with a fresh evidence path. Inspect the project label
after each exit for zero containers, networks and volumes. Do not accept
an interrupted or missing worker as a verified denial.

The Go development worker hosts both the client and A on separate
loopback QUIC endpoints with ephemeral mutual TLS. A checks a one-use
workload grant and fresh PoP before the separate operator issues the
outbound grant. A opens its own existing QUIC session to Rust B. B checks
the service grant, proof and Connector registration. CONNECT and the
application exchange traverse the new ingress. The controller checks the
outbound grant with the Name Node fixture and a local UDP DNS exchange
before releasing it to A. This checks a synthetic mapping, not address
selection by an OS resolver. The inbound workload issuer and keys are
ephemeral test fixtures. B uses the existing public development vectors.

For the full matrix require ordered ingress receipts, fresh outbound
grant digests, one allowed origin request, zero origin connections on
each of the three R2 denials, blocked direct origin access, and confirmed
cleanup. Interruptions after dispatch can already have one pending request.
This profile has no independent client host, external DNS, production
authority, persistent deployment or pilot readiness claim.

### Split workload on the development VM pair

The separate `--stage11-split` profile starts the workload as a child
of A with its own ephemeral proof key. A verifies the inbound grant and
PoP before obtaining a separate outbound grant. Require the exact child
response and successful reap for every case. DNS remains controller-local.
Keep the original Compose pins unchanged. Build the worker with the
`connector_development,stage6_quic,stage11_quic` tags and bind both
launchers to its SHA-256. Use a fresh artifacts directory and evidence
files. From the repository root in PowerShell, with the existing isolated
Linux container and the two test hosts separately authorized:

```powershell
$runner = "interop/nbsr-go-peer/connector/vm_pair_stage5.py"
$flags = @("--stage6", "--profile", "development", "--enroll-initial", "--live-development", "--stage11-split")
python -B $runner @flags --artifacts $artifacts --local-container $containerId --evidence $localResult
if ($LASTEXITCODE) { throw "Local trial failed" }
python -B $runner @flags --artifacts $artifacts --verified-local $localResult --evidence $pairResult
```

The workload, A, Connector and private service share the client VM's
network namespace. Rust B runs on the server VM. A successful pair report
covers one allow and three active revocations on port 8443. It does not
certify direct access prevention. A separate same-namespace process
obtained HTTP 200 from the temporary service in the SPHERE control.
Keep isolation open until the workload can reach A but cannot reach
the origin, while the Connector still delivers the allowed request.
Do not count a disconnected workload as a successful isolation check.

### Stage 11 isolated Ubuntu workload

The five-container trial uses the existing signed development matrix and
an additional internal ingress network. The workload runs only on ingress.
A joins ingress and transport, B joins transport, the Connector joins
transport and origin, and the service joins only origin. No ports are
published. The operator remains a fixture process in A. DNS runs on the
test controller. This is separate from the pinned four-container package
and from the two-host SPHERE profile.

Use the demo module and compiler mapping above. Add the following linker
setting to the Linux authority test worker only, and bind both launchers
to the resulting worker hash.

```text
-X nbsr.local/client/nbsr-go-client/internal/authority_test.stage11Containers=isolated
```

Build the workload from the peer module with the same tags and an
independent test executable. The controller mounts
`interop/nbsr-go-peer/connector/stage11_workload.py` and that executable
as `workload.py` and `go-ingress` in the workload container. Start the
script using Python with bytecode disabled. Supply its attached process
and queue to `IsolatedWorkload` with the existing receipt reader and
writer. Pass this object to `run_signed` only with a supervised Compose
lifecycle. A binds an ephemeral port on 10.203.17.2, with the workload
on 10.203.17.3. The controller forwards only public bootstrap fields.
Require the process receipt after every verified response. Host PIDs
cannot identify a peer across PID namespaces.

Require ENETUNREACH from the workload, A and B while the service is
listening. Confirm one allowed request through the Connector and zero
connections for each active R2 denial. A fault after S7_PENDING has
already reached the origin. Record that request separately from any
completed response. A killed origin cannot provide a final sink count.
Record component tests of grant policy, proof replay, registration expiry
and restart floors separately from requests through both gateways.
The test controller and its per-run manifests are retained with the
trial evidence. These results do not establish cross-host isolation.

#### Evidence boundary for the five-container trial

The `package.py stage11` command above selects the historical four-container
package. The five-container trial used a separate controller and generated
Compose file retained outside Git. Rebuilding the current sources does not
reproduce the historical pins. The retained Ubuntu trial used base
`f2f9251162400f4e5423f54ab1fdf31645f5dd83` with uncommitted changes.
Its SHA256SUMS file has SHA-256
`ad0af848078284dfe7185daafb16322a800d86cbb19029c2b5e7daaecdb703aa`.

The 16 entries in the trial summary cover different test levels.
`s11iso79dd4bddfe` delivered one allowed request and denied three
active revocations. The wrong workload, unlisted grant at A, wrong
service at B and restart floor checks used component fixtures. Loss of
the operator was checked on restart. The four interruption reports
cover failure **after** one pending request. The origin termination
case has no final sink receipt. Cleanup covered all 12 project labels,
including the initial failed attempt. The [reviewed rerun](../../docs/reviews/2026-12-13-stage11-development.json)
closes Stage 11 for isolated development only. It repeated the signed matrix
and four active interruptions with the corrected controller. All five
projects passed independent cleanup checks. The earlier shared-network
SPHERE result remains a failed direct-access control.

## Prova e adminit: zgjedhja e një aplikacioni në lab

Kjo është **vetëm provë zhvillimi**, nuk nis instancë të instaluar dhe nuk
autorizon trafik pilot. Duhet Go 1.26.5, modulat Go tashmë në cache dhe Docker
lokal Linux amd64 me imazhin publik Alpine të fiksuar te lab_app.py. Nuk bëhen
shkarkime gjatë provës. Windows përdor kontekstin desktop-linux; Linux përdor
default.

Bëj dy kopje të konfigurimit shembull. Te origin.services[0].target vendos
host = 127.0.0.1. Për kopjen A vendos port = 18761, për B port = 18762.
Këto dy porta i hap vetëm procesi testues brenda kontejnerit pa rrjet; ato nuk
i përkasin aplikacioneve të hostit. Nga rrënja e repo-s:

```powershell
python -B deploy/single-instance/package.py lab-app --config lab-a.json --config lab-b.json --evidence lab-result.json
```

Komanda verifikon të dy konfigurimet para nisjes. E njëjta binare përdoret për
të dyja. Rezultati jep hash-in e konfigurimit, emrin A/B, numëruesit dhe
pastrimin: secili konfigurim duhet të prodhojë nga një përgjigje vetëm prej
origjinës së vet. Një konfigurim i panjohur bllokon të dy provat pa kthim te
konfigurimi paraprak. Nga konfigurimi i plotë, vetëm origjina host/port
përdoret për përzgjedhje në lab; referencat mbeten të paverifikuara dhe
ready/pilot_authorized mbeten false. Nuk lidhet aplikacion i jashtëm.

### Register a device and grant access separately (Windows development lab)

Use a full lab configuration selecting a synthetic origin, such as A at
127.0.0.1:18761. Keep the configuration in a local working directory and
choose a new lab-* session beside it. Run from the repository root:

    python -B -m nbsr.operator_cli lab-access enroll --config .\lab-a.json --session .\lab-first
    python -B -m nbsr.operator_cli lab-access grant --config .\lab-a.json --session .\lab-first

The first command stores a new test device in the existing Windows-protected
enrollment store and writes enroll.json with zero app requests. The second
command loads the same device, verifies freshness, requests a separate signed
grant and writes grant.json only after one authorized request reaches the mock
app. Both receipts identify the same device by hash. Missing enrollment, changed
configuration or a second grant in the same lab session is rejected.

This is a Windows-only, loopback, synthetic-authority rehearsal from the source
checkout with cached Go dependencies. It does not enroll a real user, expose a
private production app, or start an installed NBSR service. Keep the session
directory on this machine; only the redacted JSON receipts are intended for
sharing. For another rehearsal, choose a new session directory.

To rehearse selective revocation for the enrolled device, follow the two
commands with:

    python -B -m nbsr.operator_cli lab-access rehearse-revoke --config .\lab-a.json --session .\lab-first

This starts two **fresh test grants** and keeps both streams open until the
verified, signed revocation. The target stream is reset and a subsequent
connection for its grant is refused, while the control stream keeps working
without reconnecting. This action does not revoke the earlier grant: the
earlier command's temporary runtime has already shut down. It does not revoke
access on an installed system. The redacted result is rehearse-revoke.json.

Opt-in integration coverage on Windows (requires available loopback ports
18761 and 18762 and cached Go dependencies):

    $env:NBSR_RUN_WINDOWS_OPERATOR_LAB = "1"
    python -B -m pytest -q deploy/single-instance/test_lab_access_integration.py

Read the last recorded step without starting Go, Docker or the gateway:

    python -B -m nbsr.operator_cli lab-access status --config .\lab-a.json --session .\lab-first

Status checks that the local receipts agree on the configuration, test device
and expected counts. It is not authority, a live health check or a signature
over the reports. It never marks a service ready and cannot verify that
a revocation survives a gateway restart.

Export a shareable JSON summary to stdout after all three lab steps:

    python -B -m nbsr.operator_cli lab-access export --config .\lab-a.json --session .\lab-first

The export rejects an incomplete or mismatched chain. It includes only the
configuration hash, synthetic app alias, and the recorded request counts and
outcomes. It omits paths, device hashes, secrets and raw grants. It does not
start a process or verify receipt signatures, live readiness or restart.

## First run in the operator terminal (Windows lab)

Follow the [NBSR operator quickstart](../../docs/nbsr-operator-quickstart.md)
to run the guided lab and export evidence from one shell.

## Local operator terminal

From the source checkout, select the exact development project ID (nbsr-s7-
followed by 12 hex digits) recorded as project in its trial report:

    python -B -m nbsr.operator_cli --project nbsr-s7-0123456789ab shell

If the Python project has already been installed, use nbsrctl in place of
python -B -m nbsr.operator_cli. At nbsr>, enter help, get components, lab, or exit. The lab command works in an interactive console.
The same read works noninteractively with get components in place of shell.

Component state comes from Docker on each read. A missing container is not
inferred healthy from an old receipt. Running is not authorization readiness.
This terminal is local and read-only. It does not start or stop a project or
execute system commands. It does not yet grant or revoke access on a running
NBSR instance. To see the project ID while a supervised local Stage 11 trial is active,
add --announce-project to that trial's existing package.py command. It
prints NBSR_LOCAL_PROJECT followed by the ID on stderr, only after the
launcher verifies the isolated containers and networks. The final JSON does
not change. Use that ID in a second terminal. The bounded trial cleans up
its project at exit; the CLI does not keep it running.

### Manual selective revocation in the local Windows lab

From the checkout with the existing Go toolchain and cached dependencies:

    python -B -m nbsr.operator_cli lab

This starts a bounded loopback fixture with two synthetic clients. At the
nbsr-lab> prompt, get clients shows an authenticated application response
from each before the decision. Enter revoke A to reset A and deny its new
connection while B keeps its existing stream, or exit to stop without
revoking. End-of-input also cancels. The decision must arrive within 60
seconds. This terminal has no network administration listener, cannot select
any other target, and cannot control a deployed NBSR service. It does not
prove retained revocation after a gateway restart.


### Rehearse gateway and authority process restart locally

    python -B -m nbsr.operator_cli lab-restart

No project ID, Docker engine, SPHERE or production credentials are used.
Two distinct loopback gateway workers reach one synthetic origin. Two
distinct authority workers issue the startup views from signed snapshots
in the owned temporary lab directory. The supervisor retains the minimum
revision separately from those files. After restart, A remains revoked
and B connects with its unchanged grant. Missing authority or a restored
snapshot below the retained minimum must leave listeners closed and create
no origin requests.

`lab_authority_process_restart_verified` describes only this test-process
replacement. The per-run signing identity and minimum are retained by the
supervisor, outside the snapshots; the signing key is never persisted.
The report does not establish restart of a deployed authority, crash or
power-loss durability, whole-host rollback protection, or pilot readiness.

For the joined enrollment-to-restart proof on local Docker:

    python -B -m nbsr.operator_cli lab-restart --docker

This variant uses the existing authenticated **synthetic enrollment** fixture.
Its issued RouteGrant is the exact grant used before and after restart; the
JSON records the matching hash and the container cleanup result. The
allowlisted, pinned Docker image runs with no external network, no published
ports and a synthetic HTTP origin. No installed instance or production trust
is enabled. The synthetic grant clock and the real startup-proof expiration
clock are checked separately.

### Add a device after gateway startup (isolated live-enrollment lab)

From the existing terminal, type `lab-live` without a selected project.
This builds only the local test worker offline. The worker starts a new
loopback-only gateway and an owned mock origin; it does not attach to a
running installation or expose a management listener. The lab is bounded
to 48 seconds after startup.

At the lab prompt, run:

```text
status
probe C
pair C
pending
approve C <CODE>
probe C
grant C service.example
revoke C
restart
exit
```

C is absent at startup. The simulated client shows a one-use pairing code
(30 seconds; at most three failed entries). The pending list shows only a
synthetic user label and the public certificate fingerprint. Approval
checks the code and a signed proof tied to this installation and device;
it does not verify a real person, a device hostname or network address.
Successful enrollment does not grant access. The grant uses the existing RouteGrant
format and the gateway verifies the new lab policy before reporting that
C reached the application. Revocation cancels C and denies a fresh request
while B finishes on its existing stream. Restart recreates the lab gateway
listener and loads the retained revision from a separate temporary
directory; it is not a full-host rollback or authority process test.

There are no real clients, external credentials, SSH steps, pilot access,
or production changes. The command reports readiness and pilot authorization
as false, even when the lab passes. The public runtime keeps its existing
static allowlist.

### Real local gateway (opt-in, separate from lab)

The real local runtime serves only a user-configured HTTP GET / origin on
literal 127.0.0.1. It binds a QUIC/mTLS gateway on a second loopback port.
The version-one config reserves a third distinct loopback port for the
startup binding; it does **not** start a browser/TCP proxy. Use an NBSR
client with a provisioned certificate, proof key and signed RouteGrant.
This profile is not a public deployment recipe.

Build the native component explicitly from `client/nbsr-go-client`:
`go build -mod=readonly -modfile roadmap-join.mod -tags nbsr_local_runtime -o <operator-path> ./cmd/nbsr-local-gateway`.
Normal builds and the synthetic lab are unchanged. Startup never builds
software or uses banked lab credentials.

Create two **new** private sibling directories for authority and gateway
state using the component's `-authority-mode mkdir -authority-state <new-directory>`.
Run its `-authority-mode keygen -authority-key <authority-dir/key>` to
generate the operator public pin; on Windows the private seed is protected
with user DPAPI, and on Linux the directory/file must be owner-only.
Supply your own gateway TLS certificate and key, provisioned client
certificate, proof public key and signed RouteGrant. Do not use developer
fixture material. The public config shape is:

    {
      "version": "nbsr-local-runtime-v1",
      "installation": "<unique 32 bytes as lowercase hex>",
      "authority_key": "<keygen authority_key_hex>",
      "source_operator": "<client source operator>",
      "gateway": "127.0.0.1:18080",
      "reserved_proxy": "127.0.0.1:18081",
      "origin": "127.0.0.1:18082",
      "tls_certificate_sha256": "<SHA-256 of the gateway leaf DER as lowercase hex>",
      "routes": [{
        "service": "<RouteGrant service>",
        "source_edge": "<client source edge>",
        "destination_operator": "<destination operator>",
        "destination_edge": "<destination edge>",
        "issuer_kid": "<RouteGrant issuer key ID>",
        "port": 443,
        "issuer": "<RouteGrant Ed25519 issuer public key as lowercase hex>",
        "client_proof": "<client Ed25519 proof public key as lowercase hex>",
        "grant_digest": "<SHA-256 of the exact signed RouteGrant as lowercase hex>",
        "client_certificate_der": "<base64 of the exact DER client leaf>"
      }]
    }

Policy is a JSON list of allowed grant digest strings (0–2); an empty list
explicitly denies all pinned grants. Provision once with native options
`-authority-mode init -config <config> -policy <policy> -authority-state <authority-dir/state.json> -authority-key <authority-dir/key> -retained-state <gateway-dir/floor.json>`.
Provision creates separate signed stores and refuses to overwrite them.
Edits to the exact deployment config require a new operator provision.
For a deliberate policy update, replace the local allowlist and use the
same authority command with `-authority-mode update`. The running gateway
refreshes challenge-bound operator signatures every 300 ms and only
applies a signed canonical subset of the installation's pinned grants.
That interval is a polling target, not a guaranteed revocation latency.
A verified removal cancels only the matching active transfers and denies
new requests; an unavailable signer cannot extend the last signed lease.
On restart, provide the new policy snapshot; a stale one will not bind.
The streaming path is limited to known-length HTTP 200 bodies up to 8 KiB
and still requires an exact, authorized loopback GET /. Bytes already
delivered cannot be withdrawn from a client.

From the repository root, run the installed gateway in the foreground:

    python -B -m nbsr.operator_cli start --profile local --config <config> --gateway-exe <operator-path> --policy <policy> --retained-state <gateway-dir/floor.json> --tls-cert <server-cert.pem> --tls-key <server-key.pem> --authority-state <authority-dir/state.json> --authority-key <authority-dir/key>

`LOCAL_GATEWAY_ACTIVE` means the signed startup was accepted and the
local listener is bound. It does not mean the application health was
checked. The origin is not launched by this command. Ctrl+C cancels and
closes the listener; policy/floor state is retained. The signer child
uses a private fixed-length pipe; the gateway does not load the signing
key. Same-user processes are **not an OS privilege boundary**. Keep the
two state directories separate and exclude authority state from gateway
restore. Whole-host rollback resistance is outside this profile.
