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
