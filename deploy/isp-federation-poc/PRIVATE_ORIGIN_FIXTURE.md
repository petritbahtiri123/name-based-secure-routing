# Private-origin fixture handoff

Status: **UNIT_TESTS_PASS / LIVE_NOT_RUN**. Three fixture unit tests pass on Windows after measurement clearance. Source and tests were authored together during the prior execution hold; no literal fixture RED is claimed. Adapter tests are separately verified. Docker startup is externally blocked by the existing `Docker/run/dockerInference` reparse-point unlink error; no deletion, reset, installation, image pull or Docker command was attempted here.

## Executable subset

`private-origin/main.py` is a stdlib-only single-threaded TCP fixture on port 8080. It handles one bounded request per connection, with at most 4096 request bytes, two seconds to finish headers, a two-second response deadline and a listen backlog of 16. It accepts only `GET / HTTP/1.1` for `Host: service-a.nbsr.test:8080`; rejects duplicate Host, body framing, NUL, malformed headers and trailing bytes already received; and returns exactly `hello from isolated private origin through NBSR` with computed Content-Length. The Origin Connector remains responsible for validating the complete stdin request before connecting; this fixture is not an authorization component or general HTTP server.

`/state/counter.json` holds only `connections`, `accepted_requests`, and `rejected_requests`. Every accepted TCP connection increments `connections` before parsing, so rejected traffic cannot disappear from isolation evidence. Counter writes are atomic. A fresh state directory is required; unexpected counter/storage failure terminates the fixture instead of serving with missing accounting. Collect the counter **before** teardown: `/state` is a bounded ephemeral tmpfs, not durable evidence. No client IP, identifier, path, request body, key or certificate is logged. The authoritative orchestrator must preserve counter snapshots and exact container identities in raw evidence.

`Dockerfile.fixture` requires an externally verified immutable Python base reference via `PYTHON_IMAGE`; it has no default, invented hash or package installation. Build context is the repository root. The runtime uses UID/GID 65532. `fixture.compose.yaml` is intentionally an **origin-only** definition: one private internal network, no published ports, no outside network membership, read-only root filesystem, dropped capabilities, no-new-privileges, resource limits and no image pulling. It is not the complete seven-service PoC and cannot demonstrate secure-route success or client isolation by itself.

## Commands after measurement and environment clearance

First validate the fixture tests and syntax from the repository root:

```text
python -m unittest discover -s deploy/isp-federation-poc/private-origin -p test_main.py
python -m py_compile deploy/isp-federation-poc/private-origin/main.py
```

No fixture RED/GREEN closure is claimed from a passing test run alone. No Docker tests should run until the existing Docker startup error is resolved through an authorized supported path.

For a future build, set `PYTHON_IMAGE` to a verified Python slim image reference ending in `@sha256:` followed by 64 lowercase hexadecimal digits, then record the exact reference and its provenance. Do not use a floating tag. The exact build argv is:

```text
docker build --network=none --pull=false --build-arg PYTHON_IMAGE=<verified-reference> --file deploy/isp-federation-poc/Dockerfile.fixture --tag nbsr-isp-origin-fixture:<source-sha> .
docker image inspect nbsr-isp-origin-fixture:<source-sha>
```

Angle-bracket values are required operator-resolved inputs, not executable defaults or existing results. Retain build output and image inspection; set `NBSR_ISP_FIXTURE_IMAGE` to the inspected immutable `sha256:<image-id>` (or an actual verified repository digest). Validate its exact 64-hex form before Compose. The local image must exist; `pull_policy: never` forbids fetching it as a fallback. Then validate:

```text
docker compose --project-name nbsr-isp-origin-<unique-run-id> --file deploy/isp-federation-poc/fixture.compose.yaml config --quiet
```

Do not start this fragment alongside a separate full PoC project and assume their private networks are shared. Integrate the same origin service under the full project's `isp_b_private` network and verify live membership first. No host port should be added to make tests convenient. Counter inspection can use the container's existing Python executable through exact-project `docker compose exec`; it must not mount the Docker socket into any container.

## Full topology boundary still open

The unchanged Go demo-client readiness has capitalized fields `Schema`, `Proxy`, `SyntheticIP`, `State`, with schema `nbsr-demo-client-ready-v1`. Its endpoint-only TCP adapter projection must be derived from `Proxy` after validating `State=ready`. The Go runtime CLI supports `--config`, `--bootstrap`, `--ready`, `--runtime-root`, `--build-root`; it enforces existing root-containment validation, so arbitrary container paths must not be guessed. The authority supports `--listen`, `--runtime`, `--client-bootstrap`, `--runtime-admission` and remains loopback-only.

Remaining integration code must produce valid contained runtime artifacts, the exact hashed Origin Connector backend map, federation admission preflight and digest correlation, and an endpoint-only Rust readiness copy. It must enforce ordered startup before adapters/workload, all seven services' exact network membership, four direct-origin denial probes, failure/recovery scenarios, and full cleanup. These are implementation work, not external blockers. The demo-only build parent now selects fixed `/opt/nbsr-build/nbsr-demo` on Linux while retaining the existing Windows hierarchy and containment/hash guards; Windows config tests pass, Linux-only tests still require actual Linux execution. No frozen runtime or authority change is implied by this handoff.

## Stage 5 development relay

The Go adapter reads at most 1024 bytes from `origin-config.json` in its working
directory. The existing two-field `nbsr-isp-origin-config-v1` fixture still
selects `private-origin:8080` for `service-a.nbsr.test:8080`. To select one
private backend explicitly, use exactly these five fields on the origin side.

```json
{
  "schema": "nbsr-origin-config-v2",
  "private_cidr": "10.42.0.0/24",
  "service_authority": "reports.private.example:8080",
  "origin_host": "reports-backend",
  "origin_port": 9000
}
```

Use lowercase DNS names and an integer backend port from 1 through 65535.
The adapter accepts exactly one IPv4 answer inside the canonical RFC 1918
prefix and dials that literal once. It preserves the presentation Host and
the bytes of a bodyless `GET /`. Both messages are limited to 4096 bytes.
Only complete HTTP 200 responses pass. The adapter uses a three-second
deadline. Its stderr marker counts successful completions. Count requests
at the origin itself when testing failure or disconnect.

### Reproduce the local matrix

Run the following from the repository root with provisioned caches and a
new absolute output directory in `ARTIFACTS`. Use Linux amd64 binaries and
the existing bounded build supervisor. The live test inventory comes from
Cargo's `compiler-artifact` record for the integration target.

```sh
go test -mod=readonly -p=2 -timeout=30s deploy/isp-federation-poc/origin-connector/main.go deploy/isp-federation-poc/origin-connector/main_test.go
go build -p 2 -mod=readonly -o "$ARTIFACTS/origin-connector" deploy/isp-federation-poc/origin-connector/main.go
go -C interop/nbsr-go-peer test -p 2 -mod=readonly -tags connector_development -c -o "$ARTIFACTS/go-connector" ./connector
cargo test --locked --offline --release --jobs 1 --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture,connector-conformance --test connector_stage3_live --no-run --message-format=json
```

Copy the emitted executable to `$ARTIFACTS/rust-stage3-live`. Mount the
directory read-only at `/artifacts` and the repository read-only at `/src`
in a disposable Linux container with Python 3, a lowercase hostname and a
dedicated internal Docker network with a private IPv4 address. Publish no
ports. Run the following in that container.

```sh
python3 -B /src/interop/nbsr-go-peer/connector/stage5_local.py
```

The harness selects the signed development service `service.example:8080`.
The Rust gateway admits HELLO, RouteGrant/PoP and credited application traffic.
A server-initiated bidirectional stream on the registered outbound QUIC
connection carries one request and response, delimited by FIN. This framing
is local to the development test. The Go worker launches the adapter in a
fresh directory with the test origin configuration. A TCP listener counts
connections and checks the exact request. The disconnect fixture signals
receipt before the gateway closes the connection and exercises a fresh
registration to check for replay. Remove the disposable container and its
dedicated network after the run. See the [local results](../../docs/reviews/2026-12-12-stage5-local-origin.json).

### Split Stage 5 fixture

Use the same Linux build commands above with the pair-aware sources. Copy
the connector scripts `stage5_local.py`, `vm_pair.py` and `vm_pair_stage4.py`
from `interop/nbsr-go-peer/connector/` next to the three executables
without changing its bytes. In the internal container mount a fresh writable
results directory at `/results`. Run the supervisor from the read-only source
tree with Python 3.10 or later.

```sh
python3 -B /src/interop/nbsr-go-peer/connector/vm_pair_stage5.py --artifacts /artifacts --evidence /results/local.json
```

Only after separate authorization for the test pair, run from the controller
at the repository root with the same files and a new evidence path.

```sh
python -B interop/nbsr-go-peer/connector/vm_pair_stage5.py --artifacts "$ARTIFACTS" --verified-local "$RESULTS/local.json" --evidence "$RESULTS/vm.json"
```

The controller checks the local matrix and file hashes, both host identities,
resources and the client-side short name. It verifies SHA-256 after transfer.
The Rust gateway runs HELLO/P2D locally. Registration and the private-origin
request and response use the same cross-host QUIC connection to the Go worker.
The adapter and temporary TCP sink both run on the client host. The sink
reports exact request and connection counts. For disconnect the gateway waits
for a receipt over supervisor IPC before closing QUIC. A new registration
must cause no replay. The test uses fixture authority and logical lease time.

Require both worker exits, ownership and socket receipts, no remaining UDP
bindings or TCP listeners on recorded ports and removal of both staging roots.
Inspect retained evidence on failure. Never remove an unconfirmed worker's
directory or assume a failed attempt cleaned up.

### Stage 5 development acceptance, 2026-12-12

The [retained pair evidence](../../docs/reviews/2026-12-12-stage5-two-vm-origin.json)
records 12/12 local and 12/12 two-VM passes with identical artifact hashes
and sink observations. The run used base `7dd38f5f0147b9fd2e51d11988a29396830dc811`
plus the recorded working-tree patch. Source and patch hashes describe the
trial before this acceptance note and a formatting-only line split in
the Stage 4 helper. The records index hashes local logs. For a new run,
generate fresh local evidence with the same helper bytes on both runs.

| Cases | Observed result per case |
| --- | --- |
| allow | One TCP request and the exact HTTP 200 response at the application |
| wrong-host, wrong-port, wrong-method, wrong-path, wrong-grant, stale | Zero TCP connections and zero origin requests |
| oversized, incomplete, non-200, stall | One request, no response payload forwarded |
| disconnect | One confirmed request before QUIC close, no replay on fresh registration |

The first local supervisor missed unregistered receipts. The first VM run
failed hostname resolution and required explicit removal of four fixture
databases after process exit. Both roots were then confirmed absent. The
second VM run reached ten passes before timeout and removed both roots.
The final run used the verified short name and compressed transfer with
post-decompression checks. It took 103.3 seconds including remote cleanup.
Both workers exited successfully. Each case released two client UDP sockets.
Both hosts confirmed socket checks and removal of their staging directories.

This completes the single-request development matrix. Production authority,
a separate network hop for HELLO/P2D and a separately hosted backend remain
outside this evidence.

## Stage 6 direct QUIC development pair

Use the Stage 5 split setup above with rebuilt workers and an absolute,
fresh `ARTIFACTS` directory. Add the client using the existing demo module
pins in a disposable alternate modfile. From the repository root on Linux
with provisioned caches, run the build under the same resource supervisor.

```sh
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
client="$PWD/client/nbsr-go-client"
mod="$ARTIFACTS/stage6.mod"
cp "$client/demo/go.mod" "$mod"
cp "$client/demo/go.sum" "$ARTIFACTS/stage6.sum"
go -C "$client" mod edit -modfile="$mod" -module=nbsr.local/client/nbsr-go-client \
  -droprequire=nbsr.local/client/nbsr-go-client -dropreplace=nbsr.local/client/nbsr-go-client \
  -replace=nbsr.local/interop/nbsr-go-peer="$PWD/interop/nbsr-go-peer"
go -C "$client" test -mod=readonly -modfile="$mod" -p 2 -ldflags="-s -w" \
  -tags connector_development,stage6_quic \
  "-gcflags=nbsr.local/client/nbsr-go-client/internal/authority=-trimpath=$client/internal/authority=>." \
  -c -o "$ARTIFACTS/go-stage6" ./internal/authority
worker=$(sha256sum "$ARTIFACTS/go-stage6" | cut -d ' ' -f 1)
go -C "$client" build -p 2 -mod=readonly -tags connector_development,stage6_quic \
  "-ldflags=-s -w -X nbsr.local/client/nbsr-go-client/internal/stage6.workerSHA256=$worker" \
  -o "$ARTIFACTS/" ./cmd/nbsr-client ./cmd/nbsr-operator
cp docs/protocol/registries/federation-v0.1-development.json \
  vectors/core-v0.2/artifacts/valid/objects/route-grant-sign1.cose \
  vectors/core-v0.2/keys/test-only-route-grant-ed25519-public.hex \
  vectors/core-v0.2/keys/test-only-session-ed25519-seed.hex "$ARTIFACTS/"
git show HEAD:crates/nbsr-transport/tests/fixtures/connector_gateway_route_development.json > "$ARTIFACTS/connector_gateway_route_development.json"
```

Use the same isolated local container and mounted artifacts as Stage 5.
The unmodified Stage 5 invocation still selects its historical 8080 matrix.

```sh
python3 -B /src/interop/nbsr-go-peer/connector/vm_pair_stage5.py --stage6 --profile development --enroll-initial --artifacts /artifacts --evidence /results/stage6-local.json
```

Only with separate test VM authorization, run on the controller from the
same source and require matching local evidence before staging.

```sh
python -B interop/nbsr-go-peer/connector/vm_pair_stage5.py --stage6 --profile development --enroll-initial --artifacts "$ARTIFACTS" --verified-local "$RESULTS/stage6-local.json" --evidence "$RESULTS/stage6-vm.json"
```

### Development v4 command boundaries

The supervisor supplies matching pair scopes. On Linux, `nbsr-client`
requires explicit initial fixture enrollment. Its child `nbsr-operator`
accepts only the development profile and matching scope. Both commands
replace themselves with a fixed role in the same hash-pinned Go test worker
using /proc/self/fd. Keep artifacts read-only during execution. Rebuild both
commands whenever that worker changes. The pin detects mismatched artifacts,
not a malicious builder. Untagged builds refuse to launch. The Rust destination
remains the development test target. The CLI flag selects fixture enrollment,
not an independently provisioned credential. Only matching v4 single-pair receipts can stage v4.

### Shared development behavior (v2 through v4)

The Go client, its separate HTTP/2 operator process, Connector and TCP sink
run on the client host. The Rust destination runs on the server. Both QUIC
connections cross hosts in VM mode. The supervisor selects the development
workers `TestStage6PairRelay`, `TestStage6DevelopmentOperator` and
`stage6_development_destination`. They are bounded test entrypoints.
Use only original Git bytes for the public Core session seed. Both the
supervisor and the client-side launcher check its hash before use. Anyone
can sign with this published test key. Never replace it with a private key.

The client pins an ephemeral TLS certificate supplied by its operator child
over a private pipe. Authority time, enrollment and checkpoint trust remain
fixtures. Go verifies the returned signed grant, creates fresh session,
request and channel IDs, and signs the Core transcript for the new Rust
challenge. The negative control uses an independent Core admission instance
with the new challenge and old signature. It must reject without reservation.
This control does not send a second application request.

Require a changed policy to fail before listening, one exact request to
service.example:8443, the expected HTTP 200 body and FIN, send ACK and all
worker exits zero. The backend port stays independent. After stopping the
operator, the client must fail restart and the prior route must remain unusable.
The operator checks its own socket by rebinding. The controller verifies the
reported QUIC, proxy and origin sockets and removal of both remote roots.

The single-instance schema still admits only offline mode. These workers
do not install persistent signing providers, independent operational commands,
a separate authority host or isolation of the origin from a co-located client.

### Historical v1 development evidence, 2026-12-12 (fixed proof)

[Source and binary hashes, local and VM receipts](../../docs/reviews/2026-12-12-stage6-direct-quic.json)
cover the working changes on base `da18b328`. The first VM run failed without
an application startup receipt. After worker exit, the remaining owned client
files and four server fixture databases required explicit cleanup. Both roots
were confirmed absent. The retry waited for the client before starting the
other workers. The single allow case passed in 81.23 seconds including remote
cleanup. Both hosts verified staged hashes, zero exits, absent sockets and
removed staging. The separate 12-case Stage 5 regression ran locally.

### Development v2 evidence, 2026-12-12

[Working sources, artifact hashes and receipts](../../docs/reviews/2026-12-12-stage6-fresh-pop.json)
record three local runs and one two-host run on base `da18b328`. Each passed
the allow case with one connection, one request and HTTP 200. The server
rejected the stale signature in the independent control. Restart after
operator shutdown failed closed. The VM trial took 84.19 seconds including
remote cleanup. Both hosts confirmed hash verification, zero worker exits,
absent sockets and staging removal. The 12 Stage 5 cases ran locally.


### Development v3 local checks, 2026-12-12

[Local receipts and hashes](../../docs/reviews/2026-12-12-stage6-commands.json)
cover three repetitions of the same allow case, 11 launch refusals and
the separate 12-case historical regression. Restart now rejects checkpoints
before issuance and latches readiness off on an observed rollback before
issuance. Revoked grants stay unusable after fresh restart. Control readiness
alone does not authorize a route.

### Development v4 local process replacement, 2026-12-12

Use original Git bytes for the gateway route fixture in both the Rust build
and staged artifacts. The supervisor pins the public record before staging.
The Rust destination checks it against the embedded service, policy and
issuer fixture before binding. This is a single allowed test configuration.

In the same isolated local container with a fresh output path, run

```sh
/artifacts/rust-stage3-live --ignored stage6_wall_clock_rejects_historical_grant
python3 -B /src/interop/nbsr-go-peer/connector/vm_pair_stage5.py --stage6 --profile development --enroll-initial --local-restart --artifacts /artifacts --evidence /results/replacement.json
```

[Local results and hashes](../../docs/reviews/2026-12-12-stage6-replacement.json)
cover two complete process lifetimes with independent initial enrollments.
The first destination records the live credited channel ID and a digest of
the session ID in a private temporary directory. Before HELLO and again
during a new credited stream, the replacement rejects use of the previous
channel, credit and stream permit. Both service requests must succeed with
fresh admission. The supervisor requires both worker groups to exit and
removes the witness. This is a clean restart, not a crash or disk restore.
The aggregate receipt cannot select remote mode.

Stage 6 remains open. The same signed request succeeds at fixture time
and returns `GrantExpired` at system time without reserving a channel.
A separately reviewed operational destination and client configuration
must supply current signed grants, enrollment and verified trust with real
time. The offline-only single-instance schema is unchanged. Persistent
identity provisioning belongs to milestone 9. Two-host fresh-proof
evidence covers v2 only.

### Local current-time grant check, 2026-12-12

[Results and source hashes](../../docs/reviews/2026-12-12-stage6-current-grant.json)
cover a separate HTTP/2 operator issuing a signed development grant for
service.example:8443. The exact enrollment, authority key and intent must
match. The operator copies a verified test grant template, replaces only the
validity interval and nonce and signs with the pinned public test seed.
Issuance ends 60 seconds after fixture startup. The checkpoint and signer
trust are test inputs. System time is not a commissioned clock.

Build the Go worker and Rust integration target as above. In a supervised
Linux container with networking disabled except loopback, mount the complete
test checkout at /src and the binaries at /artifacts, both read-only.
Use original Git bytes for the public test seeds. Do not add the issuer
seed to the pair artifacts or either VM.

```sh
cd /src/client/nbsr-go-client/internal/authority
NBSR_STAGE6_NATIVE_CHECK=local /artifacts/go-stage6 -test.run='^TestStage6CurrentHTTPGrant$' -test.v -test.count=3 -test.timeout=20s
```

Require three named passes. Without the opt-in, this Go test exercises
only the HTTP operator and client. With it, a private pipe delivers the
signed grant to Rust for independent signature, binding and time checks.
A modified signature must fail. The negative control inserts that grant
into the historical ROUTE_OPEN and requires the registered gateway to
return exactly `application authority window` before PoP, with zero
candidates and unchanged ownership. The old proof is not valid for the
new grant. The historical QUIC pair still uses its original grant.

At this checkpoint a positive current-time pair still needed signed registration
and commissioning evidence covering the same interval, fresh PoP and
ROUTE_ACCEPT bound to the new grant digest. Preserve the historical epoch,
its time gate and the separate v4 regression. This check does not authorize
runtime use, VM staging of the issuer or a production readiness claim.

### Joined current development profile, 2026-12-12

[Local evidence](../../docs/reviews/2026-12-12-stage6-joined.json) covers
`stage6-local-current-v1`. This profile accepts only local execution.
Keep the v4 artifacts and historical fixtures separate. Build the current
workers as above and use a fresh read-only mount for each generated input.
From the checkout root, with the provisioned Python test environment, run

```sh
pin=$(python -B -m scripts.stage6_local_current "$RESULTS/epoch.json")
```

The output path must be new. Mount that file at /current/epoch.json and
the original public vector vectors/core-v0.2/keys/test-only-route-grant-ed25519-seed.hex
at /current/issuer.hex for the local pair only. Keep the seed out of the
artifact list. Pass the printed digest as PIN to the isolated Linux test
container. Use the same bounded supervisor and internal network as v4.
Within 24 seconds of generation run

```sh
python3 -B /artifacts/vm_pair_stage5.py --stage6 --profile development --enroll-initial --local-current "$PIN" --local-restart --artifacts /artifacts --evidence /results/replacement.json
```

Omit `--local-restart` and choose a new evidence file for a single pair.
For the native controls use a separate network-disabled container with
the same epoch and binary, without the issuer seed or pair variables.

```sh
NBSR_STAGE6_CURRENT_SHA256="$PIN" /artifacts/rust-stage3-live --ignored --exact stage6_current_controls --nocapture
```

Require one named test pass, two delivered streams and four denied streams
with released sockets. Expiry, reconnect and the controller, normal and
emergency R2 controls use native HELLO/P2D and signed test evidence.
The R2 tests exercise pending requests and stream admission separately
from the Go HTTP flow. They do not prove revocation delivery to a live
customer or end-to-end HTTP denial.

The generator reuses the six-source commissioning fixture, v2 allowlists,
public signer rosters and gateway grant builder. It binds R2 targets and
the controller assignment to the new registered key and inventory. The
launcher pins the generated bytes. The operator checks wall time before
issuing a new nonce for the 60-second grant interval beginning at the
commissioning epoch. The shorter 24-second authority window still applies.
Rust independently checks the signed grant and returns its digest in
ROUTE_ACCEPT. Core admission checks the fresh challenge and proof.
The one-second registration expiry uses signed, controlled time steps
from the new epoch. It is not continuous trusted time synchronization.

Stage 6 remains open for reviewed operational configuration, independent
enrollment and commissioned time/trust. No current-profile VM run is
authorized by these commands. A remote design must keep signing local to
the operator and establish fresh matching evidence within the authority
window. Do not deploy a previously generated epoch or extend its lifetime.

### Stage 6 signed R2 matrix (development only)

This separate profile uses the same binaries and public inputs as v4, rebuilt
from the matching sources. The controller signs short-lived fixture grants.
Only the existing public session fixture goes to the client for proof of
possession. Never stage the RouteGrant issuer seed. The separate HTTP/2
operator verifies the supplied signature and serves the selected grant after
checking the exact acquisition request. This run exercises delivery of a
pre-signed grant. The local-current profile above tests online fixture issuance.

From the repo root, generate the local package with
`python -B -m scripts.stage6_local_current --matrix "$OUT/epoch.json"`.
Use a fresh output, take the printed SHA-256 as PIN and immediately mount the
file read-only at /current/epoch.json in the isolated Linux setup above.
No issuer mount is needed. Run inside that network with the artifact and
results directories mounted as before.

```sh
python3 -B /artifacts/vm_pair_stage5.py --stage6 --profile development --enroll-initial --signed-matrix --matrix-digest "$PIN" --artifacts /artifacts --evidence /results/local.json
```

Only on separately authorized free test VMs, run from the controller repo root
with the same artifacts and successful local receipt.

```sh
python -B interop/nbsr-go-peer/connector/vm_pair_stage5.py --stage6 --profile development --enroll-initial --signed-matrix --artifacts "$ARTIFACTS" --verified-local "$OUT/local.json" --evidence "$OUT/vm.json"
```

Three supervisors stay connected. Each case starts fresh workers. After
remote hash verification and readiness, the controller generates a fresh
package for each case. Each case must finish inside its 24-second window.
Both QUIC legs cross hosts. The application, operator, Connector and origin
share the client host. Rust runs on the server. Port 8443 is the service
authority, independent of the ephemeral origin port.

After reconnect and authenticated stream admission, the gateway checks
the request and current owner. For each negative it verifies and applies
a signed controller, normal or emergency R2 fixture before forwarding.
Require a native denial, gateway HTTP 403, exact client response and FIN,
and zero observed TCP connections and requests at the origin. The allow
control requires HTTP 200 and exactly one connection and request.
Require restart denial without the operator, released sockets, zero worker
exit statuses and removal of both staging directories. Fixture injection
does not prove live revocation distribution or production authority.

### Stage 6 live development profile

Use the existing development build above with the current sources and
rebuild both command wrappers with the resulting Go worker digest.
Copy the matching vm_pair*.py and stage5_local.py helpers to the artifact
directory. Keep the original public inputs and separate RouteGrant issuer
on the controller. Run these commands from the repository root in the
provisioned controller environment. Use fresh output paths.

For the local test, start a dedicated Linux container on an isolated internal
Docker network with hostname reports-backend, the artifact directory as the
only bind mount (read-only at /artifacts), two CPUs and 2 GiB RAM. The pinned
image is sha256:7d59795425e21fc5ff09eabea1aad314806e8f20d3a505c5e47cc2df0e20e53d.
Use the existing bounded supervisor and retain the full container ID in ID.
The controller checks the image, network and mounted bytes. Remove the owned
container and network after the test and verify absence.

```sh
python -B interop/nbsr-go-peer/connector/vm_pair_stage5.py --stage6 --profile development --enroll-initial --live-development --local-container "$ID" --artifacts "$ARTIFACTS" --evidence "$OUT/live-local.json"
```

Only with separate VM authorization and available hosts, supply the complete
local result from that build. The runner checks host identity, resources and
every artifact hash. Each host receives one compressed byte stream with fixed
file names, exclusive creation and exact lengths. The work deadline is 100 s
and cleanup must complete within 120 s from preflight.

```sh
python -B interop/nbsr-go-peer/connector/vm_pair_stage5.py --stage6 --profile development --enroll-initial --live-development --verified-local "$OUT/live-local.json" --artifacts "$ARTIFACTS" --evidence "$OUT/live-vm.json"
```

The NBSR operator role uses a dedicated HTTP/2 process. A separate one-shot
client process submits a signed enrollment for the explicitly pinned test
device. It writes only public identity and checkpoint state in a private
Linux directory. The parent checks the independent pipe digest, exact
device and generation floor after child exit, then calls StartPersisted
and requires a new signed ACP result. The parent holds the anchor for this
run only. The service proxy binds to loopback. Only the exact device,
service.example, TCP port 8443 and configured policy can request the grant.
The controller signs a fresh grant after the operator accepts that request.
The signed development time inputs retain the 24-second limit. Registration
expiry still uses controlled time steps. System clocks are not commissioned.

The gateway receives R2 trust inputs without events. After authenticated
stream admission it asks for the selected event. The controller generates
and delivers the signed fixture. The native verifier must deny new dispatch
on the same owner. The gateway returns 403 with zero observed origin connections
and requests. A separate fixture signal then drives the operator to return
a signed revoked ACP result on restart. This tests two enforcement points,
without claiming an independent production revocation feed. All four cases
also stop the operator and require restart failure. The allow control requires
one origin connection, one request and HTTP 200. Require clean worker exits,
socket release and both staging roots absent.

**2026-12-12 decision.** Stage 6 is closed for the development profile.
The [evidence record](../../docs/reviews/2026-12-12-stage6-live.json) covers
four local and four two-host cases. The first remote attempt timed out after
three cases. A single compressed transfer per host reduced observed staging
from 80.06 to 30.01 seconds on the repeat. Both attempts retained the same
binary digests and time limits. Earlier open items concerning operational
provisioning, commissioned time, durable key custody and pilot deployment
remain outside this development result.
