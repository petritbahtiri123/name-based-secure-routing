# Selective revocation during active traffic

[Six remote development trials](stage11-selective/remote/README.md) | [Full two-gateway results](#final-evidence) · [Reproduction](#fresh-reproduction) · [Verified manifest](stage11-selective/verified.json)

**Historical ingress-only profile.** For the full selective trial see below. This is a
separate test profile. The synthetic TCP origin attaches directly to the
Go gateway on an internal network. Two client containers share a second
internal network with that gateway. No ports are published.

## Reproduce

Use a full checkout including this patch. Run from the repository root
in Windows PowerShell with local Docker Desktop Linux/amd64, Go 1.26.5,
the provisioned module cache and repo Python environment. Use the normal
resource limits and supervisor. No registry pull is needed. Use a new
output directory. The controller imports an ephemeral scratch image
containing only the test executable. It removes resources by run label.

~~~powershell
$out = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$env:GOPROXY = 'off'
$env:GOTOOLCHAIN = 'local'
$tags = 'connector_development,stage6_quic,stage11_quic'
Push-Location interop/nbsr-go-peer
go test -mod=readonly -p 2 -count=1 -tags $tags -run '^TestSelectiveBinding$' ./wirepeer
go vet -mod=readonly -p 2 -tags $tags ./wirepeer
$env:GOOS = 'linux'
$env:CGO_ENABLED = '0'
go test -mod=readonly -p 2 -tags $tags -c -o "$out/lab" ./wirepeer
Pop-Location
python -B -m scripts.stage11_selective "$out/lab" "$out/deny.json" deny
python -B -m scripts.stage11_selective "$out/lab" "$out/terminate.json" terminate
~~~

## Interpretation

- Each workload uses its own pinned leaf, PoP key, one-use fixture issuer
  and signed grant for the same service. Logical workload name is shared.
  Stream 4 is scoped to each connection. Compare channel/stream pairs.
- The isolated Python issuer signs a domain-separated canonical Core
  Revocation with a fresh in-memory key pinned over controller stdio.
  In this test only, ROUTE targets SHA-256 of exact signed grant bytes.
  The gateway reconstructs the expected record against the admitted grant
  at fixed fixture time. This test assignment is not a protocol allocation,
  federation enforcement code or commissioned authority.
- Both clients must receive two origin frames before issuance. Both policies
  deny A's next application stream at the credit preface (stream 8) on the
  original connection, before HTTP bytes. This is not a fresh RouteOpen.
  The origin checks the two exact GETs and fails on a third connection.
- Deny-new (Core 1) leaves both responses active. Terminate-active (Core 2)
  requires a remote QUIC reset with the dedicated code, confirmed backend
  reader exit and observed EOF at the origin for A. The origin does not
  receive the decision. Its post frames are triggered only after the
  controller observes enforcement and the retry result. B must read both
  new frames on its original stream. EOF at the client, wrong reset, timed
  out worker, lost connection or missing cleanup cannot count as success.
- Go event ns are local monotonic offsets per process. Python issuance uses
  monotonic_ns. Collection order is not a shared timeline. Uncertainty is
  uncalibrated. Compare phases by barriers, never subtract across roles.
- On base 291394e3725150f5252d6bcc75a987ae80b913b3 the final pair recorded
  A/B frame counts 4/4 (deny) and 2/4 (terminate), one request per client
  in each mode. Both runs confirmed resource cleanup.

## Boundary in the unmodified base

The Stage 11 Go ingress terminates the client identity. The Rust destination
authenticates a separate gateway grant. Its Quinn accept_route_revoke
requires the downstream session, channel, route and grant digest and a fresh
control sequence. The Go interop core has no ROUTE_REVOKE sender. The
connector_p2d_split relay accepts one application path, applies registration
R2 before dispatch and reads to EOF. A registration KAR decision would
target the shared owner. Do not pass client credentials to B or invalidate
the registration as a substitute. The isolated build below adds a verified per-flow
association to independent downstream channels, authenticated downstream
revoke delivery, and multiplexed incremental relay and Connector cancellation
under one registration. No pilot, cross-host or production claim follows.

## Full selective development trial

**PASS in the isolated conformance build.** Base
`291394e3725150f5252d6bcc75a987ae80b913b3` plus the local changes and
`scripts/stage11_selective_rust.patch`. The selected historical transport
authority and default binaries are unchanged. The patch is for a separate
build pending review. It adds a bounded non-final send to the existing Quinn
writer under connector-conformance, retaining quota and cancellation checks.
Individual chunks are at most 512 bytes and the test caps each response at
4096 bytes. A normal send still finishes the response.

The two workloads use separate certificates, proof keys, grants and sessions
under the same logical workload name. Both enter the Go gateway. It opens
one independent authenticated QUIC session per flow to Rust, each with
a fresh challenge, channel and distinct signed grant under the gateway's
own development identity. No client credential or trace ID is exported to
Rust. Controller observations correlate the local IDs. Rust admits both
through the native registration guard. Connector streams 1 and 5 use a
single outbound QUIC connection to Rust. Only the Connector and synthetic
origin share the private network. Six containers, three internal networks,
one Docker Desktop host. The runner verifies membership and internal flags.

The test issuer signs the Core decision as above. Only termination produces
a downstream Core v0.2 ROUTE_REVOKE. This uses the actual downstream
session ID, request ID, sequence 3, channel, route and signed grant digest.
Rust rejects local wrong-channel and wrong-grant mutations before applying
the wire message, then rejects replay. It stops only the matching Connector
stream. The Go gateway requires the Rust stream reset before reporting
successful cancellation. The Connector interrupts its private read and the
origin must see the corresponding EOF. The origin receives no expected mode.
The same native registration must remain eligible until controlled teardown.

### Final evidence

| Run | Core decision | A frames pre/post | B frames pre/post | Origin requests A/B | Cleanup |
| --- | --- | --- | --- | --- | --- |
| s11-sel-219d8b620319 | terminate active | 2/0 | 2/2 | 1/1 | confirmed |
| s11-sel-9713df7e18c1 | deny new | 2/2 | 2/2 | 1/1 | confirmed |

Both runs use the same three binaries. See the [verified manifest](stage11-selective/verified.json),
[termination trace](stage11-selective/trial5.json) and [deny-new trace](stage11-selective/trial6.json).
Only the recorded command paths were made portable. Raw local traces and
the pre-publication patch have separate hashes in the manifest. Rust timestamps are Instant offsets from relay startup.
Connector stop is timestamped at controller observation. The registration
fixture uses controlled logical time. No cross-process latency bound follows.
There is no inference about traffic already buffered at the time of a
decision. Pre frames were acknowledged by the application before issuance.
Post generation begins only after the corresponding decision and retry
receipts. Tests use a single low-rate pair, with different scopes from the
previous Stage 11 matrix, DNS and restart tests.

### Fresh reproduction

Use a fresh LF checkout of the development commit containing this report.
The outer changes are already included in that commit.
Keep the runner checkout unchanged. Make a disposable source copy including
all the changes, Git vectors and fixtures. In that copy only run
`git apply --check scripts/stage11_selective_rust.patch` then
`git apply scripts/stage11_selective_rust.patch`. Check the selected
source gate against the unchanged base separately. The experimental build
does not establish acceptance of a successor authority.

With provisioned offline dependencies, build the three executables in that
copy on Linux amd64 with Go 1.26.5, the existing Rust toolchain, C compiler
and compatible Linux runtime. Use the build supervisor and a verified Cargo
cache. Set OUT to a fresh absolute directory. The runner uses a local
pinned Linux runtime image starting 408fe88047ce and imports an ephemeral
scratch image for the Go roles. No registry pull is performed.

~~~sh
set -eu
mkdir -p "$OUT"
export CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
tags=connector_development,stage6_quic,stage11_quic
(cd interop/nbsr-go-peer
 go test -mod=readonly -p 2 -tags "$tags" -c -o "$OUT/wirepeer" ./wirepeer
 go test -mod=readonly -p 2 -tags "$tags" -c -o "$OUT/connector" ./connector)
cargo test --config 'profile.release.package.nbsr-connector-stage3.opt-level=0' --release --locked --offline --manifest-path crates/nbsr-connector-stage3/Cargo.toml --features connector-storage-fixture,connector-conformance --jobs 1 --test connector_stage3_live --no-run --message-format=json > "$OUT/build.jsonl"
python3 - "$OUT" <<'PY'
import json, pathlib, shutil, sys
out = pathlib.Path(sys.argv[1])
rows = [json.loads(line) for line in (out / "build.jsonl").read_text().splitlines()]
binary, = [r["executable"] for r in rows if r.get("executable") and r["target"]["name"]=="connector_stage3_live"]
shutil.copy2(binary, out / "rust-stage3-live")
PY
~~~

On the Windows controller use the original runner checkout with the
local changes. Point $out to those three executables and use fresh outputs.

~~~powershell
python -B -m scripts.stage11_selective "$out/wirepeer" "$out/terminate.json" terminate --full
python -B -m scripts.stage11_selective "$out/wirepeer" "$out/deny.json" deny --full
~~~

The full runner requires the isolated Docker Desktop context and does
not use SSH. No persistent installation, commissioned issuer, production
revocation feed, fresh login, WAN, capacity or pilot claim is supported.
