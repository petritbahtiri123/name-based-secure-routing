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
