# NBSR operator quickstart (Windows lab)

Use this walkthrough to enroll a test device, grant access to a synthetic
application, and verify that revoking one client does not interrupt another.
Everything runs locally. This is not a production deployment or a pilot.

## 1. Open the shell

You need Windows x64, Git, Python 3.12-3.14, and Go 1.26.5 or later on PATH.
Do not use an elevated shell. Docker, a remote server, and credentials
are not required. The lab uses TCP loopback port 18761 for its synthetic app.

In PowerShell, clone into a new directory. If you already have a current
checkout of the development branch, open PowerShell at its root instead.

```powershell
git clone --branch codex/nbsr-v3-wp0-wp1 --single-branch https://github.com/petritbahtiri123/name-based-secure-routing.git nbsr-operator-lab
Set-Location -LiteralPath .\nbsr-operator-lab
python --version
go version
```

The lab does not download modules while running. If this is your first run
and the Go modules are not cached, prefetch the pinned dependencies while
online from the repository root:

```powershell
Push-Location -LiteralPath .\client\nbsr-go-client
try {
    go mod download '-modfile=roadmap-join.mod'
    if ($LASTEXITCODE -ne 0) { throw 'Go module download failed' }
} finally {
    Pop-Location
}
```

Then launch the shell from the repository root:

```powershell
python -B -m nbsr.operator_cli shell
```

## 2. Run one command at a time

Wait for the `nbsr>` prompt after each command. If a step fails, stop and
check `status` and `logs` rather than skipping it.

| Command | Expected result |
| --- | --- |
| `quickstart` | Creates a fresh lab workspace and prints where it is. |
| `status` | Reports `NOT_STARTED` in a fresh workspace. |
| `enroll` | Registers a test device. Zero requests reach the app. |
| `grant` | Issues a separate signed test grant. One request reaches the app. |
| `rehearse-revoke` | A's active stream stops and A's retry is denied. B stays on the same stream. |
| `logs` | Lists action outcomes for this shell, not raw packet or gateway logs. |
| `export` | Writes redacted `evidence.json` after all three checks pass. |
| `exit` | Closes the shell. Each completed active check has already stopped its own test processes. |

`rehearse-revoke` uses fresh test grants for the two streams. The earlier
`grant` command's test runtime has already stopped. `status` describes
recorded lab results, not the health of a live deployment.

## 3. Keep the evidence

In the workspace printed by `quickstart`, you will find:

- `operator.jsonl`: action outcomes, including failed steps.
- `evidence.json`: the report to review and share. It excludes private keys,
  raw grants, machine paths, and device hashes. It does not certify a
  deployment or constitute independently signed evidence.

Do not share the whole workspace; it also contains the local enrollment
state. The shell will not overwrite an existing evidence file. For another
run, type `exit`, open the shell again, then use `quickstart`.

If a step fails, note the first failing command and the wording from
`logs`. Confirm the Go module prefetch succeeded and port 18761 is not
already in use. Do not stop someone else's process to free the port.

## Optional: rehearse Resolver → private application

At the same `nbsr>` prompt, without `--project`, type `lab-resolve`.
This separate Windows lab needs Rust/Cargo and the Windows build tools,
pytest and the pinned Python test dependencies, cached Go/Cargo dependencies,
and 8 GiB free on the checkout and temporary-directory drive. No Docker,
admin privileges, downloads, or remote server are used by the command.
It builds local test binaries offline and can take a few minutes.

A passing run reports `"passed": true` and `"cleanup_confirmed": true`.
The Go client requests the live binding, uses a signed test grant and
reaches the demo application once over QUIC. An absent resolver reply
must fail before forwarding. This command is not `nbsrctl start`, does not
alter the earlier Quickstart workspace, and reports `"ready": false` and
`"pilot_authorized": false` even on success. If it fails, report the
`stage` value instead of copying raw logs.

To choose the service name for the **installed-start lab proof** instead,
type `lab-resolve --service orders.nbsr.test` at `nbsr>`. Use a lowercase
DNS name ending in `.test`, not a URL or a real domain. This mode builds
the local Go gateway offline and needs the project's cached Go and Python
test dependencies, but not Rust. It creates the test record and grant for
the selected name, pins the grant to the isolated installation, and runs
the actual local startup. The origin is still a short-lived demo app;
this command does not connect an existing private app or register a domain.

To run a separate private sample application rather than the embedded demo,
type `lab-resolve --service inventory.nbsr.test --app inventory`. The inventory
process binds only to loopback and uses two synthetic items. The proof checks
the JSON bytes and an origin receipt on authorized access, no receipt after
the grant is removed, and shuts down the application and gateway. No existing
application, firewall, or system DNS settings are changed.

## Interactive command help

Both the development terminal and the isolated desktop administrator shell accept
`help COMMAND` and `COMMAND --help` for supported commands. The result describes
usage, purpose and an example without calling the worker or starting a lab.
For example, `help grant`, `grant --help`, and `help get clients` (multi-client
admin) show the exact command for that shell. `help lab-resolve` describes the
local `.test` service options in the development terminal. Authenticated recovery
operators can request `help recover request`, `help recover approve`, or
`help recover execute`. Help does not change RBAC or provide application access.
### Multi-client operator workflow (isolated lab)

- The client enters a declared device name and requesting user (1-32 printable ASCII characters), then requests access. These are display claims, not trusted identity. IT confirms the requester independently against its roster or a known channel.
- `pending` lists claims, stable handle and redacted fingerprint, 12 rows per page. `pending 2`, `get clients 2` and `get clients 3` page through a bounded registry (2-32 devices). Handles B-Q are retained; higher slots use D017-D032. Duplicate claimed names remain separate devices.
- `status B` displays the full fingerprint for that targeted pending request. Compare it with the full fingerprint independently provided from the client; do not infer identity from its label or IP. `approve B <CODE> <FINGERPRINT>` requires the exact full fingerprint and one-use code. No approval grants application access.
- `grant B service.example --ttl 30s` is an explicit short lab grant (1-180 seconds; default up to 180 seconds; never beyond credential expiry). `status B` shows the effective deadline when granted. `revoke B` terminates that grant only.
- `group assign B finance` assigns one explicit lab group to an already enrolled, ungranted device; no application access follows. `get groups` lists group counts. `grant-group finance service.example --ttl 30s` issues independent grants for eligible previously ungranted members in one signed snapshot, preserving existing grants and skipping terminal revoked/expired devices. `revoke-group finance` revokes only current grants of that group. Group assignment is not an identity or a durable group policy.
- `help grant`, `grant --help`, `help approve`, `help pending`, `help group assign`, `help grant-group` explain usage and examples. The recovery role has `help recover request`, `help recover approve` and `help recover execute`.

Claimed names, full fingerprints and pairing codes are not recorded in mutation audit or diagnostic exports; GUI diagnostics may retain the redacted fingerprint prefix. The lab is disposable: persistent eight-hour entitlements, authenticated short-grant renewal, durable overlapping per-service group policy, and production inventory remain separate planned capabilities. The 32-device capacity is a synthetic lab limit, not an ISP capacity measurement.

### Durable ACP administrative deadline (separate single-device synthetic fixture)

The authenticated local durable ACP controller accepts `grant C <commissioned-service> --ttl 8h` (canonical whole seconds/minutes/hours, 1s–8h), plus `help grant` / `grant --help`. `status` displays the administrative expiry separately from the signed grant/credential state. This command is **not** the disposable multi-client shell's `grant` syntax: that shell still accepts 1–180s. Approval alone never grants access. An admin deadline does not extend a signed RouteGrant, credential, policy, gateway context or session. An already commissioned route whose exact grant expiry exceeds the deadline is denied; the lab does not shorten or rewrite its signed intent. On restart, uncertain permissions are withdrawn and issued grant revocation awaits the exact gateway receipt. Automatic multi-device long-duration renewal and continuity of the original stream across successor grants are not implemented. Do not report eight hours of live access or pilot readiness based on this fixture.

### Channel reauthorization experiment

The new separate loopback-only Go lab profile is exercised by `TestSplitMultiRenewableOriginalStream` and `TestSplitMultiThirtyConcurrentRenewals`, under the existing tagged multi-client test selection. It is not an operator command or a packaged-desktop flag. Its private authenticated control and signed receipt reauthorize an original connection, without replacing its stream on ordinary expiry. The 30-peer and two-renewal synthetic tests verify continuity and selective termination. The existing shell and frozen protocol remain unchanged. Eight hours of continuous real-client access, automatic refresh, durable multi-device authority, multiple channels and session rotation remain future work.

#### Automatic renewal worker checkpoint (experimental loopback only)

The native multi-client test worker now supports `NBSR_MULTI_LAB_RENEWAL=1` only together with the explicit loopback fixture. It never enables the private routed GUI profile. It renews the original held stream using pinned mTLS, signed receipts and the previously verified expiry, without reconnecting. In an isolated Linux process proof two clients renewed at least twice, then selective revoke terminated only one; partial HTTP/2 acknowledgement replay and invalid acknowledgement cutoff passed. Linux executed and Windows cross-built; packaged GUI and 8-hour operation are not verified. Do not set this flag on a private routed deployment. Existing commands and frozen wire profile are unchanged.

#### Renewable loopback controller checkpoint

In the explicit synthetic loopback profile the client can now check the service, open additional application requests, and hold a stream on one verified renewable channel. Two independent real HTTPS controllers passed both directions of revocation, including a delayed successful Check arriving after a newer deny; it cannot restore the GUI indication of access. The gateway remains the authority. Current lab limits: one epoch (48 spent slots, no implicit refill), four simultaneous streams, no hidden reconnection. 30 automatic clients were also verified across two refreshes. Existing routed/default GUI profiles do not enable the renewal profile. This is not native physical GUI installation, eight-hour operation or pilot authorization.
