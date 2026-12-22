# Split-host operator and browser lab

This fixture is for an isolated, authorized private lab only. It is not an installed NBSR authority, a public access endpoint, or a packaged client. Start with the loopback rehearsal in the [single-instance README](../../deploy/single-instance/README.md). Run the split fixture only if you already have a private routed UDP path between the hosts, with the Ubuntu UDP test port scoped to the Windows test host. Do not alter production DNS or open a public port. Administrative transport uses a separate pinned SSH connection; application traffic uses direct QUIC.

## Prepare

- Use a disposable Windows lab folder and an owned mode-0700 Ubuntu directory created with `umask 077; mktemp -d /tmp/nbsr-split-lab.XXXXXXXX`. Copy this script to both directories as `split_pair_shell.py`. Copy only a small, non-sensitive HTML fixture to the Ubuntu directory as `lab-index.html` (no real site access needed). Only the root page is served; the browser stub blocks scripts, remote subresources and forms.
- From `interop/nbsr-go-peer`, build the test worker for each host: `go test -c -mod=readonly -tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab -o <output> ./wirepeer`. The Windows executable is `client.exe`; the Ubuntu binary is `worker`. When cross-compiling set GOOS/GOARCH for the Ubuntu test host and `CGO_ENABLED=0`.
- Set `NBSR_LAB_LISTEN` (the Ubuntu private bind address and port) and `NBSR_LAB_DIAL` (the private address and matching UDP port reachable from Windows) on **both** consoles. Only private IPv4 addresses, distinct addresses and matching nonprivileged ports are accepted by the worker. Do not include private topology or credentials in evidence.
- In the Ubuntu directory, run `python3 -B split_pair_shell.py admin`. From the Windows directory run `python -B .\split_pair_shell.py client <ubuntu-directory> ssh <strict-host-key-verified-options-and-target>`. The SSH user must own the private Ubuntu lab directory. The local Unix control socket is not a network service.

## Rehearse

1. Open the printed `before` browser URL. Expect 403 and zero origin receipts.
2. Type `pair` in Windows, then `approve C <code>` in Ubuntu. Use a trusted out-of-band channel to pass the lab code; it expires after two minutes and must not be shared in reports. Approval is not authorization.
3. In Ubuntu type `grant C service.example`, then open the Windows `allowed` URL. Expect 200 and an exact digest match to the test HTML.
4. Type `revoke C` in Ubuntu. Open the separate `revoked` URL while the grant would still be valid. Expect 403 and no new receipt. The displayed page may stay on screen; the proof concerns a fresh request.
5. Exit Windows, then Ubuntu. Compare the Windows `private-index-proof-*.json` and Ubuntu `manual-shell-proof.json` by request ID. The successful ID should appear once at the origin between grant and revoke on Ubuntu's clock. The other IDs must be absent. Check the owned control socket and listeners closed. Do not infer cross-host latency from wall clocks.

The loopback HTTP endpoint is only a browser test stub. This does not support navigation, login, an installed/runnable client package, or an outside operator's deployment. Review the redacted reports before sharing them.

## Desktop rehearsal (development only)

In the same previously prepared, disposable Windows client folder, also copy
`desktop_client.py`. Keep the matching worker and strict pinned SSH arguments.
With the existing Ubuntu admin shell open, use the same invocation replacing
the role `client` with `desktop`. Tk must already be available; do not install
or change system security settings for this rehearsal.

- **Request access** displays the existing one-use code after pending receipt.
- **Check access** performs a fresh bounded request to the same dummy service.
- **Open test service** opens only the owned loopback browser URL after a
  successful check. Browser requests still pass the existing live checks;
  the UI's label is the last checked result, not continuing authority.
- After IT revokes, check again and expect denial. Close/disconnect the app
  before exiting the admin shell. Export diagnostics uses a fresh file and
  excludes pairing code, grant, private address and credentials.

This legacy desktop invocation still uses the lab SSH bridge; an ordinary
client must not receive an admin SSH identity. Use the HTTPS package below. Linux GUI/identity persistence and standalone clean
installation remain separate acceptance gates. Offline interface checks use
`python -B -m unittest discover -s scripts/lab -p test_desktop_client.py -v`;
they simulate the Go worker and do not prove live QUIC.

### Lab-only client without administrator SSH

The separate HTTPS transport adapter is a **development fixture**, not the
production HTTP/2 ACP or a new NBSR wire contract. It keeps the existing signed
Go pairing worker and the admin shell's approval/grant/revocation path. The
short code is only for IT correlation; the adapter binds grant pickup to the
same randomly generated client capability after the existing worker accepts
the signed pairing. The capability is not the pairing code. It is not logged,
and never grants access by itself. Only ready/submit/take are exposed; no
administrative commands are exposed.

For the isolated lab, prepare the same owned Ubuntu runtime directory and copy
`pairing_https.py` alongside the existing split lab script. Use a pre-reviewed
TLS certificate/private key owned by IT; the certificate must identify the
client-facing private IPv4 address and be trusted by the client via the supplied
CA certificate. Do not copy the server private key to the client. No insecure
certificate exceptions or SSH credentials for the app. The listener is limited
to one explicit source IPv4 address and nonprivileged port. Any TCP reachability
must be separately authorized; do not change firewall/NAT as part of startup.

With the admin shell running, start the lab adapter on Ubuntu as its owning
user (only the intended interface and client source):

    python3 -B pairing_https.py --listen <private-bind-ip> --peer <client-source-ip> --port <approved-tcp-port> --cert <cert.pem> --key <key.pem>

In the prepared client folder, add `pairing_https.py` and
`desktop_client.py`. The existing test worker must be the Windows `client.exe`
or Linux `client` (headless fixture verified; desktop GUI still unverified), and the lab listen/dial
environment still explicitly selects the existing synthetic QUIC path. Launch:

    python -B split_pair_shell.py desktop-https <private-dial-ip> <approved-tcp-port> <trusted-ca.pem>

No SSH arguments are passed by this desktop role. Rehearse deny, pairing,
approve, deny before grant, grant, a fresh authorized check/open, revoke,
fresh deny, close and inspect receipts. Stop adapter and admin shell; check
the owned socket/listeners/worker have closed. The adapter accepts a single
pairing in a run and cannot reissue an ambiguously delivered grant. Offline
tests used temporary local TLS certificates and simulated Go worker responses;
they do not establish split-host transport, production ACP, persistent identity,
or packaged application readiness.


### Portable lab packages (Windows and Linux)

Build the worker pair from the exact source revision and Go toolchain in the
Prepare section. Do not reuse binaries from an older worker schema. With the
reviewed SHA-256 of each resulting binary, build offline:

    python3 -B scripts/lab/package_desktop_lab.py --platform windows-amd64 --worker <client.exe> --sha256 <sha256> --output <windows.zip>
    python3 -B scripts/lab/package_desktop_lab.py --platform linux-amd64 --worker <worker> --sha256 <sha256> --output <linux.zip>
    python3 -B scripts/lab/package_desktop_lab.py --platform linux-amd64 --role admin --worker <worker> --sha256 <sha256> --output <admin.zip>

The archives contain only allowlisted code, the verified lab worker, a
launcher, instructions and per-file digests. They never contain private
addresses, profile files, TLS keys, certificates, receipts or codes.
The packager checks format, digest, archive CRC and file inventory before
promoting the archive. A client needs an existing Python 3.12–3.14 and Tk
runtime, but not Go, SSH or a repository checkout.

IT extracts the admin package into a new mode-0700 owned private directory,
sets the launcher and worker executable, and provisions:

- admin.json: exactly listen (private Ubuntu IPv4 and port), dial (different
  private reachable IPv4, matching port), peer (one private client source).
- lab-tls.pem and lab-tls.key: the verified certificate and owned mode-0600
  private key; never share the key.
- lab-index.html: the approved non-sensitive fixture copy, no real origin.

Run the existing operator entry point as **./nbsrctl shell** from this package.
The shell owns its certificate-verified TLS listener and QUIC worker; no
second setup process is needed. The same lab commands pending, approve,
grant, receipts, revoke, exit remain available. A profile or previous receipt
cannot be silently reused. No firewall changes happen at startup.

IT extracts a client package and provisions client.json with only listen and
dial (same placement as the admin profile) plus the public lab-tls.pem
verified out of band. On Windows double-click NBSR Client.cmd; on Linux
set client/nbsr-client executable and run ./nbsr-client. Use the UI for
requesting a code, checking access, opening the private copy and disconnecting.
Access must be denied before approval, after approval but before a grant, and
after revocation. Check fresh request IDs and origin receipts; closing the
admin shell must close both listeners.

These are portable **development-lab packages** with a Python/Tk prerequisite,
not product installers, Linux durable device enrollment, real service
registration, or production ACP. The separate Windows/Ubuntu packaged lab
has passed both automated and interactive GUI rehearsals. The Linux portable
client also passed a same-host, isolated Docker test driving the packaged
callbacks headlessly; no actual Linux GUI or independent pilot was tested.
The test workspace and real application must remain isolated.

### Optional local operator RBAC (Linux lab only)

The owner-only console above remains available for earlier isolated fixtures.
For a role-separated lab, use the updated admin package, an explicit private
admin profile, and a separately provisioned operator policy. The existing
worker and pairing listener remain unchanged; the new operator socket is
Unix-domain only, never a TCP admin endpoint.

For example, inside an isolated Linux container, an authorized lab owner
provisions /lab/operator-rbac.json (mode 0600) in the same private directory
as admin.json:

```json
{
  "socket_dir": "/runtime",
  "uids": {"31001": "admin", "31002": "auditor"}
}
```

The socket directory must be a separate canonical directory owned by the
service user, with mode 0711; it may not be group/world writable or nest
inside the private state directory. The service refuses an existing socket
and cleans up its own socket. UID values above are synthetic examples, not
host user accounts. No host account or firewall setup is performed by NBSR.

In the private admin package, the service owner starts:

```sh
./nbsrctl shell --rbac-policy /lab/operator-rbac.json
```

Separately, provision trusted public operator code (nbsrctl, operator_cli.py,
operator_access.py and pairing_https.py) without the private profile, worker,
TLS key or evidence. From this code, the intended operator connects:

```sh
./nbsrctl shell --operator-socket /runtime/operator.sock --operator-uid 1000
```

Here 1000 is an example of the separately verified service owner's UID,
not the operator's UID. Verify this value and path through trusted deployment
configuration. The client pins the service peer UID; the server obtains each
operator peer's UID from the kernel (SO_PEERCRED), never a user-supplied role,
environment variable, or JSON identity field.

| Command | Admin | Auditor | Unlisted UID |
| --- | --- | --- | --- |
| help, status, receipts, logs | yes | yes | no |
| pending | yes | no | no |
| approve C CODE, grant C service.example, revoke C | yes | no | no |

In RBAC service mode its private stdin only accepts lifecycle exit. Operator
shell exit closes that session, not the service. The backend rechecks the
role and exact command at each request. Audit is bounded and redacted; it
records UID, command name, authorization decision, never pairing codes.
The separate worker proof records actual grant/revoke effects. Audit
exhaustion denies additional actions instead of allowing unrecorded changes.

The final isolated Docker test used three synthetic UIDs, rejected the
unknown shell and six unauthorized mutation attempts, verified auditor
read commands and a wrong service UID, and allowed only the admin's
approve/grant/revoke. The existing private client returned
403/403/200/200/403/403 with two matching origin receipts, no denied
receipt and cleanup of all task-owned containers, network and socket.
This is not a production multi-tenant operator service, and the service
owner or host root/full sudo remains within the host trust boundary.

### ACP mTLS enrollment backend gate (separate from the desktop lab)

The opt-in Go roadmap_fixture gate is documented in
[desktop bootstrap mTLS](../../docs/superpowers/plans/2026-12-22-desktop-bootstrap-mtls.md).
It implements the laboratory approval-to-enrollment binding without changing
the ACP wire: a short-lived, purpose-separated client TLS certificate binds
the approved signing identity and the exact signed request. Real loopback
HTTP/2 tests verify wrong-request denial, one durable DPAPI enrollment,
freshness after restart, no automatic grant, expiry and clock rollback.
Only the enrollment transport uses the temporary certificate.

This backend gate is not yet connected to the packaged pairing GUI or
operator shell. The GUI/RBAC worker proof and ACP mTLS/DPAPI proof are
separate test surfaces, not a claim of one integrated production flow.
Linux durable device enrollment, real key provisioning, and standalone
installers remain open.
