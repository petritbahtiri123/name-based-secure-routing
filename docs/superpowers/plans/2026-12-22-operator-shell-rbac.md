# NBSR shell RBAC lab plan

Petrit approved lab-only RBAC on 22 December. The existing packaged lab has a
700 private state directory and an authenticated client pairing bridge; preserve
that path and the single nbsrctl command. A new optional Unix operator socket lives
in a separate owner-controlled traversable (0711) directory. The protected
operator policy is explicit, owned, mode 0600 and independent of client data.
Backend identifies peer using Linux SO_PEERCRED on each connection; UID/role
claims in JSON are invalid. Admin can approve/grant/revoke/pending; auditor
gets help/status/receipts/logs only; unknown UIDs denied. No implicit owner or root
role. Privileged owner of service remains the lab trust boundary; production
against host root requires separate architecture.

1. Test role and command matrix, fake role/UID fields, bounds and redacted audit,
   policy ownership/permissions, actual Unix socket with kernel credentials,
   cleanup and existing socket refusal. Implement bounded one-request adapter.
2. Refactor only the existing lab command dispatch so the same worker handles
   owner console (legacy lab) and optional RBAC service. When RBAC is enabled,
   service stdin is lifecycle exit only; operator commands must pass the socket.
   Add nbsrctl shell --operator-socket and --rbac-policy options; same CLI, no TCP.
3. Add adapter to admin package allowlist, CI python-core tests; no client
   package additions. Exercise a disposable Docker fixture with multiple numeric
   UIDs and no network, then real worker grant/revoke if feasible. No host
   account changes, publishing ports, production access, or benchmark.

## Evidence checkpoint — 2026-12-22

The final admin package uses the same nbsrctl entry point:
service mode is nbsrctl shell --lab-profile PROFILE --rbac-policy POLICY;
operator mode is nbsrctl shell --operator-socket SOCKET --operator-uid UID.
The public operator code must be separately provisioned and its expected
service UID trusted out of band. The client verifies socket and directory
ownership and the actual server peer UID before providing a command; no
automatic role or implicit trust in the client's input.

Linux isolated live-worker test used an internal Docker network and three
synthetic numeric UIDs. The administrator completed approve, grant and
revoke. Both the auditor and unknown UID were denied each mutation; the
unknown UID could not enter the shell and the auditor could use status/logs.
The service-owner stdin rejected operator commands in explicit RBAC mode.
A wrong pinned service UID was denied before a command. Audit records
contained only UID, operation and authorization outcome, not approval
codes. The client saw 403/403/200/200/403/403; both allowed request IDs
matched origin receipts and none of four denials reached the origin.
Worker exits were zero; task-owned socket, containers and network removed.
The final admin ZIP SHA-256 was
a18511956b0c3be272805853ba2c641d4d7b96725e89646b5ba3ad046f4672fd.
Raw evidence remains private.

The test does not establish production service installation, full host root
or sudo resistance, dynamic group management, remote RBAC, key custody,
or integration of the desktop GUI with the separate new ACP mTLS backend.
No host identities, firewall rules or production services were modified.
