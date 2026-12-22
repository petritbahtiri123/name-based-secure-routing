# NBSR: five production-like readiness gates

User-approved 22 December 2026. Starting development head
8e2a93034418568061571555dc099f325e901084, 23/23 hosted workflows passed.
This plan is for isolated staging. It authorizes neither public deployment nor
real pilot traffic, nor changes to benchmark/SPHERE or host privileges.

1. **Actual ACP, desktop and operator.** Reuse SourceOperatorRuntime,
   ClientRuntime, signed route verification, existing resolver/session/edge,
   and the same nbsrctl shell. First join mTLS enrollment, exact signed
   RouteGrant, and the private application path in a real test; then connect
   the existing desktop callbacks and authenticated operator commands to that
   same authority and application path. Approval alone must never grant
   access. Test denial, grant, origin receipt, revoke, isolated sibling,
   unavailable authority and cleanup. A successful joined fixture is not a
   successful installed client or a completed UI integration.
2. **Protected identity.** Review existing Windows DPAPI enrollment and
   PKCS11 key-reference rules; choose a Linux provider and protected
   enrollment storage explicitly before changing the security architecture.
   Client-generated key, proof binding, same identity across actual process
   restarts, missing/corrupt/replaced key and unavailable authority fail
   closed, no persisted grants or sessions resurrected.
3. **Durable authority.** Service/discovery/roles and grant revisions stored
   transactionally, startup freshness, no regrant after restart or rollback,
   explicit admin authorization on every mutation, bounded redacted audit.
   Independent issuer state and gateway recovery remain distinct.
   Emergency administration is a separate recovery path, not an access
   bypass: provision at least two independently authenticated admins with
   scoped roles; for loss of normal admin access, use explicitly provisioned
   recovery principals and short-lived, audited recovery authorization.
   Require independent approval/quorum where the organization has enough
   custodians; a single-operator lab must not claim independent quorum.
   Emergency authority can restore admin access or issue/revoke permitted
   service grants through the same policy and signed-grant path, never
   bypassing device identity, service policy, revocation, or fail-closed.
   Test primary-admin loss, wrong/expired/replayed recovery credentials,
   revoked recovery principal, recovery scope, restart/rollback, and audit
   before activation. Do not embed a master password or recovery bypass;
   loss of every trusted recovery identity requires explicit re-provisioning.
4. **Packaging and operation.** Standard-user client and service setup with
   reviewed trust config, one operator entry point, signed packages, clean
   install/upgrade/rollback, logs, health checks, and documentation on both
   platforms. No fixture key or shared administrator credential in packages.
5. **Readiness and independent rehearsal.** Reproduce from clean staging
   install, multiple clients and 64 streams per tunnel, sustained and mixed
   load, grant/revoke under traffic, disruption/restarts, resource caps and
   cleanup; independent IT operator controls the test. Existing SPHERE
   benchmark is separately owned and must finish before any competing load.
   A real public/pilot deployment requires a separate approved environment.

## Stage 1, substep A

Extend the existing roadmap enrollment-to-gateway proof rather than
building another transport. Keep old tests' behavior. New opt-in mTLS case
uses existing bounded enrollment gate and actual HTTP/2 runtime, no ACP
wire changes. Separate user approval and synthetic authority policy grant.
Match the exact authority-issued RouteGrant digest with the gateway, deny
new grants after policy withdrawal, and run the existing selective-revoke
fixture with the same grant. Record only synthetic receipts and preserve
the distinction between control-plane policy denial, gateway active-stream
cancellation, and actual UI wiring.

Stage 1 substep B will use the same authenticated operator shell and
desktop callbacks, with actual Go authority/runtime behind them.

### Stage 1A checkpoint

Windows offline-cache test with the CI roadmap tags passed all five cases:
TestRoadmapDesktopMTLSGrantedApplication and
TestRoadmapDesktopMTLSSelectiveRevocation, plus the three unchanged
legacy roadmap grant/enrollment cases. The new path uses a genuine
HTTP/2 enrollment against the mTLS approval gate; explicit fixture
policy grant; signed and matched RouteGrant consumed by the existing
gateway; control-plane denial before grant and after policy withdrawal.
The selective gateway fixture held A active and cancelled it while
the control sibling continued. This is a joined in-process/loopback
fixture using a memory enrollment store; the separate DPAPI test is
not merged into the same process flow. Neither desktop callbacks nor
operator RBAC were involved in this new joined proof. No benchmark.

### Stage 1B design direction

Retain the same desktop callback shape and nbsrctl command, with a
typed backend that owns the actual Go ClientRuntime. The GUI must
not handle raw keys, raw RouteGrants, or operator credentials. Reuse
the mTLS lab gate, operator approval authorization and actual verified
grant-to-gateway path, not the legacy pre-enrolled demo bootstrap
that exports private keys. Initially use isolated fixture identity
and one service; real protected provisioning is gate 2. Use an
explicit lab/prod separation: no public listener, no default
credential or port, fail closed on missing endpoint/identity.
Before actual GUI integration, build a client-side controller that
owns ephemeral TLS key/CSR, independently checks pending fingerprint,
requests cert only after trusted approval, and invokes EnrollInitialOnly
once only after certificate validation. Activate separately using the verified
assigned identity and a fresh checkpoint. Verify controller behavior
through an actual HTTP/2 ACP endpoint; later bind operator commands
to the same policy authority. The LPC/GUI protocol stays local and
typed; no change to ACP wire.

### Stage 1B1 checkpoint

Windows controller and mTLS suite: 7/7 passed in an isolated checkout.
Proof includes no durable enrollment before approval, signed request renewal
after a 31-second approval wait, independently verified fingerprint, TLS CSR
key possession, same assigned identity and separate freshness activation.
The initial freshness test correctly rejected an expired synthetic ACP
issuer (10-second fixture); only that test fixture's issuer validity was
adjusted to cover the approval exercise. No production expiry checks changed.
Pre-ACP exchange remains in-process, and GUI/shell wiring remains open.
### Stage 1B2 checkpoint

The new lab-only pairing adapter now exchanges the signed request, CSR and
proof over TLS 1.3 / HTTP/2 on loopback, before the existing mTLS ACP
endpoint. No admin operation is exposed. The caller pins the lab server
trust, forwards no client certificate at the pre-ACP stage, rejects remote
addresses and limits body size and response size. A non-approval is explicit;
ambiguous delivery is terminal and is not retried. The two joined gateway
cases now use this same HTTP exchange and the client-side controller. All
15 targeted Windows tests passed, including legacy sibling revocation,
protected enrollment storage separately, and enrollment-only terminal fence.
This does not expose a cross-host or production endpoint, wire the existing
GUI/shell, or validate independent admin recovery: those remain open.

Additional verification: Ubuntu 10/10 targeted tests, using the exact
checked-in/working-copy source archive (SHA256
837139a4110789084665d306d23e5afe514fe176630b098ab73815ec1f0b1be0),
offline verified Go module cache, and an isolated private directory.
The full Windows authority package with `roadmap_fixture` also passed
(20.978 seconds) after materializing its original checked-in test vectors,
protocol registry and gateway fixtures omitted by the sparse checkout.
No Go runtime behavior was modified to address the missing files.

### Stage 1B3 checkpoint

The existing production Go `ClientRuntime` now implements `AuthorityProvider`:
verified freshness evidence can be handed to the existing route `Manager`
without instantiating a second provider that bypasses enrollment. The manager
verifies the evidence itself and binds its cache and admission checks to the
same runtime identity, credential generation and exact sealed checkpoint.
The runtime publishes a single immutable readiness snapshot; pending refresh,
clock/credential expiry, refresh failure, or close invalidate it. The legacy
RouteBinding still pins the exact snapshot. The bound manager denies while
refresh is in flight rather than holding its own lock on network I/O. Manager
and runtime still verify freshness independently; this is not a remote policy
or gateway-revocation mechanism by itself.

Both joined gateway tests now obtain their signed RouteGrant through the actual
Manager, prove the same digest reaches the synthetic origin, then test fresh
policy denial and invalidation of the old local reservation. The synthetic
issuer and small bounded demo cache are test fixtures; no runtime constraints
were relaxed. Two additional regressions check wrong identity, stale supplied
evidence, and in-flight refresh. Existing Stage6 and runtime tests passed,
and the complete Windows authority package with the joined fixture tags
passed in 21.541 seconds. GUI/shell launch and actual operator wiring remain
incomplete. No deployment, benchmark, push, or public exposure.

### Stage 1B4 checkpoint

The existing demo authority adapter and standalone assembly now accept an
already enrolled and activated `ClientRuntime` and a locally held TS proof.
They reuse the existing route manager, session manager, route opener and proxy
rather than creating a parallel implementation or consuming a legacy exported
private-key file. Identity, operator/profile, service and proof mismatches are
rejected before constructing the proxy. The old lab bootstrap path is retained
for the existing fixtures. The new constructor does not expose a new CLI or
network endpoint. The local test constructs the proxy with an in-memory
fixture enrollment and a newly generated independent transport proof, obtains
an actual signed route grant, and verifies fail-closed behavior after bad
freshness. Three targeted assembly/authority tests and the full available
Windows demo client package passed (4.428 seconds). The external Rust gateway
integration requiring separately configured binaries was not run. Production
clock, durable identity and actual GUI/shell command execution remain pending.

### Stage 1B5 checkpoint

The real lab operator backend now records the assigned device from a verified
server enrollment result, not a client-supplied identity. Local command
methods require the independently supplied pairing code and full fingerprint,
separate approval from the commissioned service grant, bind the route to the
assigned device and exact service/proof inputs, and refuse a new grant on
revocation. The selective joined test uses the existing gateway callback at
the point when both A and B have reached the origin. The revoke command denies
new authority grants immediately, then the signed fixture gateway decision
stops A while B continues; the backend reports confirmed only on the matching
trusted receipt. A wrong receipt is rejected. The grant-only test does not
claim active gateway termination. This is a bounded one-device/one-grant lab
policy and not the durable deployment revocation implementation.

The fingerprint mode of the existing Python operator authorization and
desktop view accepts only the exact new representation (8-digit code,
64-character fingerprint, bounded TTL), rejects code-only fallback in that
mode, leaves the old explicitly isolated lab mode intact, and redacts both
values from diagnostics/audit. Windows Python operator 6 pass / 3 Unix-only
skip and desktop 8 pass. These are interface tests; the GUI/shell command
process is not yet wired to the new backend.

A build-tagged real Go demo authority host now uses a dynamic one-device key
registry, server-generated device ID, independent enrollment/ACP/route issuer
keys, actual loopback TLS1.3/HTTP2 and the same operator command backend. No
pre-enrolled client secret is exported. The client generates its own signer
and TS proof, requests pairing, completes actual mTLS enrollment only after
approval, and assembles the existing proxy from the same enrolled runtime.
The test verifies denied-before-grant, an exact signed reservation after
permission, and denied-new after revoke; no origin receipt is claimed without
an actual gateway. The complete Windows authority package with the joined
fixture tags passed (21.056s), the complete demo client package with the
roadmap fixture tag passed (4.848s), and the demo authority fixture package
passed (1.493s). The exact joined gateway proof and three legacy joined
cases also passed. No production listener, push or benchmark traffic.

Next: wire the Go lab host into the existing private subprocess/shell and
GUI callback path; do not substitute grant acquisition for an actual origin
HTTP receipt. Reuse the signed local gateway path, whose existing listener
requires the exact signed grant digest and a pinned client transport cert.
Do not disable these pins or report active revocation absent an authenticated
gateway confirmation. The current dynamic host test has no destination listener.

### Stage 1B6 checkpoint

The existing nbsrctl shell now accepts an explicit `--desktop-control-binary`
for the tagged existing demo-client executable, with optional existing Linux
RBAC policy. The Python owner console and GUI callback bridge use one owned
child through bounded JSON anonymous pipes. The Go process starts the real
loopback authority, creates the client signing/transport-proof identities,
performs approved mTLS ACP enrollment and verifies actual signed Manager
reservations. Duplicate/unknown IPC fields and malformed commands are rejected;
only the owner or existing SO_PEERCRED operator authorization receives admin
commands, while the GUI receives only pair/check callbacks. Raw grants and
private keys are not returned over IPC. Disconnection terminates the owned
child; no public admin listener exists.

The new explicit control-only view displays `grant verified; application not
verified` and keeps the Open button disabled. Revocation invalidates the
local reservation and denies new grants, but reports gateway acknowledgement
pending until a real gateway confirms. Neither the child nor GUI invents an
HTTP 200. Go private-pipe full flow test passed. The actual built Windows
binary (`nbsr-demo-client.exe`, SHA256
C1247860F5D7D227BB4E8618CA68FFA4E9A5A619D2055304688301B1AA84FFAB) was launched
by the Python bridge headlessly: real pairing, separate grant, revoke and
verified child exit. CLI + desktop + RBAC + real subprocess test suite:
47 pass, 3 Linux-only skip. The GUI window was not manually opened.

Remaining for the first gate is genuine application receipt through the
same enrolled manager and existing signed gateway. The existing installed
`nbsr-local-gateway` already verifies a signed installation, exact grant
digest, client proof and transport certificate, and supports signed policy
updates/cancels. Use it instead of calling the origin directly. The current
wirepeer readiness format requires DER private-key files; add a lab-only
in-memory pinned loopback TLS client dial adapter reusing the same handshake
and do not export transport/private enrollment keys. Then integrate the
existing signed gateway provisioning with one verified reservation and actual
session/proxy path. The existing fixture is one initial grant and pinned
route; do not pretend it supports unlimited repeated browser requests or a
production dynamic gateway until the lifecycle is validated.

### Gate 1B7 — signed gateway application receipt (Windows isolated lab)

Existing wirepeer TLS and QUIC session establishment are reused by a fixture-tagged
in-memory pinned loopback dialer. The same enrolled Manager reservation and grant
digest drive a real secure route opener through the existing signed gateway.
One authenticated CONNECT/GET yields HTTP 200, exactly one owned-origin hit,
matching body digest, signed policy withdrawal and verified process/socket cleanup.
The private GUI callback reports this receipt; the ordinary browser button remains
disabled because no persistent application service is provided. Explicit check and
pre-application refresh now reject unreachable authority rather than displaying
stale verified access. The private fixture idempotency budget accommodates the
additional freshness checks; production quotas are unchanged.

Final verified: full tagged Go authority package PASS; demo client, fixture and
command packages PASS; actual rebuilt binary and Python CLI/desktop/operator
regressions 50 PASS, 3 Linux-only skip. The rebuilt demo binary SHA256 is
1443D4AE17CE827ED28122494743671E176D744C9F3FAC82ACBE7E25A441CDFC.
Gateway SHA256 83590697323A81C6FE86954CBA04E50CE0179653CD3F9E13398CA0578309544C.
Gate 1 bounded lab proof complete; manual GUI, persistent repeated browser access,
new Linux runtime, independent pilot and production readiness remain unverified.
No SPHERE or benchmark activity. No push. Next gate: reuse existing protected
identity/enrollment providers and restart regressions rather than inventing them.

## Gate 2A — protected Windows fixture and actual desktop enrollment

Reuse: existing `FileEnrollmentStateStore` uses Windows DPAPI and an exact
private DACL, while `deviceSigner` checks scope, purpose, the pinned key
reference, the public thumbprint and the actual purpose-bound signature.
The old Windows restart test used a deterministic memory signer and simulated
PKCS#11 observations; it was not actual persistent signing-key custody.
The existing Linux SoftHSM adapter is a disposable test helper; no general
production PKCS#11 adapter or Linux protected enrollment-state store is
implemented. The Linux local-operator raw key with owner-only file mode is
not equivalent to encryption at rest and must not be silently reused as a
client secret store. The Windows local operator reuses DPAPI; no protocol
algorithm change is needed for a protected software client key.

Added Windows-only test fixture using the existing DPAPI and owned-file
primitives, random Ed25519 seed, exact enrolled reference, and existing
`deviceSigner` checked lookup on every signing operation. No fake PKCS#11
attributes, automatic replacement or raw key returned over IPC. Fresh child
processes read the encrypted seed and protected enrollment; their parent
retains a separate live HTTP/2 authority. Two successful fresh processes each
required an independent signed freshness decision; acquisition before freshness
was denied, and no application grant/session was restored. Four negative
child-process cases passed: missing key (not regenerated), damaged DPAPI blob,
valid DPAPI blob containing a different seed, and absent authority with the
correct key. No new authority decisions or acquire admission for those cases.

The joined `TestRoadmapDesktopDPAPIPairingAndRestart` also passed: the existing
HTTP/2 desktop pairing exchange checks the independently approved fingerprint;
mTLS ACP enrollment commits the protected state, and the same key/identity
opens two fresh processes with fresh authority decisions and no acquisition or
re-enrollment. Approval alone never grants access. The earlier exact live signed
gateway test is unchanged. Full Windows standard identity and authority packages
PASS; full tagged authority package PASS. This is test-only software-key custody,
not a claim that DPAPI keys are non-exportable or hardware-bound, nor a
production desktop key/store implementation. The GUI is still ephemeral; full
restart of the authority, storage rollback resistance and Linux provider/store
remain open. Hardware profiles must be proven to support the protocol's exact
Ed25519 operations; TPM support is not assumed. No SPHERE, host installations,
benchmark work, production deployment or push.

Gate 2 remains **partial** pending a pilot custody-profile choice and explicit
Linux protected storage/provider selection; do not downgrade hardware-required
policies to software. Gate 3 read-only inventory can proceed independently:
existing signed local gateway policy, operator-owned floor/idempotency files,
role dispatch and audit tests; the current desktop authority's registry,
permissions, revisions and RBAC audit are still memory-only. Preserve the
policy and signed gateway path rather than introducing a recovery bypass.

### Gate 2 custody profile decision (22 December, 13:47 Kosovo)

Petrit selected OS-protected software custody for the standard pilot client,
with hardware optional. Explicit hardware-required deployments must retain
strict provider binding and fail closed if not available. Do not silently
switch profiles or assume a given TPM has Ed25519 support. Windows DPAPI
current-user protection and an owned ACL are the first verified software
building blocks; the existing ProgramData store is a provisioned-service path,
not yet a verified standard-user desktop setup. Reuse the separately scoped
lab roots until standard-user package provisioning is reviewed.

Next: promote only the tested DPAPI key lookup and explicit provision/open
lifecycle into the existing tagged desktop lab authority API (no extra CLI),
with tests for no automatic regeneration, invalid or missing state, one-shot
provisioning, revocation/freshness, and exact key binding after process restart.
Wiring a durable authority to the entire desktop process requires Gate 3; do
not confuse a test whose parent retains authority with full system restart.
For Linux desktop, assess an OS credential-store-backed software provider and
integrity-protected enrollment state; headless and hardware deployment must
select an explicit supported provider, never a silent plaintext fallback.
No installing providers or testing installer on Petrit's hosts.

## Explicit follow-up after current five gates (not started)

Multi-client packaged GUI on a single Ubuntu gateway: independently paired
and authorized clients B and C, concurrent pending/approval without automatic
access, per-device bounded registry keyed by verified identity, one installation
and one policy lifecycle, existing RBAC and shell. Revoke C while both streams
are transferring ordered application data and verify C active termination,
new-stream and replay denial, unaffected B's original connection/stream and
ordered application bytes before/after, additional B streams without replacement
grant/reconnection/gateway restart, independent origin receipts. Repeat in reverse
and test concurrent pairing, cross-client code/capability, duplicates/expiry,
wrong scope, revocation/STREAM_OPEN races, disconnect, stale revision, bounded
capacity, cleanup, unauthorized operator and classified error paths. Preserve
all protocol invariants and formal contracts. Evidence includes source/package
hashes, gateway continuity, policy revisions, session/stream continuity,
redacted origin correlation, timings/cleanup, PASS/FAIL/BLOCKED/NOT RUN.
Start from actual latest development HEAD only after these gates, inspect and
preserve subsequent work, reuse existing validated multi-client fixtures.
No personal physical-device tests without explicit approval, SPHERE workloads,
firewall/NAT/production DNS changes, real credentials/data, release, push/merge
or production/pilot authorization claim. Separate package acceptance from
simulation; provide rehearsal commands and documented limitations.

## Gate 2B — Windows desktop lab software custody implementation

New Windows `roadmap_fixture` provider uses existing DPAPI, Windows ACLs,
bounded file reads, atomic writes and enrollment lock. Provision requires a
new explicitly owned directory, never repairs or overwrites existing identity;
open requires a valid persisted enrollment, exact operator/profile and derived
Ed25519 public thumbprint. Existing `deviceSigner` verifies purpose and
signature on each operation; reopened signers also re-check the exact persisted
identity. No automatic provisioning when a key or enrollment is missing,
including ambiguous previous initialization. Software seed is decrypted only
for signing/public-key lookup; this is not hardware/non-exportable custody.

The actual existing Windows private desktop worker now provisions this identity
inside its owned temporary lab directory, uses the existing real desktop
mTLS pairing controller, then reopens the committed device before `StartPersisted`
and fresh authority evidence. No additional public CLI, fields or permission
changes. Linux retains its explicitly synthetic legacy memory fixture; it is
not a protected profile or automatic fallback from one.

TDD: lifecycle (open absent/unenrolled, duplicate provisioning, wrong scope,
missing/corrupt/replaced protected key, missing/corrupt enrolled state) and
real desktop integration initially failed on missing API/absent protected file,
then passed. Actual desktop approval still denied before grant; an authorized
check subsequently denied after enrollment loss and runtime readiness was
cleared. Actual HTTP/2+mTLS desktop test using the new provider and two new client
processes reverified freshness with the same identity; no re-enrollment or
acquire on restart. Tagged authority suite and demo client/fixture/command
packages PASS, signed gateway one-shot still PASS; rebuilt private Windows
worker SHA256 48BB9F72CABE7ED76C31F91456F16558C76E225A912B8AAD1878A350183499C5;
actual Python/headless GUI bridge/CLI regression 50 PASS, 3 Linux-only skip.
Cross-compiled Linux lab binary SHA256
87BB7A576CBE6D0209EA1D897F051CEF8B03E87D4897AE7950076C550C4C25CD; compile
only, no Linux runtime or OS-protected Linux profile verified. No install,
benchmark, SPHERE, GUI window control, production state or push.

Remaining Linux design: use the user-session Secret Service API where explicitly
provisioned and independently verified, with a persistent protected collection,
unique scoped item, explicit no-auto-create lookup, no duplicate item and no
secret via arguments/logs. Its deployment is not equivalent to guaranteed
hardware protection; locked/unavailable service must deny; a session-only
collection is not persistent across login. Enrollment integrity key must be
protected by the selected credential backend, signed envelope must be retained
in owner-only atomic storage with pending fence. Headless/hardware deployments
must select a separately reviewed compatible provider, not silent plaintext
or ephemeral fallback. Official design references:
https://specifications.freedesktop.org/secret-service/latest/description.html
https://specifications.freedesktop.org/secret-service/latest/ch10.html
https://gnome.pages.gitlab.gnome.org/libsecret/func.password_storev.html
No existing Secret Service/PKCS#11 production adapter dependency was found in the
checkout or offline Go cache; Linux enrollment-state storage currently returns
ErrStorageUnsupported. No package installations or changes to the user's system
are authorized here. Keep Gate 2 partial for Linux and full durable desktop
restart. Continue independent Gate 3 tests of durable authority and recovery;
reuse existing signed local gateway policy, retained floor and idempotency tests.

## Gate 3A — durable operator audit and scoped recovery (lab)

Existing operator role map already allows multiple independently configured admin
UIDs; no second CLI. Added tests for backup admin operating while the primary is
absent and for auditor/unlisted UID denial. The optional existing Linux operator
socket now supports explicit durable audit with a preprovisioned private regular
file, owner-mode/inode checks, exclusive lock, bounded append-only write-ahead
attempt/outcome records, fsync before dispatch/success, and fail-closed restart
on an incomplete intent. No codes, fingerprints, raw credentials, grant bytes or
network addresses recorded. Corrupt/incomplete audit and audit-write failure deny
rather than replay. No signed audit rollback anchor or rotation claim yet.

Optional explicit `recovery` role requires two distinct configured recovery UIDs,
ordinary admin and durable journal. Recovery commands on the existing shell
request one exact grant/revoke for the commissioned enrolled service, second
recovery UID independently approves; same request owner executes once before
60-second monotonic expiration. Direct grants by recovery and auditor roles,
self-approval, wrong scope, repeated approval/execution, expiry, clock rollback,
restart/replay and dispatch failure are tested. Temporarily authorized operation
invokes existing authoritative dispatcher; it cannot bypass pairing, enrollment,
policy, signed authority or gateway checks. Pending emergency tokens are not
restored after a restart. Newly loaded policy without a former UID denies it;
no live RBAC-policy reload claim. The private owner console is lifecycle-only
when explicit RBAC is configured. Recovery audit contains only token digest,
scope kind, UID and outcome.

Actual Windows laboratory backend test drove preconfigured synthetic backup and
recovery UID inputs through the RBAC core to the existing actual Go desktop
child and signed gateway: backup approved independently, grant denied before
recovery, recovery grant yielded authenticated HTTP 200 with exactly one origin
receipt and verified cleanup; recovery revoke denied new use. This is not
an active-stream revocation proof, nor actual Windows peer identity authentication.
Full focused Python GUI/operator shell suite 59 PASS, 5 Linux-only skip; Ruff
PASS. Linux socket tests prepared for durable audit, inode replacement and two
kernel UID subprocesses (privilege drop in isolated root environment only); actual
Linux results still pending. Source audit shows separate existing signed gateway
restart floor and durable ACP idempotency; desktop authority registry, signer
keys and grant state remain memory-only. Gate 3 not complete until durable
registered identity/policy and actual authority restart/rollback are verified.

### Gate 3A final test closure (22 December, 14:05 Kosovo)

Final Windows focused Python suite (actual private Go child and existing
signed gateway included): **60 PASS, 6 Linux-only skip**, Ruff PASS. Added
post-dispatch audit fsync failure test: ambiguous outcome returns error and
all further actions are denied, rather than retrying an action that may have
already occurred. Audit also detects unexpected file length changes.

Transferred only six source/test files to the isolated Dot cloud Linux computer
using verified archive SHA256 D815221C1FDFBAA226525C07D4BB15CC955FCFA755B5F233A8E987F94CA628E9.
Final source targeted **17/17 Linux PASS** (actual owned 0600 journal, real
fcntl exclusive lock, fsync/reopen and inode substitution denial, policy
permissions, recovery logic and ordinary operator commands). Actual Unix socket
suite on prior version was **BLOCKED**: the cloud sandbox denied AF_UNIX socket
creation with EPERM even on escalated execution. Two distinct real kernel UID
child test **NOT RUN** since cloud UID is 1000, not a disposable root guest.
Do not conflate modeled UID tests with independent real administrator sessions.
No user physical device/SPHERE workload or host account/privilege changes.
Cloud Linux also lacks secret-tool/DBus Python adapter and session credential
service, so protected Linux desktop provider remains unverified; no fallback.

### Gate 3B working design (next)

Existing `singleScopeFloorFile`, file idempotency pending/terminal fence and
signed local **gateway** policy startup tests already verify retained floor and
stale-policy rejection. Do not confuse those with restarting the current desktop
**source authority**, which regenerates registry and signing keys today.
For the one-device lab, design a bounded atomic durable snapshot with the
verified enrolled DeviceIdentity, exact enrollment public key, commissioned
route/service binding, explicit grant/withdrawal status and issued grant digest,
never a raw grant or private key. Bind its exact digest and monotonic revision to
an independently retained signed anchor outside the restorable snapshot directory;
reuse existing file locking/atomic snapshot and retained-floor mechanisms with a
separate internal signature domain (no frozen wire changes, no reusing a gateway
policy checkpoint for unrelated state). Both snapshot and retained floor must
match on reopen; missing, corrupted, stale or ambiguous writes deny. A trusted
anchor itself must not be silently recreated or rolled back with the data; a
complete compromise of both stores is out of this lab threat model.

Persist enrollment before acceptance and grant/revoke state before success or
new signed issuance. A restarted authority must retain its known identity and
pinned issuer keys, deny old grants/new work until current explicit authorized
policy, and conservatively require gateway confirmation for any formerly-issued
active grant. Keep the different lifecycles (source decisions, idempotent reply
replay and gateway admission/active cancellation) explicit. Existing signed
idempotency semantics must not be casually changed. Test pre-acquisition
revocation (prevent future grant, no active stream to confirm), persisted key
binding, actual authority process restart, snapshot-only rollback, missing anchor
and denied new use. No public deployment, production secret material, SPHERE or
personal-device installation. Multi-client GUI remains queued after current gates.

## Gate 3B — independently anchored source policy and real runtime reopen

Added bounded fixture-tagged durable desktop policy snapshot containing only
verified device identity, Ed25519 public key, commissioned route binding hash,
monotonic revision, phase and exact grant digest. Separate owner directories;
existing file locks, canonical JSON, bounded reads, atomic replacement and retained
floor machinery. The new internal Ed25519 anchor domain binds the exact snapshot
hash and revision to the commissioned route, not the protocol/gateway checkpoint.
No raw grant or private key in the snapshot. Provision only fresh directories;
no silent recreation. A partial two-file update is closed on mismatch; restoring
the snapshot alone does not roll back the independent anchor. Whole-anchor plus
snapshot restoration/compromise is explicitly outside this lab trust boundary.

Refactored the existing one-device desktop operator to a single typed phase
(unregistered, enrolled, approved-grant, issued, revocation-pending, revoked).
The optional durable operator revalidates its storage before decisions and
commits accepted enrollment/public key, explicit grant, issued digest and
revocation before acknowledgment or signed result delivery. It uses the
verified persisted device key as the ACP request-key resolver; grant withdrawal
is not confused with invalidation of the device identity itself. A prior
unspent approval returns to enrolled/denied on startup; a previously issued
grant becomes revocation-pending, not silently available or claimed terminated.
Pre-acquire revocation is terminal with no issued grant to confirm. Legacy
memory-only fixture preserves its bounded functionality. No protocol wire change.

Focused tests PASS: explicit provisioning, duplicate/wrong enrollment key,
wrong route binding, stale revision, approval withdrawal on reopen, issued digest
held pending, revoked state terminal, snapshot rollback/corrupt anchor/missing
snapshot/missing anchor/wrong signer rejection. The existing real HTTP/2 source
runtime was stopped and reconstructed on the **same endpoint and TLS pin** with
same pinned test issuer keys, idempotency file and durable enrolled public key.
Fresh ACP from the persisted device succeeded; a distinct new request was signed
denied, old grant digest stayed pending gateway confirmation, and no second
enrollment or reapproval occurred. This is a real runtime/listener restart within
one test process, not yet an independent authority OS-process restart; it is not
active gateway termination, and does not redefine exact idempotent reply replay.
The test's synthetic 2030 clock is explicit on both TLS peers, no TLS bypass.

Full tagged Go authority and demo client/fixture/command suites PASS; actual
signed gateway one-shot regression still PASS. Rebuilt Windows worker SHA256
02FC9C5518AF47B70C38ECEE76704E4C6234A01008C76492351D74721E82583A; Python actual
child/GUI/shell/recovery regression **60 PASS, 6 Linux-only skip**. Gate 3B partial
until the durable mode is wired into actual desktop source startup with persistently
protected anchor and ACP/enrollment/route issuer custody; verify actual child
process restart with the same pinned public keys/TLS trust rather than regenerating
issuer keys, and actual gateway stale-policy denial as a separate proof. No push,
SPHERE, benchmark, deployment, personal credential data or package installation.

## Gate 3C - separate source authority OS processes (Windows fixture)

Added `desktop_authority_process_lab_windows_test.go`: the parent creates four
random DPAPI-protected Ed25519 seeds (anchor, route, ACP and enrollment) in a
fresh owner-only directory; the child opens bounded files, validates ACL,
DPAPI integrity and the commissioned public pins before binding. No private
key, raw grant or credential is passed through the subprocess pipe. The
parent and both children retain distinct process identities; the second child
binds the exact previous loopback endpoint and presents the same test-only
TLS fixture certificate. TLS verification and explicit synthetic clock remain
active. Pairing uses actual HTTP/2 signed request, mTLS enrollment and the
same operator policy dispatcher; the Windows device uses its persisted DPAPI
profile. The first child issues an explicitly approved, signed grant and
persists its exact digest; it exits. The second child reopens the same
idempotency and anchored policy state, receives fresh ACP from the same device,
denies a distinct acquisition and retains the old grant digest as pending
signed gateway acknowledgement. No re-enrollment or reapproval. Missing,
corrupt or substituted protected issuer key and missing anchor fail before
binding. No private keys, capabilities or codes emitted as evidence.

Focused subprocess test PASS (0.83s); entire tagged authority suite PASS
(23.549s). This is a synthetic fixture, not a deployed persistent TLS
installation, not an actual gateway restart, and not active-use termination.
The current demo startup still commissions a new route template, proof owner,
TLS certificate and issuer keys for each run. The next integration must
explicitly separate provisioning/open, use stable commissioned route and
protected per-purpose issuer/TLS/proof keys, publish the pins to the trusted
client configuration, and make startup fail closed on missing or mismatched
material. Keep Linux OS-protected provider and actual installed profile
restart unverified until real evidence exists. Do not persist the existing
plaintext test TLS key as a production key. No branch push or SPHERE work.

## Gate 3D - protected source material integrated into actual desktop worker

Windows `StartDesktopLab` now provisions the real fixture source operator with
five independent DPAPI-protected Ed25519 key files (anchor, route, ACP,
enrollment and TLS) under an explicitly created ACL-protected lab directory.
Public pins, exact commissioned route, certificate and loopback endpoint are
returned as public commissioning material; no private TLS PEM is written.
The source policy uses the previously tested independently anchored durable
store. The idempotency file stays inside the protected source directory.
Duplicate provisioning fails instead of replacing trust. A separate Windows
`OpenDesktopLab` API takes retained trusted public commissioning material,
validates the loopback address, route/expiry, protected issuer pins and TLS
certificate, rejects a missing idempotency file, and opens the existing policy
store. It does not recreate credentials or change the frozen wire. Non-Windows
keeps the previously explicit ephemeral fixture, not a protected-profile
fallback. Protection is current-user DPAPI with OS ACL, not hardware or
non-exportable keys. Full rollback or compromise of retained pins/anchor is
outside this lab model; the caller must independently retain commissioning.

RED: the Windows actual-startup test detected plaintext acp-key.pem; the
missing-idempotency test detected silent reopen of empty state. GREEN: both
regressions plus `TestActualDesktopSourceReopensCommissionedPolicy` PASS; the
real demo source runtime reopens exact endpoint/certificate/issuer pins,
retains enrolled DPAPI device and obtains fresh ACP, denies a distinct new
acquisition, retains prior issued grant pending signed gateway confirmation.
This test uses the actual startup API but two runtime instances within one
process. Gate 3C separately proved OS process restart with fixture server.

Full tagged Go authority suite PASS (24.085s); demo client 17.775s, fixture
1.923s, command 0.890s PASS including existing real signed gateway receipt.
Windows worker SHA256 E4C9289CFC4B1E47DEDF227DFAC1124E9232B65B9E4EAEF97153B2E1F14A6A5B.
Python GUI/shell/recovery 60 PASS, 6 Linux-only skip; Ruff PASS. No physical
host tests, push, SPHERE workloads, releases or pilot authorization.

Remaining: actual private desktop worker currently provisions its TS proof
owner in memory; commissioned source pins are externally retained by the
caller only, not yet a complete persistent installed profile. Integrate explicit
protected client proof owner, durable commissioning imported from trusted IT
material, and separate process startup/open using actual demo source entrypoint.
Do not pretend actual gateway lifecycle or active stream termination was proven
by authority reopen. Linux protected provider remains unresolved; not production.
Linux amd64 offline cross-build PASS SHA256 644ADA462CBCD5C01870A35D62D8F690300C09EE7FD62A6D165F39F440AFE17D; no OS-protected Linux runtime proof.

## Gate 3E - protected transport proof and actual source/control process reopen

Windows real `NewDesktopControlSession` now provisions an independent
DPAPI-protected TS proof key in owner-only `desktop-proof/transport-proof.key`.
The commissioned public pin produces the same key reference on explicit reopen.
Pairing, access checks and application proof verify the existing protected
key; missing/corrupt/replaced storage fails closed and closes client readiness.
The proof stays in process memory while used; this is OS software custody,
not hardware/non-exportable. A historical completed application receipt is
not a new authorization. Non-Windows remains the explicitly ephemeral lab.
RED: focused test detected absent protected proof key. GREEN: missing key
before pairing, wrong pin, duplicate provisioning, corrupt/replaced key and
proof loss after a verified grant (readiness withdrawn and proof denied) PASS.

Added actual separate-process `TestActualDesktopControlProfileOSRestart`:
first child calls real NewDesktopControlSession, pairs, explicitly approves,
observes policy denial until grant, then obtains the verified signed grant.
Second child uses real OpenDesktopLab with externally retained public
commissioning, opens the same protected client device and proof pin, requests
fresh ACP, signed-denies a distinct new acquisition; exact old grant digest
matches independently anchored pending-revocation state. No raw grant, secret
key or pairing code crosses IPC; the parent correlates public fingerprints and
redacted digest, no gateway restart or active-stream termination asserted.

The OS-process test found a real correctness defect: the shared demo request-ID
source was a process-local counter truncated to one byte, so on restart (and
after 256 requests) IDs could repeat, causing a valid signed request_id_conflict.
Fixed in the common demo source by generating a cryptographically random
nonzero 128-bit ID; exact retry/idempotency semantics are unchanged. This is
probabilistic uniqueness, not a deterministic theorem. Two fresh generators,
1,024 IDs across the prior byte boundary, PASS. Real distinct-process test now
PASS (0.87s).

Full tagged demo client 19.681s, fixture 1.732s, command 0.885s PASS including
actual signed gateway receipt. Default demo module all seven test packages PASS;
one no tests. Windows worker SHA256 B89E0CFB65CBE396D522DFA2FA7587C7F1A9DEADC693C110368CB2D1D46100F0.
Python desktop GUI/shell/recovery 60 PASS, 6 Linux-only skip; Ruff PASS.
Linux amd64 tagged offline cross-build SHA256 257C7C251853717E5FCED22414B7FE29F3986622E78941105644EF92A108445D;
not an OS-protected Linux run. No push, install, live pilot, SPHERE or benchmark.

Remaining: actual private worker still creates a fresh temporary installation and
removes it on exit. The second test process uses real source/client libraries with
trusted commissioning provided via test-owned IPC, not a shipped persistent
worker mode. Need explicit protected-profile open entrypoint with separately
retained public commissioning, exact client identity/freshness and proof pin;
no implicit repair or unverified cache. The real Linux protected provider and
independent kernel recovery quorum remain unverified; avoid duplicate packaging
work already separately requested. Do not mark production/pilot authorized.

## Gate 3F - explicit protected private-worker profile, concurrent-open fix

Integrated the already-proven recovery path into the actual private desktop
backend via `DesktopControlProfile`, `ProtectedProfile`, and Windows-only
`OpenDesktopControlSession`: externally retained public source pins, endpoint,
certificate, proof public pin and verified enrolled device. It opens the same
protected keys and checks persisted device before source binding, never pairs
again, performs fresh ACP before readiness, and starts with no cached grant.
The two-OS-process regression now uses this real API, PASS 0.94s.

Private fixture worker `--internal-desktop-profile provision|open <owned-path>`
uses the existing authenticated-parent pipe and command dispatcher. Explicit
fresh ACL provisioning, no automatic deletion/repair, no remote admin endpoint
and no gateway/application mode in the protected profile. The private `profile`
command exports only public commissioning after enrollment; an open receives
trusted material from its parent via bounded JSON, not from restored profile.
The existing disposable GUI worker denies profile export and stays unchanged.
Linux explicitly rejects protected mode. No new public UI or pilot mode.

RED: attempting to open the same commissioned state while its first worker was
running rejected the second process but mutated the first policy to unverified.
Fixed acquisition order: hold the installation's exclusive lifetime idempotency
lock BEFORE calling source policy open, so competing attempts cannot withdraw
or otherwise mutate running policy even when subsequently denied. GREEN: new
private-worker OS-process test confirms concurrent opener rejected while first
continues `grant_verified`, duplicate provision/invalid proof pin/device/missing
key refused, actual protected reopen denies new use, no re-pair, original grant
remains pending gateway acknowledgement (not active-use termination). PASS
1.18s. Full tagged and default demo module seven test packages PASS (one no
tests); final targeted command suite 2.312s PASS. Windows worker SHA256
6AC9F4E1C236C7969A55BBB2F4E3080AD3B6A35CC9797E72DA2238D4B22B1D79.
The Python copied-binary-only test (empty temporary directory outside checkout,
verified copy hash, no Go or repository) PASS; all Python GUI/shell/recovery
61 PASS, 6 Linux-only skip, Ruff PASS. Linux amd64 offline cross-build SHA256
E10FAEAB206895DAED6DBFFED5F2F5AAD80E5A23974A57D705FA869E5DC6BF43; no actual
protected Linux runtime. No push, production install, SPHERE or pilot.

Gate 4 prior work checked in separate conversation `Teste instalimi NBSR`:
NBSR-clean-install-8e2a93034418.zip prepared PowerShell/Bash/Python checks,
10/10 synthetic checks PASS, native Windows/Ubuntu clean host runs NOT RUN.
Do not recreate that bundle. Newly changed local protected worker is NOT the
packaged split-host GUI transport; its copied-binary-only test covers only this
new path. Old remote client package still supports one C only. Gate 4 remains
partial: actual package distribution/signing/upgrade rollback and independent
native Linux installation unverified. Gate 5 real two-client same-gateway GUI
acceptance remains a separate user-requested task after readiness. Linux
protected client software provider, independent kernel UID recovery and live
Ubuntu tests are real open blockers, not reasons to rework already-verified
Windows loopback proofs endlessly. Next identify Linux desktop Secret Service
and headless authority protected-key provisioning with no plaintext fallback;
check existing tools and interfaces in cloud, no physical device tests without
approval or installing dependencies. Continue offline independent work, do not
claim unsupported Linux runtime or broad pilot readiness.

## Linux protected profile: deployment boundaries and evidence (15:00 Kosovo)

Read the actual existing implementation before proposing a Linux provider:
`internal/authority/enrollment_state_unsupported.go` and `storage_unsupported.go`
explicitly deny durable non-Windows enrollment; `local_runtime_operator_other.go`
uses private POSIX file permissions but stores the seed bytes directly. That is
an older scoped fixture, not the new protected Linux profile. It must not be
silently selected as DPAPI-equivalent custody. The new protected private-worker
entrypoint rejects Linux explicitly before creating a profile.

Cloud Linux capability inventory: nonroot UID, systemd-creds 257 binary present,
PID 1 is not systemd, no system/session credential manager or Secret Service
activation, no `secret-tool`, GNOME/KWallet daemon, session bus or D-Bus Python
adapter. No dependency installation or privilege changes were authorized. A
pre-existing Linux AF_UNIX test was blocked by the cloud sandbox; independent
kernel operator UIDs remain unverified. Do not fabricate a Secret Service or
self-generate a plaintext wrapping secret and call it OS protection.

Proposed separate explicit custody profiles, no default upgrade/downgrade:
- Linux desktop under the logged-in user: a persistent, unlocked OS Secret
  Service collection holding a client-generated key or a purpose-bound wrapping
  secret, not the volatile session collection. Validate the actual provider and
  retention across login/restart, bind all state to the commissioned public key
  and installation/source/profile/purpose. Locked/unavailable provider, missing
  or replaced secret/state must fail closed. No raw seed on disk/argv/stdout.
  The API permits different providers and prompts; the spec alone does not prove
  encryption at rest or that a default collection persists.
  Source: https://specifications.freedesktop.org/secret-service/latest/description.html
- Headless Linux authority/edge: separately configured service credentials from
  `LoadCredentialEncrypted=`; explicit software host-key encryption, optional TPM
  when available, no null/auto-initrd or plaintext fallback. Systemd provides
  read-only per-service credential material; IT provisions encrypted credentials
  and independent public issuer pins. Service scope, actual host key custody,
  permissions, restart and missing/changed key must be verified. User-scoped
  systemd-creds is available only from version 256; Ubuntu 24.04 has systemd 255,
  so do not assume direct user-scoped systemd-creds on that release. This is an
  architecture candidate, not implemented/tested key custody or permission to
  configure the user's server. Sources:
  https://www.freedesktop.org/software/systemd/man/257/systemd-creds.html
  https://manpages.ubuntu.com/manpages/noble/man5/systemd.exec.5.html
  https://manpages.ubuntu.com/manpages/noble/man1/systemd-creds.1.html

Actual native Linux binary-only proof (isolated cloud, file SHA256
E10FAEAB206895DAED6DBFFED5F2F5AAD80E5A23974A57D705FA869E5DC6BF43 from the
Windows offline cross-build) PASS. The same binary ran in an empty owned temp
directory with no checkout: not-enrolled -> pending -> code-only denied ->
verified enrollment without grant denied -> signed grant verified -> revoke
new-use denied -> gateway acknowledgement pending -> clean exit(0). The
protected-profile flag returned exit 1 with no profile directory or stdout
created: explicit fail-closed PASS. Ephemeral control-only fixture, no actual
origin receipt, no active gateway stream, no OS-protected Linux runtime.
Machine-readable redacted evidence SHA256
B6E25B195D057B26942FB5789C3711306AA61D1F4F3F59FEC0E57536E10E7210 (Library).
No personal Ubuntu access or changes. Requested separate read-only capability
inventory approval, no SSH before explicit approval. Complete independent CI
selection work while awaiting that answer; do not claim pilot-ready or duplicate
already prepared native clean-install scripts.

### CI coverage selection (local verification; not pushed)

Audited `scripts/ci/check.py`: existing `-run=^TestRoadmap` did not collect new
`TestDesktopPolicyStore*`, `TestDurableDesktopAuthority*`, or explicit desktop
software identity cases, and the default demo module excluded roadmap_fixture
worker tests. RED CI contract caught missing selections. Added separate bounded
Go anchored-authority command and native desktop private-worker wrapper under
existing Go CI profile (no benchmark, no remote workloads, no workflow trigger
change). The wrapper builds the existing cached Go demo worker and local signed
gateway in an owned temporary directory, then runs tagged demo tests and the
actual Python worker/signed-gateway tests. Python core now selects the desktop
control test file with native tests explicitly skipped unless binaries supplied.
CI contract and quick-profile invariants 2/2 PASS, Ruff PASS. Ran the exact new
anchored authority selection: 5/5 PASS; wrapper Go client19.372s, fixture1.911s,
cmd2.122s PASS and 8/8 Python actual tests PASS (20.01s). Full remote CI not run;
no push. Separate clean-install bundle not recreated.

### Explicitly authorized read-only Ubuntu inventory and synthetic primitive

Read-only SSH approved by Petrit. The actual Ubuntu server reports Ubuntu
26.04.1 LTS, systemd-creds 259.9, `--user` supported, `--no-ask-password` not
advertised, host credential key metadata present (never read), GNOME Keyring
activation and a configured session bus, `secret-tool` not installed. No sudo,
installation, service change or application tests. Petrit separately approved
only a synthetic in-memory `systemd-creds` primitive test: random 32 bytes;
explicit `--user --uid=self --with-key=host --name=nbsr-lab-custody-test` encrypt
and named user-scope decrypt returned 0, exact roundtrip; wrong name and tampered
ciphertext both rejected. No real secrets, ciphertext or plaintext logged and
no test files written. This demonstrates real user-scoped OS encryption on
that server without privileges, not a complete NBSR Linux protected profile.

For modern systemd >=256, use explicit Linux user-scoped host-backed
`systemd-creds` as the first lab provider (no TPM required; host root remains
trusted). Pin executable `/usr/bin/systemd-creds`, validate root-owned regular
binary not group/other writable, no shell or PATH substitution, hard timeout/no
interactive TTY, bounded stdin/stdout, suppress secret/error data. Encrypt only
with explicit `--with-key=host`, `--user`, `--uid=self`, named purpose; decrypt
requires same user and name, verify exact expected public pin and payload domain.
No auto/null/session fallback. State and transport/issuer purposes must stay
separate; reuse tested enrollment one-shot semantics and independent policy
anchor; implement POSIX owner-only storage, nofollow, atomic no-overwrite/replace
and file+directory fsync. Keep non-fixture Linux unsupported and legacy POSIX
raw-key fixture distinct; only explicit protected Linux profile selects this
provider. Older systemd or desktop without supported protection requires
explicit alternative (e.g. persistent Secret Service, not implicit downgrade).
The actual Ubuntu primitive is PASS; native NBSR Linux protected worker, real
kernel quorum, clean native package/upgrade and same-gateway multi-client remain
NOT RUN. No SSH/file/service actions beyond the two explicitly approved checks.

### User direction, 15:09 Kosovo

Petrit explicitly said finish readiness stages before push, then audit CI coverage
for gaps across Rust, Go, Python and the formal properties. No push until the
stages and that coverage audit are reviewed. Existing CI additions above are
locally verified only. Before proposing integration, inventory actual test
collection on both default and tagged profiles, formal proof inventory vs
changed runtime routes, omitted/skipped tests and explicit resource-gated
workloads; distinguish source/test selection, local pass, hosted CI and native
pilot evidence. Fix useful missing offline coverage without starting benchmarks,
network deployments or claiming mathematical proof of unmodeled behavior.

### User direction, 15:10 Kosovo: device administration and CI

The queued multi-client GUI task must also cover the actual admin shell device
lifecycle (list/pending/status, add/enroll by verified identity, individual
approval, per-service grant, per-device revoke/remove where supported, audit,
RBAC and bounded capacity). Inspect existing code and tests first. Preserve
one gateway and independent per-device identity; test both directions of
selective revocation with the original unaffected stream and connection
continuing uninterrupted. Include these workflows, negative and concurrency
controls in the pre-push CI coverage inventory. Do not count mocked callbacks
or synthetic topology as a packaged two-client relevant-environment acceptance.

### Linux credential adapter / CI inventory, 15:17 Kosovo

Started fixed-purpose, bounded Linux systemd-creds adapter (fixture-only),
pinned root-owned regular executable/ancestry, explicit host+user encrypt,
named decrypt, no fallback, bounded stdin/stdout and deadline, redacted errors.
The command-contract tests first failed to compile because the adapter did not
exist (expected RED). Added separate io.Copy regression: it actually failed when
an embedded bytes.Buffer's ReadFrom bypassed Write's cap. Replaced embedding with
private buffer and explicit Len/Bytes/Write. GREEN native Go check is NOT RUN:
autoreview denied the test session because of an external Visual Studio telemetry
connection carrying unspecified metadata. Do not circumvent the rejection or
allow telemetry; use independent work and a verified clean offline compiler
before rerunning. Source currently not integrated with the Linux profile; no
protected custody PASS. Existing synthetic server primitive PASS remains separate.

CI static inventory found 14 already tracked Rust targets omitted from the normal
push Rust profile: admission, channel_lifecycle, route_context, federation,
stream_gate, core_v02_vectors, stream_credit_vectors, exporter_vectors,
application_stream, channel_binding, control, multi_channel, multi_stream and
datagram. Reviewed their test lists and local bounded topology. Added two
profiles within normal Rust selection for authorization contracts and native
loopback sibling isolation (not ignored tests, no benchmark execution). RED
selection regression reproduced omission; GREEN 3/3 targeted CI contracts,
Ruff and git diff --check PASS. Actual Rust targets NOT RUN in this turn; native
Go adapter new tests NOT RUN after fix. Resumption includes real 29/31-second
waits and remains in explicit rust-extended until time budget is qualified.
All seven scripts/lab/test*.py are now named in python-core. Existing Go anchored
selection now includes DesktopSystemdCredential command contracts. Normal CI
Linux is Ubuntu 24.04/systemd 255; it cannot exercise systemd-creds user scope
introduced at 256. Keep 24.04 unsupported-provider denial coverage; plan a
pinned Ubuntu 26.04 lane with non-root capability preflight, no skip-as-PASS,
after full explicit Linux profile integration. No CI has been pushed or run hosted.

### CI audit continuation, 15:24 Kosovo

All 19 existing formal workflow files have a push trigger on the development
branch; inventory 22/22 has a retained proof slice (12 model, 10 source-linked),
all 22 rows explicitly `closed=false`. Do not equate this with full refinement,
GUI/device lifecycle or selective revocation of the original live connection.
Go roadmap fixture audit: desktop bootstrap/controller/HTTP pairing and DPAPI
restart cases all match existing `^TestRoadmap`; new authority process restart
matches `^TestDurableDesktopAuthority`. The `TestStage11RestartLabWorker` is an
explicit special tagged worker, not normal fixture coverage. Keep its gate.

Added two previously omitted Python files to normal `python-core` selection:
operator live enrollment command dispatch (1 PASS, mocked fixture only) and
Stage 11 signed DNS binding/expiry/substitution/refusal (10 PASS, actual private
loopback UDP). Sparse checkout omitted six committed core-v02-vector module
files, so the first local collection failed; materialized only the exact HEAD
blobs in a task-owned temporary Python namespace overlay, no sparse restore,
then all 10 passed. Added 11 explicit Windows-agent TLS/ownership journal/fake
command-runner cases to normal CI (11 actual PASS; not fixed port 443 or host
adapter operations). Selection RED tests reproduced both omissions; final 5/5
selection PASS, Ruff PASS, diff check PASS. Total 22 actual new Python regression
checks passed, not hosted CI. `tests/test_operator_cli_integration.py` is an
opt-in Docker container runtime test and remains excluded; do not activate it.
Other fixed-port/infra/name-route cases not selected blindly. No Go/Rust compiler
session retried after telemetry denial. Only two registered environments: Windows
and cloud (previously no usable Go compiler). Asked Petrit for specific read-only
Ubuntu toolchain/cache inventory, no install/upload/test. Until approval, no SSH.

### Ubuntu toolchain inventory, 15:26 Kosovo

Petrit explicitly approved only read-only inventory (Sentinel_ed5cbff1e2488191ae4658279e730e04).
Strict pinned SSH to Petrit-Server as normal user: go, rustc, cargo, clang absent
from PATH and conventional install directories; GCC 15 present, old Go build cache
exists but no Go module cache or Cargo registry/toolchains, 367 GiB available.
No install, transfer, remote tests, privileges or state changes. Native tests on
Windows remain blocked by unrelated telemetry rejection; do not bypass. Await
specific choice on isolated portable toolchain setup (no sudo, pinned repo
versions, real tests separately approved). CI selection and all 22 new Python
regressions are preserved in the latest checkpoint, no push.

### Isolated Linux toolchain setup, 15:30 Kosovo

Petrit explicitly approved isolated setup (Sentinel_0f96022335e08191934496142301c6ca):
no sudo, no system PATH changes, no source transfer or testing. First SSH timed
out before directory creation; a read-only pinned health check confirmed SSH
restored. Created owner-only `<owner-only-toolchain-root>`.
Go 1.26.5 linux/amd64 downloaded directly from official go.dev, matched release
SHA256 5c2c3b16caefa1d968a94c1daca04a7ca301a496d9b086e17ad77bb81393f053;
version check PASS (telemetry disabled for invocation, local toolchain only).
Rust 1.97.1 release manifest and checksum verified directly from static.rust-lang.org;
rustc, rust-std, cargo, rustfmt and clippy x86_64-unknown-linux-gnu archives
matched the manifest hashes and installed with --prefix inside owned root and
--disable-ldconfig. Version verification PASS: rustc 1.97.1 (8bab26f4f), cargo
1.97.1 (c980f4866), rustfmt 1.9.0-stable, clippy 0.1.97. Exact match to existing
CI pins. Isolated Go/Cargo cache directories created, dependencies not downloaded.
No real NBSR code or tests uploaded/run, no benchmark. Asked for explicit first
isolated Go synthetic provider test including source copy and official registry
dependencies (Sentinel_8878a60e12cc8191b4da63792525a3b8), not yet approved.

### Native synthetic credential adapter, 15:34 Kosovo

Petrit approved source copy, official Go registry dependencies and only synthetic
Go credential/buffer tests (Sentinel_047ba32f04c08191b08c5bc7d561e7a1).
Archive contains 369 tracked .go/.mod/.sum files of the isolated checkout plus
source manifest, no credentials/data/config. SHA256
f67f2c194bb7f612e6918d1af06842304b4aad6848153b386efd955687cd3cef,
770864 bytes. Copied to exact owned Ubuntu toolchain root, verified archive and
all source digests before extraction in `go-synthetic-1533`. Clean environment,
GOTELEMETRY=off GOENV=off GOTOOLCHAIN=local, official proxy/sumdb only, locked
modules, CGO disabled, two CPUs, exact four named tests, no live service or
benchmark. Actual native PASS 4/4: command purpose contract, direct write bound,
io.Copy bound regression, and real named systemd-creds roundtrip of fresh 32-byte
synthetic randomness, wrong purpose and tamper rejected. Native integration
4.69 s; exact source unchanged and exit 0. No real identity material stored or
profile provisioned, no actual application or gateway. Linux protected-profile
persistence/integration remains open. No further physical tests or uploads
without fresh explicit user scope. CI includes pure contracts; native test is
strictly opt-in via NBSR_TEST_SYSTEMD_CREDENTIAL=1; Ubuntu 24.04 unavailable
provider cannot be reported as PASS by skipping this real test.

### Linux file-storage regression scope, 15:37 Kosovo

Prepared three local Linux-only fixture regression tests (before implementation):
canonical owner-only root + sealed paths and exclusive lock, atomic create-only
and replacement + exact temporary cleanup, and rejection of symlink, hardlink,
FIFO, non-private, oversize and empty blobs. Existing Windows-only stubs should
reproduce RED on the native Linux host. Asked for explicit transfer and those
three synthetic tests RED/GREEN only, using exact isolated toolchain snapshot.
No further Ubuntu action until approval. Implementation will retain default Linux
unsupported and avoid altering legacy raw key behavior; canonical directory
ancestry/root checks, fd-relative nofollow reads/writes and fsync, no fallback.

### POSIX enrollment storage, 15:40 Kosovo

Petrit approved exactly three named synthetic RED/GREEN tests
(Sentinel_412d7f5733348191abd71e0bede91173). Baseline RED: two positive
contracts failed against unsupported stubs; negative-only case passed on
fail-closed stubs. Implemented Linux roadmap_fixture-only sealed explicit
paths, canonical trusted directory ancestry and owner 0700 root, local filesystem
allowlist, directory-fd-relative O_NOFOLLOW/O_NONBLOCK regular file owner/mode/
single-link checks, bounded reads, exclusive flock with bounded retry, O_EXCL
private temp, atomic RENAME_NOREPLACE create and validated inode replacement,
file+directory fsync and exact owned temp cleanup. Linux without fixture still
unsupported; Windows paths/code and legacy raw operator mode are unchanged.
Named systemd integrity protector is now wired to the file-store methods.
First GREEN failed closed on user's actual OpenZFS (magic 0x2fc12fc1); read-only
owner/mode/filesystem inventory confirmed local ZFS and private ancestry, added
only that local filesystem type. Second GREEN passed positive contracts; the
unsafe file test created 0600 instead of 0644 due to umask 077. Corrected the
synthetic negative test using explicit chmod, no runtime security relaxation.
Final native GREEN 3/3 PASS in 2.046s, verified source unchanged; lock held 2s,
no-overwrite/replace/cleanup and symlink/hardlink/FIFO/0644/oversize/empty
rejections all passed. Exact native snapshot at isolated toolchain root
`go-storage-green-final-1537` retains manifest (372 files); all failed snapshots
retained. Tested paths were synthetic temp directories, not real profile or
application/stream. CI anchored authority selects DesktopLinuxEnrollment tests;
5/5 CI selection PASS, Ruff and diff check PASS. No push or additional host work.
Next: share existing Windows software identity lifecycle behind per-platform seed
protection and explicit Linux pinned profile; keep Windows DPAPI bytes and Linux
ephemeral defaults unchanged. Native profile enrollment/restart needs new scope.

### Linux protected identity lifecycle, 15:46 Kosovo — step 1 of 3 PASS

Petrit asked to finish the three remaining Linux steps and explicitly approved
only two synthetic RED/GREEN identity tests (Sentinel_d856856d56288191a0ab625dbf541e3e).
Reused the existing Windows software identity lifecycle test and implementation
as platform-neutral roadmap fixture files (Windows or Linux). Windows retains
its exact previous device-software.dpapi filename and DPAPI wrapper. Linux uses
separate device-software.creds and named systemd `nbsr-desktop-device-seed-v1`
protection, distinct from enrollment integrity purpose. No change to default
Linux ephemeral clients, legacy operator raw key, or production defaults.
RED confirmed native compiler lacked Linux APIs. GREEN actual native Ubuntu
2/2 PASS: lifecycle 53.10 s, purpose isolation 7.74 s, total 60.847s. Explicit
provision, signed synthetic enrollment state, re-open same signing identity and
proof signature; wrong profile/operator rejected; missing or corrupted seed,
replacement seed, corrupted or missing enrollment state rejected without repair;
wrong device/integrity purpose rejected in both directions. Native source
snapshot `go-identity-green-1543` under owned toolchain root verified 375 files
unchanged; test exit 0. No live application/gateway, no OS process restart yet.
Normal CI regex DesktopLabSoftwareIdentity already selects both; Linux provider
requires explicit NBSR_TEST_SYSTEMD_CREDENTIAL=1 on modern systemd. The current
60s profile budget is not sufficient for provider-enabled Linux; plan a 120s+
explicit 26.04 lane while older 24.04 remains explicit unsupported/skip, not
claiming provider covered. Windows regression rerun remains pending (prior
telemetry denial; no bypass). Next step: reuse source issuer/TLS and transport
proof providers with Linux named protection and pinned public key identities,
then join explicit worker and actual restart. No further physical work without
new scoped approval, no push.

### Linux key-provider regression scope, 15:49 Kosovo

Prepared two Linux-only synthetic key-provider tests for six independent roles and
wrong pin, duplicate/key ciphertext, role substitution, tamper, missing and
unknown role. Tests use only private synthetic scope and explicit systemd host
capability. Asked Petrit to approve exactly these two before/after tests
(Sentinel_59b7683b2c0c81918153e8b3a480a126). Await new approval before copying or
running them on Ubuntu. Keep Windows DPAPI and legacy Linux key path behavior.

### Protected role-key provider, 15:54 Kosovo — step 2 of 3 PASS

Petrit approved two synthetic RED/GREEN role tests (Sentinel_d9239563d900819182867c534cb3dc53).
RED confirmed Linux lacked explicit protected-key APIs (test failed to build).
Added Linux roadmap_fixture-only NewDesktopLabProtectedKey and OpenDesktopLabProtectedKey:
exact six basename-to-systemd-purpose mappings, existing private dir/no-follow
storage checks, atomic create only, random Ed25519 seed encrypted through the
explicit host-user provider, public pin verified on every reopen, no fallback
or legacy raw key use. Windows NewDesktopLabProtectedKey delegates existing
DPAPI NewLocalOperatorKey; existing Windows Open unchanged. Native GREEN 2/2
PASS on Ubuntu 32.270s (roles 29.36s, failure controls 2.90s), six distinct
pins, no plaintext seed, duplicate create/wrong pin, cross-role substitution,
tamper/missing and unknown role rejection. Source verified unchanged; test exit0.
Exact snapshot `<owner-only-toolchain-root>/go-role-green-1552`
377 source files, prior RED copy retained. CI selection includes DesktopLabProtectedKey;
5/5 CI selection PASS, Ruff PASS, diff check PASS. This qualifies the provider,
not the composed source/worker profile yet. Next stage integrate explicit
protected Start/Open across Windows/Linux with ordinary Linux ephemeral path
unchanged, source anchor/route/ACP/enrollment/TLS and transport-proof using
protected provider, separate commissioning pins, bounded per-command/startup
timeouts appropriate for systemd-creds (no weakening protocol TTL), preserve
existing process restart test. Test exact isolated loopback only with fresh
explicit approval; both active application stream and external pilot unverified.
No push or further host activity absent new scope.

### Linux worker restart, 16:04 Kosovo — step 3/3 PASS (lab)

Petrit explicitly approved the private synthetic loopback restart rehearsal only
(Sentinel_1e2f7edf1b548191993f995f4b7681f3). Reused the actual Windows private worker
subprocess test as Windows/Linux fixture (Linux explicitly opt-in). RED native
failed because Linux private protected mode was refused. Shared the existing
protected source material/operator and client identity/proof paths between
Windows/Linux with explicit protected constructor and source start/open. Linux
ordinary startup still uses ephemeral fixture, unsupported platforms refuse
protected startup; Windows default protected DPAPI unchanged. Six named protected
keys wired into composed worker. Private parent flag and independently retained
commissioning remain required. Bounded Linux-only command/startup timeout (45/90s),
protocol deadlines/approval/route TTL unchanged. First GREEN failed at post-approval
Check, unverified; no old grant was accepted. Found the cert validation used
pre-signing time even though slow OS custody advanced issuance time. Corrected
verification to fresh monotonic response time and explicitly refuse at/after
signed deadline or approval expiry; no backwards-clock/expiry relaxation.
Final native GREEN actual private worker test PASS, 152.867s. New process restored
same public issuer/certificate/endpoint/device/proof pins, rejected re-pair,
old access denied, old effective grant pending gateway acknowledgement, concurrent
open/wrong public profile/duplicate provision/missing proof refused. Only private
loopback control plane and synthetic material, no actual app/gateway active stream
or pilot authorization. Exact verified source snapshot `go-worker-green-clock-1557`
under isolated toolchain root (381 files), source unchanged/exit0. Prior failure
and RED evidence retained. Protected profile lab stage now 3/3, total12/12 native
Go named tests. Windows revalidation and hosted CI still pending. Added precise
delayed issue/expired response regression (new TestRoadmapDesktopEnrollmentControllerVerifiesCertificateAtResponseTime,
selected by ^TestRoadmap), NOT RUN separately because approval only restart test;
needs explicit test scope later. Linux test requires systemd opt-in and enough
budget (actual 153s startup/restart/rejections), so add separate modern systemd CI
preflight/lane before push. Next clean installation and multi-client admin stage;
no push, benchmark, or personal-host testing beyond approved rehearsal.

### Clean installation and modern Linux CI audit, 16:12 Kosovo

Reviewed the separate baseline clean-install rehearsal in the existing ChatGPT
conversation: 10/10 synthetic checks passed, including archive/manifest,
Windows and Ubuntu commands, pairing and grant verification; packaged GUI
still single-client C. No need to recreate that test bundle. The package's
allowlist, worker format/hash, private-config exclusion and promotion tests
remain unchanged. The package runs the legacy split-host worker, not the new
private protected loopback worker. Independent native packages and remote
protected enrollment remain NOT RUN; do not claim production-ready deployment.
Updated stale Windows-only documentation to reflect Linux explicit custody and
restart evidence while preserving the distinct packaged GUI boundary.
GitHub Actions runner image documentation confirms ubuntu-26.04 with systemd
259.9 and user-scoped systemd credentials were added in systemd 256. Added a
separate bounded read-only SHA-pinned hosted workflow: locked Go 1.26.5 downloads
and verification, non-root >=256 preflight, mandatory actual user credential test,
11 additional named authority/clock tests and one full private protected worker
restart. Offline execution after dependencies and no silent success on skips,
missing tests or failure. Ordinary Ubuntu 24.04/Windows jobs are unchanged;
no hosted invocation yet. RED structural test failed because lane absent, then
13/13 focused local Python checks PASS (six workflow/parser and seven existing
package/profile tests). Ruff PASS. Local-only, no native host test or push.

Next: multi-client audit/design and actual shared-gateway selective revocation
integration; preserve independent authorization and original sibling stream.

### Multi-client GUI initial code audit, 16:13 Kosovo

Audited current source, not the historical benchmark. The packaged path still
runs `TestSplitEnrollmentWorker` in a binary-only fixture (not private protected
ACP worker). Reuse, do not duplicate, its existing one-listener live gate,
`acceptSplitPair` proof verification, `liveLabPairing` attempt/expiry checks,
signed revision floor, per-grant cancellation map, explicit private TLS
placement, receipt journal, operator SO_PEERCRED RBAC, and GUI process boundary.
Existing `TestLiveEnrollmentOnRunningGateway` demonstrates a preauthorized B
stream during C revocation; B was not independently enrolled via packaged GUI.
Audit findings with concrete source:
- `stage11_split_enrollment_test.go` admin loop: scalar `pending`, `state`,
  single grant route; `snap.Routes = nil` on revoke. Invalid submission and
  unknown revocation can terminate fixture; single source of per-client state
  needed, not many gateway instances. Origin journal has request ID/time only;
  page and hold fixture are mutually exclusive and dummy response selection is
  global receipt order, not client-correlated.
- `stage11_live_enrollment_lab.go`: `liveLabGate.apply` max two routes and
  `readLiveLabFloor` max four markers; replacing signed snapshots removes only
  missing digest's active cancellations (use this, not global reset), but policy
  expiry is shared and grant proof identity uniqueness and bounded active entries
  need explicit checks. Listener shared with four-connection semaphore and two
  incoming streams per connection; no scalable desktop capacity contract yet.
- `liveClientFixture.denied` accepts any non-timeout error; browser branch maps
  any non-timeout failure to 403. This **cannot** support the requested negative
  acceptance. New multi-client flow needs authenticated policy denial or typed
  TLS/QUIC authorization failure with gateway-side cause and no origin receipt;
  other transport, origin, and timeout failures remain unavailable.
- `pairing_https.py` scalar `_owner`, `_attempted`, `_spent`; one approved private
  source IPv4 restriction, one sequential TLS handler. Extend only with an
  explicit bounded private allowlist, preserve same NAT support via independent
  cryptographic identities, correlate each one-time pickup capability to the
  verified device and reject wrong/cross-owner, no IP/code/label authorization.
- `split_pair_shell.py` scalar `phase`, `grant`; hardcoded C pending and commands;
  `worker` IPC queue unbounded, admin calls serialized with network control lock;
  each client caches one grant and writes `manual-client-proof.json` in same
  extracted folder. Distinct private instance state and bounded I/O are needed.
- `operator_access.py` parser and recovery intent hardcode C, read `status` is
  scalar; admin/auditor/recovery permissions are enforced in backend, preserve
  legacy syntax and add explicit multi-client role-scoped command contract,
  including recovery target binding and redacted per-client audit.
- `desktop_client.py` independent process display state already exists but lacks
  device ID/fingerprint and active-stream continuity in packaged legacy mode.
  Control-only protected private worker uses one synthetic client and authority;
  don't conflate that or its HTTP200 historical proof with live GUI acceptance.

Implementation order (next): first exercise backend bounded, verified per-device
state and same-gateway authorization, genuine denial and stable original-stream
proof on synthetic loopback; then bind Python HTTP capability and operator
management to server-assigned IDs; then GUI/package, exact install procedure
and automated two-direction acceptance. Keep legacy single-C fixture and frozen
wire unchanged until new evidence is verified. Use no synthetic fake as a real
GUI pass. Native tests will use isolated cloud or renewed exact host scope, no
SPHERE workload or firewall/NAT manipulation. No push.
