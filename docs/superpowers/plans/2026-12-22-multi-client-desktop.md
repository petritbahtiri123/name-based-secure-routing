# Multi-client desktop lab implementation plan

> **For agentic workers:** Execute sequential gates using superpowers:executing-plans and test-driven-development. Each gate requires observed evidence; no commit/push without explicit approval.

**Goal:** Two independently enrolled packaged clients share one existing gateway and synthetic service. Revoking either denies its new use and terminates its active use while preserving the other client's original connection and stream.

**Architecture:** Keep the current legacy one-client mode unchanged. An opt-in multi-client lab registry maps the verified device certificate and distinct proof public key to server-assigned operator labels; bounded pending/device capacity and monotonic signed gateway snapshots are authoritative, not GUI labels/tokens/IP. Reuse existing Stage 11 transport and cancellation, TLS, receipt and RBAC implementations where valid. Explicitly separate authenticated denial from transport/application error.

**Spec:** User requirement 22 Dec 2026, multi-client GUI integration and selective revocation validation; audit in `docs/superpowers/plans/2026-12-22-production-like-readiness.md`.

## Global constraints
- Source baseline exact 8e2a93034418568061571555dc099f325e901084 plus isolated uncommitted readiness changes. No frozen wire change, global revoke, insecure fallback, or broadened bind scope.
- Synthetic test-only lab, no SPHERE, personal physical device test without specific permission, production access, admin credentials in package, push/merge/release or pilot authorization.
- Capacity bounded, default 4 device identities, configurable 2â€“16; pending ceiling 2â€“16 and no greater than device registry. Tombstones retain seen identities for the bounded lab installation; no reuse of labels or old pairing/authorization. Resource cleanup on disconnect/expiry/revocation. Explicit lifetime and bounds documented.
- Use exact legacy proof transcript for its existing fixture; its signed literal C is a fixed domain marker, never an identity or UI label. Verify cryptographic material, not pairing code, IP, or display name.

## Phase 1 â€” Backend (independently verifiable)

- [x] `interop/nbsr-go-peer/wirepeer/stage11_multi_enrollment_lab_test.go`: named RED tests `TestSplitMultiDeviceRegistryIndependentPairing`, `TestSplitMultiDeviceRegistryCapacityExpiryReplay`, `TestSplitMultiDeviceRegistryConcurrentSubmissions`; test independent labels and verified certificate fingerprints, wrong code/cross-owner, approval one-use, no automatic grant, bounded pending/device state, expiry, replay, concurrent submission. No actual network.
- [x] `stage11_multi_enrollment_lab.go`: `newSplitDeviceRegistry(installation [16]byte, capacity, pendingLimit int) (*splitDeviceRegistry, error)`, `submit(now time.Time, q splitPairWire) (string,error)`, `approve(now time.Time,label,code string) error`, `status(now time.Time,label string) splitDeviceStatus`, `pending(now time.Time) []splitDeviceStatus`. Encapsulate mutable pairing state under bounded lock, copy verified byte slices, use leaf/proof indexes, unique generated label, preserve terminal tombstones until fixture cleanup. Run named RED/GREEN tests.
- [x] Extend test-only gateway state with explicit configured route bound, per-binding independent grant validity, distinct proof/leaf/digest checks, bounded monotonic policy retention. Retain legacy defaults. Tests for expiry of A not B, stale snapshot, duplicate identities/unknown/repeated revoke, concurrent admission and transfer, resource bounds and cleanup. Never hold global lock over network I/O.
- [x] Join registry to existing signed gate in a new opt-in worker path. For grant, build candidate route set without changing sibling rows, apply signed revision, commit owner state only after applied receipt; revoke removes only target route, not entire set. Invalid operation returns typed rejection, never kills the gateway. One bounded backend IPC; structured denial distinguishes authorization decision from unknown/timeout/error. Legacy split binary stays compatible.
- [x] Execute actual synthetic loopback test with two independent client identities in one Go test process, one listener/installation, both pending concurrently, approval/grant separated, target revoked and sibling uninterrupted, then reverse. Reuse `stage11_selective_lab_test.go` applied barrier (not fixture credentials/hardcoded IDs). Record stable logical connection/open instance/channel/stream plus ordered app data before and after barrier; fresh post-barrier challenge prevents buffered bytes counting. Verify revoked remote stream reset, authoritative denial of fresh/replayed grant, same sibling connection no new grant/reconnect, extra sibling stream, origin receipts no unauthorized hits, cleanup. Browser 200, raw stream ID or generic error not sufficient.

## Phase 2 â€” Operator and control transport

- [x] `scripts/lab/pairing_https.py` and `test_pairing_https.py`: explicit multi mode only; bounded per-device pickup capability bound to server-assigned verified identity, independent submit/take, reject duplicate/cross-client/cross-token, lost/expired grant, bounded explicit private IPv4 allowlist supporting same NAT; no new public endpoint. Keep private HTTPS TLS pin. Control plane concurrency bounded and deadline-safe; ordinary request/response not traffic global lock.
- [x] `scripts/lab/split_pair_shell.py` and focused tests: `get clients`, pending, `status [label]`, approve/grant/revoke targeted; no private code/key in logs. `operator_access.py` preserve kernel UID, auditor read-only, restricted emergency target/dual approval, strict scoped labels. Backend enforces too; cross-target tests, invalid labels, repeated revocation, unknown device, stale target, receipt correlation. Preserve legacy one-client syntax.

## Phase 3 â€” GUI/package

- [x] `desktop_client.py`, `split_pair_shell.py`, `package_desktop_lab.py`: separate disposable profile/identity/worker per GUI instance; show device label and redacted verified fingerprint, code/expiry/status from backend, no cache authorization. Add test-only long-lived stream controls exposing stable logical ID and sequence progress; bounded active stream count, disconnect cleanup, independent profile logs, no SSH/admin/private material/toolchain or repo prerequisite. Package manifest/digest and clean install procedures reuse previously prepared bundle; synthetic package tests, actual native installation once explicitly approved.

## Phase 4 â€” Acceptance, CI, documentation

- [x] Integrate named offline regressions into existing appropriate CI selections; retain formal contracts, no skip as proof. Run targeted race where supported; avoid benchmark. Actual packaged GUI B/C on one Ubuntu gateway needs permission; prove A/B sequences per spec with actual UI/worker proof and separate packages, expected source/package/worker hashes, applied revision and gateway instance, redacted identity and origin receipt correlation, timings and cleanup. Reverse direction required. Record PASS/FAIL/BLOCKED/NOT RUN individually.
- [ ] Document operator commands, install independent profiles/permissions, rollback, security assumptions and remaining production gaps. Verify all code and CI before user approves push; no production/pilot claim. The corrected Windows GUI/Ubuntu synthetic rehearsal passed both directions; hosted CI remains NOT RUN and requires a separately approved push.


## Backend evidence (16:35 Kosovo)

Petrit explicitly authorized the whole bounded synthetic backend phase (Ubuntu
owned source copy, existing toolchain, two threads, no real app/physical remote
client/SPHERE/push). Cloud lacked actual Go compiler; Ubuntu existing pinned
1.26.5 used without new installations. RED missing registry, GREEN 3/3. Gateway
RED missing capacity/individual expiry, GREEN 8 named checks including two legacy
floor/policy checks. Authority RED missing implementation, GREEN 8 named checks;
independent grant delivery, cross-capability denial, no implicit authorization,
revoked grant reissue/pickup denied and symmetric cancellation. The actual
loopback test first found that client-side QUIC Dial alone was insufficient to
establish rejection, then a **real** issue: one target returned a generic
connection close instead of explicit reset. Corrected only explicit multi-mode
cleanup to wait boundedly after cancellation so RESET_STREAM reaches target.
Both directions PASS with stable original peer/session/channel/stream and fresh
post-revision-4 challenge produced by the synthetic origin, three correlated
origin receipts each, extra authorized sibling stream on separate connection
while original stayed open. Repeated five times (10/10 directions, 0.210s) and
focused actual Go race detector 3 named tests PASS (1.290s), no race report.
Green suite also verified two legacy actual enrollment/origin loopback tests.
Source snapshot verified unchanged, 387 files; machine-readable redacted results
`2026-12-22-multi-client-backend-evidence.json`. Normal CI now selects named
`^TestSplitMulti` with exact tags and bounded timeout; structural tests 2/2
and Ruff/diff check pass. Hosted CI not run. No actual packaged GUI, worker IPC
or shell/HTTPS multi integration yet, no claim production or pilot-ready.

Next: wire explicit multi-worker command path to `splitMultiAuthority` and
`splitMultiActiveStream` reusable behavior, retaining old worker compatibility.
Then bounded Python capability and allowlist, IT/RBAC and independent GUI/package.

### Additional backend command contract (16:38 Kosovo)

Implemented opt-in private multi-admin command dispatcher with explicit
`submit`, `take`, `approve`, `grant`, `revoke`, `pending`, `list`, `status`.
Rejects unknown/malformed/duplicate operations without terminating authority;
operator grant returns applied revision only, no raw grant; one-shot grant
pickup verifies matching per-device capability digest and current gate permit.
RED missing dispatcher, native Ubuntu GREEN 1/1 in 0.011s, exact 389 source
files verified unchanged (`multi-control-green-1638`). Still not wired into
packaged worker transport. Next create explicit new worker entry point and
binary-only synthetic process test; keep legacy worker untouched unless
an opt-in selector is required. Use complete NBSR handshake typed remote TLS
alert, not bare QUIC Dial. Original sibling continuity requires logical session,
channel, stream and fresh post-barrier origin challenge on same open instance.
User's 16:23 approval covers remaining synthetic backend tests on Ubuntu only;
real packaged Windows client/GUI test needs fresh scope. No push.


### Phase 1â€“3 closeout (16:56 Kosovo)

Binary-only separate worker test RED lacked entry point; GREEN two directions
from copy, then private-mode parser nine scenarios and same two-direction
loopback process GREEN. Private mode uses existing explicit private-DNAT
parser, exact configured capacity/pending and no public bind; private mode
not executed. Private HTTPS bridge bounded per-device digest and capability,
concurrent reservations, explicit allowlist, TLS slots, no remote admin ops.
RBAC scoped labels, read-only auditor, multi-device recovery binds requested
label and durable redacted audit. Existing legacy mode preserved. Native
Ubuntu integration actual localhost HTTPS/controller/worker RED exposed missing
page response body, fixed returning only digest-verified synthetic bytes;
GREEN two directions 1.131s. Actual extracted Linux package/controller test
with two separate workers and HTTPS, no repo/Go on runtime PATH, 1.199s PASS
both directions: actual target reset, fresh target denial, unaffected original
stream and fresh post-revoke challenge, matching additional request digest,
three origin receipts and cleanup. Test UI state callbacks only, not actual
Tk or interhost network. 52 local pure source checks PASS, Ruff/diff PASS.
CI normal profile contains explicit named Go tests and actual native binary
HTTPS integration helper that rejects skip; hosted runner pending. Cross-compiled
Windows and Linux workers using pinned existing Ubuntu toolchain; validated
three actual local ZIP manifests, allowlisted contents, no credentials, CRC,
SHA256. Files copied back to Windows `Documents/Codex/NBSR-multi-packages-20261222`
and verified independent archive hashes. Exact build evidence and 400 source
file integrity retained, no push and no production/pilot claim.

Phase 4 actual two Windows GUI instances using one Ubuntu synthetic gateway
requires fresh explicit authorization sent at 16:56; preserve existing scoped
TCP/UDP 44333, no firewall/NAT modifications, no CAELUM, no SPHERE. If HTTPS
port is not allowed, report the blocker, never broaden firewall. Native Windows
was cross-built not run; actual GUI acceptance still NOT RUN.


### Actual private route preflight (16:59 Kosovo)

Petrit explicitly approved the final synthetic private lab GUI test on existing
TCP/UDP 44333, no firewall/NAT change, no CAELUM or SPHERE. Two fresh extracted
admin profiles with disposable certificates, exact private Windows source
allowlist and real owner UID socket RBAC/durable audit, four separate Windows
client extraction directories. Started only round A packaged Ubuntu gateway;
confirmed both TCP and UDP listener on explicit configured private bind.
Windows client timed out at TCP connect **before TLS**, so neither GUI nor
pairing, grant, revoke, or application traffic could be run. This is BLOCKED,
not a code or authorization-denial verdict. Stopped service (exit0), verified
operator socket and both listeners gone, zero operator audit bytes. No network
configuration changed. Round A is single-use; round B fresh and not started;
if the user enables only the required scoped TCP route, prepare a fresh third
round for reverse test if needed. Await user decision; no push.

### Operator rehearsal procedure (actual GUI, fresh private installation each direction)

1. Verify each archive SHA-256 against the retained package evidence and validate
   every archive member hash. Extract the admin package into an owned 0700
   directory and two Windows client packages into separate private directories.
   Supply only approved explicit private listen and dial addresses and source
   peer allowlist in admin.json; only public TLS cert plus client.json in each
   client package. Do not copy the private TLS key or operator policy to a
   client. Pairing HTTPS uses TCP and application QUIC uses UDP on the same
   commissioned nonprivileged lab port; no automatic firewall/NAT change.
2. Owner starts `./nbsrctl shell --rbac-policy /path/to/private/operator-rbac.json`
   and uses a different authenticated local shell `./nbsrctl shell --operator-socket
   /path/to/owned/operator.sock --operator-uid UID`. Lifecycle service stdin
   accepts only `exit`. The synthetic worker uses one running gateway and
   one installation, not two gateway processes.
3. Start `NBSR Client.cmd` in each independent Windows package (Linux client
   alternative `./nbsr-client` after setting 0700 on client and launcher).
   Click Check access before pairing: denied, never interpret timeout as denied.
   Click Request access on both, independently compare label and redacted
   fingerprint in `pending`, `get clients`, `status DEVICE`. Approve B only,
   confirm C still pending and B still denied. Approve C; neither is granted.
4. `grant B service.example`, check B gets verified synthetic page and C remains
   denied; `grant C service.example`, check both. Click Open test service for
   each as a fresh request. The browser performs fresh worker authorization
   even when the GUI has a cached green state.
5. Check access and click Hold synthetic stream for each. Record the independent
   logical stream proof and request ID, no pairing codes or raw grants in
   evidence. `revoke C`; verify applied revision, C Verify stream reset and
   Check access -> explicit denial. B Check access -> verified fresh request.
   `pulse REQUEST_ID_OF_B`; copy the synthetic digest from the shell, then B
   Read IT pulse (original stream); compare exported diagnostics digest and
   original stream proof. `receipts` counts only origin hits; compare before
   and after each controlled request, not an arbitrary fixed count for manual
   clicks. Never accept a generic transport error or a mere browser 200 as
   reset or original-stream continuity. Explicitly record unknown outcomes.
6. Disconnect both GUIs, exit operator shell, then lifecycle service `exit`;
   verify worker termination and no residual listener/operator socket. Use a
   new installation and two fresh client directories, repeat revoking B while
   C continues. Stop on blocked TCP/UDP, TLS verification failure, or failed
   cleanup. Do not alter or disable network/security settings to force PASS.
7. Separate actual Tk GUI/remote route from synthetic localhost evidence and
   cross-build. No production/pilot claim, and no release or push until explicit
   reviewed approval and hosted CI is verified for the actual candidate.

## Routed GUI attempt and regression (17:09â€“17:16 CET)

TCP preflight passed after operator enabled the narrowly scoped port. Two actual Windows packaged GUIs connected to a single Ubuntu synthetic gateway. Both independently enrolled and authorized; target C returned verified remote stream reset and fresh denial after revision 4, while B successfully fetched again. **FAIL:** B original stream progress did not verify after the operator sent the pulse. Origin counts 0 before grants, 1 before the second grant, 4 before revocation, 5 final. Both clients and gateway cleaned up. Reverse physical case NOT RUN.

Root cause isolated with a four-second wait between the server pulse and survivor reading: old test returned `unavailable` in both directions. Successful multi-client responses used a fixed two-second connection close timer. The corrected success path waits for peer close or the original authorization context to end (bounded by existing connection quotas, transport idle timeout and original grant expiry); legacy and revocation paths unchanged. All focused Go `TestSplitMulti` tests passed, including delayed progress both directions (9.855 s). Corrected actual GUI rehearsal is still outstanding. Do not promote or claim pilot authorization.

## Corrected routed acceptance (17:18â€“17:23 CET)

**PASS, both directions** on the actual packaged GUI. Round D approved and granted B first, revoked C; round E approved and granted C first, revoked B. Two separate GUI processes and worker identities used one running Ubuntu gateway per round. Both clients denied before enrollment; approval alone did not authorize; individual grants verified real synthetic application bytes. Both held original streams. At revision 4 the target returned an explicit remote stream reset and a fresh authorization denial; the unaffected GUI verified the fresh post-revocation origin pulse on the original session/channel/stream proof and independently opened a new request. Full SHA-256 of the fresh payload matched the operator output in both GUI diagnostic exports. Exactly five origin requests per round (0 before grants, 1 after the first grant, 4 before revoke, 5 final), five operator mutations, no replacement grant, no gateway restart. Both processes and the owned private TCP/UDP listeners and operator socket cleaned up. Separate client packages on one Windows laptop; this is not two independent physical devices, a production rollout, or a prolonged load/throughput test. Linux native GUI and hosted CI remain unverified. The proof is limited to the bounded synthetic request and one held stream per client; no claim of continuous multi-stream application traffic or pilot authorization. Corrected package and worker hashes and the exact returned diagnostics are in the redacted JSON.

Final corrected offline checks: four named Go race tests PASS (15.735 s), real native binary HTTPS controller integration PASS (1.303 s). Development remote HEAD still matches the original exact baseline. Hosted CI: NOT RUN, no push.

Before approved push: 12/12 new CI selection/runner contract checks passed. Broader local CI contract suite: 55 passed, 22 failed in the sparse Windows checkout (missing tracked skip-worktree files, including existing workflows and federation vectors; existing timeout test returned 125 instead of 124). No unrelated fixtures or timeout semantics changed. Exact hosted CI remains authoritative for that coverage.

## Hosted CI follow-up: af1b665 (17:40 CET)

22/24 workflows PASS. Project checks: the Rust, Python, node-policy jobs passed; Go Linux and Windows failed after the successful actual multi-client HTTPS and binary regressions. Ubuntu-24.04 failed `TestDesktopLinuxEnrollmentAtomicLifecycle` at line 75 (`authority error 24`); Ubuntu-26.04 native systemd credential proof passed, later authority group failed without per-test diagnostics. Go 1.26.5 `t.TempDir()` creates a child with mode 0777 subject to umask; native isolated reproduction with umask 022 returned exactly the same error. Additional actual Linux key-role tests failed on the same fixture setup. The corrected fixtures explicitly create owned private 0700 subdirectories; the negative cases now first prove their root is accepted. The native focused suite passed 5/5 (34.181 s), including role isolation, root/lock, atomic storage and unsafe-file rejection. The other native authority and provider checks in the preceding run passed, including certificate response time.

Windows CI failed `TestRoadmapDesktopDPAPIPairingAndRestart` at fixture provisioning (`authority error 24`), while GitHub reported the short runner path resolves to a different canonical path. Reuse existing test-only owned path canonicalization across the affected desktop tests; no production alias relaxation. Four Windows test packages cross-compiled offline successfully; actual Windows CI rerun is still required. New checker reports specific PASS/FAIL/SKIP/NOT RUN without accepting incomplete evidence; eight targeted Python checks passed. No runtime storage/transport/crypto changes, no skipped-test workaround, no benchmark alteration. Follow-up candidate remains unpushed.

## Hosted CI follow-up: 5b99eaa (17:55 CET)

22/23 triggered workflows passed. Manual extended checks were not triggered
by the file-path filter. Native Linux protected desktop passed; all six
other Project checks jobs passed. Windows Go still failed two private lab
tests: signed gateway receipt (authority error 24) and worker startup (EOF).
Both lab paths created their own temporary root under the OS temp alias
after the earlier test-fixture fix. The exact failures were reproduced using
a synthetic Unix temp-parent symlink; worker diagnostics exposed authority
error 24 behind EOF. Resolve the OS temp parent before creating a fresh
lab-owned directory for both paths, never canonicalize caller-owned
protected profiles or change the authority path validator. The focused
RED tests failed for both; GREEN passed both (8.088 s and 0.107 s), including
one exact HTTP 200 origin receipt and cleanup; three full tagged demo Go
packages passed (12.205 s, 0.361 s, 0.119 s), go vet passed, and all three
Windows test executables cross-compiled. Existing Go CI profile selects
check_desktop_control.py, which runs both regressions in the three packages.
Native Windows runtime remains unverified until hosted CI; no benchmark,
release, production policy, or pilot authorization change.
