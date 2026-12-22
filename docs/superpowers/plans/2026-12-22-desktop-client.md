# NBSR Client desktop implementation plan
> **For agentic workers:** use test-driven development and executing-plans.
**Goal:** Desktop lab UX first; standalone client only after backend gates.
**Architecture:** The desktop invokes narrow pairing/check/open/export callbacks
owned by the existing split lab, which keeps authorization in the Go worker.
The GUI does not mint grants or reinterpret a lab receipt as production status.
**Tech Stack:** Python Tk and stdlib for lab desktop; existing Go backend;
Go 1.26.5 and reviewed ACP for the later installed client.
**Spec:** docs/superpowers/specs/2026-12-22-desktop-client-design.md

## Tasks
1. Test a small view state in scripts/lab/test_desktop_client.py: valid pending
   code, malformed response, 200/403/502 handling, clearing code, disconnect,
   diagnostics contains only sanitized state. Implement scripts/lab/desktop_client.py.
2. Use exact existing split host worker callbacks in split_pair_shell.py:
   factor pairing from terminal UI; desktop uses same request validation;
   use a fresh ordinary test request for status; browser uses fixed loopback
   URL and server continues to revalidate each request. Keep legacy CLI.
3. Verify through scoped stdlib unit tests and CI selection; no actual hosts
   until permitted and free. Test GUI rendering under a display when available.
4. Windows/Ubuntu rehearsal, both denied and allowed and revoked plus cleanup;
   this remains synthetic and temporary. Separate from packaging.
5. Standalone runtime: map approved ACP bootstrap to operator approval without
   SSH; implement and test protected Linux enrollment storage and Windows
   persisted refresh, wire real runtime to the view, package clean standard-user
   binaries, test restart and denial before/after revoke. No new protocol
   messages or trust assumptions without separate approval.

## Review focus
Unexpected/failed response must not report access. Codes never enter export.
UI cannot repeatedly call pending action or block event loop; stale status must
be labelled last checked. No request to an unapproved origin; closing app
must retain ownership/cleanup checks. The clean client cannot use admin SSH.

## Verification
Run `python -B -m unittest discover -s scripts/lab -p test_desktop_client.py -v`.
No cloud GUI display or Go compiler is assumed; report unexecuted checks.


## 2026-12-22 status and evidence boundaries

- Native worker pair built from the pinned development source with Go 1.26.5;
  offline module verification succeeded. Three targeted Go pairing/audit
  tests passed on Ubuntu. This is a test binary, not a production client.
- Earlier manual HTTPS desktop rehearsal succeeded using an older compatible
  worker, with 403/200/200/403 and two origin receipts. No claim for the
  new package follows until its own fresh test.
- The portable lab package and explicit nbsrctl profile keep admin and
  client prerequisites separate. Source, binaries and package digests
  must be retained with the new evidence. No private profile or key in Git.
- Python/Tk remains a runtime dependency. Standalone production ACP,
  persistent Linux identity and service registry operations are open.

### Fresh packaged lab verification (2026-12-22)

- Exact package source based on 9c53d40e40e03ebda77c21106dec7919747527c2.
  Lab code patch SHA-256: 9bf604b8040f1f58e3d58e4bd5c933c54965334d57df438571db68326d528e65.
- Portable Windows client and Linux admin ZIPs passed an automated split-host
  rehearsal and a separate interactive operator rehearsal using fresh lab
  profiles. The desktop client used direct QUIC and pinned HTTPS pairing;
  administrative access was separate. The private test page was a static copy.
- Both runs observed 403 / 403 / 200 / 200 / 403 / 403. Pair approval
  alone conveyed no service access. Exactly two permitted request IDs matched
  the two origin receipts, both between grant and revoke at the admin host.
  Four denied requests produced no origin receipts; listeners were closed
  after exit. The interactive operator opened the page in a browser.
- The verified packages are lab artifacts, not production installers. Linux
  client packaging and fail-closed startup were checked; Linux interactive live
  client, active-stream interruption in this particular GUI run, real service
  registration, persistent enrollment and an independent pilot were not tested.
- Raw per-host proofs and test certificates remain local; neither private
  profiles nor device credentials are committed.
