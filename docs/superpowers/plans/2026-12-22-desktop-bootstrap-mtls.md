# Desktop bootstrap mTLS â€” isolated lab decision

Petrit approved mTLS for lab only (2026-12-22). Reuse the existing ACP
enrollment wire, SourceOperatorRuntime, BootstrapAuthorizer, InitialEnrollmentService,
ClientRuntime and Windows DPAPI enrollment state. No production listener, host
firewall change, new protocol message, new dependency, default runtime activation,
benchmark, or automatic grant.

The laboratory approval record is single-use and in memory. The request begins
with an existing signed enrollment request and an independently generated TLS
CSR; verify both. IT must verify the combined fingerprint of the device signing
key/context and the CSR public key out of band (the eight-digit code is correlation,
not authentication). After explicit approval, the original client supplies a fresh
signed enrollment request and the identical CSR; this accommodates the existing
30-second ACP deadline while the IT approval window is at most 120 seconds.
Issue a short-lived client certificate for that CSR, bind the exact request digest
and peer certificate to a unique bootstrap subject. Only verified TLS 1.3/h2 peer
identity is accepted by the existing BootstrapAuthorizer. The enrollment decision
checks the exact signed digest and subject atomically before delegating once; a
failed/ambiguous decision is terminal for that record. Existing idempotency may
replay only that request while bootstrap is still valid. No certificate/approval
is an application grant. Unknown, expired, denied, withdrawn, different peer,
different key, different digest, invalid proof and restart are fail-closed.
The CA and TLS private key are ephemeral fixture material; only the public
certificate crosses the lab binding. No use of the ACP signing key for TLS.

## Implementation plan

1. Add opt-in `roadmap_fixture` gate in the existing authority package, keeping
   it out of default builds. Test pending/approval, wrong fingerprints, expiry,
   CSR substitution, fresh request binding, mTLS certificate/subject checks,
   exact single decision and late/ambiguous denial before implementing.
2. Add `TestRoadmapDesktopBootstrap...` Windows HTTP/2 integration: actual
   SourceOperatorRuntime + existing FileEnrollmentStateStore/ClientRuntime,
   authenticated mTLS certificate, denial before grant, close/reopen store,
   revalidate freshness, deny without grant and when authority is unavailable.
   Use fixture signing keys and locally generated test CA, no deployment data.
3. Run focused tests Windows normal user (DPAPI), and portable gate tests Linux
   if available with existing toolchain. Existing CI roadmap tag/name selection
   already includes these tests; validate selection before any authorized push.
4. Keep this first gate separate from application UI/control integration; a
   follow-on must connect the existing operator shell and desktop request UI
   to approved runtime, select real durable device signer, and verify processes
   and selective revocation. This test alone is not a pilot or installer.

## Evidence checkpoint — 2026-12-22

- Windows normal-account tests passed: four opt-in lab tests including the
  real TLS 1.3/HTTP/2 path with verified mTLS, DPAPI durable enrollment/reopen,
  a signed policy denial before grant, and denial after fixture grant
  withdrawal/restart; offline authority leaves the runtime not ready.
- A second signed request using a valid bootstrap certificate was rejected
  before the enrollment decision delegate. The TLS server observed two
  certificate-bearing enrollment requests and zero certificate-bearing
  normal ACP requests. The persisted identity stayed identical.
- Backward clock regression was first reproduced in the new adapter, then
  made terminal and verified. Portable tests passed three out of three on
  Ubuntu with Go 1.26.5, verified pinned modules, and unchanged go.mod/go.sum.
- Separate portable desktop lab packages were previously exercised for
  Windows interactive GUI and Linux headless callbacks (isolated Docker
  relay); both yielded 403/403/200/200/403/403 with two matched origin
  receipts and four denied requests, with cleanup. These precede this
  backend mTLS gate and do not test a desktop UI wired to it.
- The new gate is compiled only with roadmap_fixture, with no exposed
  listener or actual client installation. Existing Windows device signer
  in the HTTP/2 test is a fixture; Linux durable enrollment is still
  explicitly unsupported. Actual pairing UI/shell integration, persisted
  signer, independent pilot, and live application transport remain open.
