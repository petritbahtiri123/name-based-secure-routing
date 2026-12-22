# Standalone NBSR Client: deployment bootstrap proposal (approval gate)

Base 9c53d40e40e03ebda77c21106dec7919747527c2.
This is a proposal for the isolated test deployment, not a frozen wire
contract or production authorization.

## Reuse
- `EnrollmentHTTPClient.Enroll` posts the signed enrollment request to
  `/acp/enroll`; no deployment bootstrap token is defined in its generic wire.
- `SourceOperatorRuntime.handleEnrollment` calls `BootstrapAuthorizer`
  before reading the bounded signed body, then `InitialEnrollmentService`
  receives the verified request and the authorized subject.
- `ClientRuntime.StartInitial` uses `InitialEnrollmentStateStore.Initialize`,
  which deliberately fails terminal on ambiguous initialization. Do not call
  it while IT approval is pending.
- `StartPersisted` only restores device identity and verifies freshness;
  it must not resurrect RouteGrants or sessions. Keep the frozen path.
- `streamclient.MappedRouteOpener` and `ServiceProxy` are the existing
  verified-authority-to-application boundaries. UI never handles raw keys.

## Proposed approved-deployment pairing
Use a deployment-specific TLS 1.3 / HTTP/2 bootstrap exchange bound to the
configured Source Operator trust identity. The operator process and shell own
approval records; normal client app uses no SSH, admin key, or admin control
endpoint. This is separate from existing ACP enrollment wire and routing.

1. The client provisions its device key locally and requests a bounded
   pending enrollment for its signed device identity, operator and profile.
   The human code is a short-lived correlation value only. The client and
   admin can compare the public key fingerprint; a guessed code is not itself
   authentication, authorization, key possession or permission to enroll.
2. Operator shell sees the pending request. IT verifies the person/device
   out of band, confirms the intended fingerprint and approves or denies.
   Approval is scoped to the exact request/device/operator/profile and expires.
   It creates no application grant.
3. Only the original approved device can present the bootstrap binding to
   the operator's existing `BootstrapAuthorizer` and submit the verified
   `/acp/enroll` request. `InitialEnrollmentService` must atomically match
   the exact authorized request digest and key, consume once, and preserve
   idempotent replay only for the original request. A pending or denied
   pairing must not even start durable client initialization.
4. Client validates signed result, stores credentials/key references using
   platform-appropriate protected storage, and validates fresh authority
   through the existing runtime. Separate admin grant authorizes a named
   service only. User-visible status comes from verified results.
5. Revoke on operator shell; normal checks deny new traffic and cancel the
   target active stream via existing semantics. No direct origin fallback.
   Replay, expiry, cancellation, missing authority and restart fail closed.

Keep the agreed development bounds from the donor (single pending pairing
per device/run and short 2-minute window); the actual bootstrap protocol
fields, authorization transport/binding and deployment admission budgets
need review before implementation. Do not make a public listener or widen
firewall. Device state on Linux currently returns ErrStorageUnsupported:
for standard-user installation choose a reviewed provider (e.g. an already
provisioned supported PKCS#11 token where available), not a plaintext or
in-memory fallback silently treated as durable identity. Windows DPAPI and
existing provider rules remain intact.

## Acceptance
- GUI and admin shell communicate over independent authenticated authority
  path; no manual SSH for client.
- Denied before pairing and after enrollment without grant; allowed only
  after explicit service grant. Approval cannot be reused on another key,
  request, profile or operator. Expired/unknown/pending and malformed inputs
  reject; ambiguous restart cannot resurrect eligibility.
- Two clients: revoke A, active A stops, B continues; new A denied. Keep
  receipts correlated by request ID without secrets or private host addresses.
- On fresh Windows and Linux standard-user setups, installed app opens
  without checkout/build tools; identity continuity and freshness are proven
  after restart. No hidden security bypass, no production site.
- No benchmark, firewall, SPHERE, CAELUM exposure, paid tools or push.

## Decision and implemented interim proof
Petrit approved the TLS pairing approach for isolated lab only on 22 December.
The interim `scripts/lab/pairing_https.py` adapter reuses the existing owned
Unix bridge and Go worker; ordinary lab client needs no SSH. It uses the
standard-library HTTPS fixture transport, deliberately **not** the production
HTTP/2 ACP enrollment endpoint. Binding the single pending lab pairing to a
high-entropy TLS-delivered capability prevents another lab client from taking
its grant; the signed worker grant still requires the original proof key.
This does not close the durable `ClientRuntime` integration or Linux storage
gate. The actual ACP path must retain its existing HTTP/2 contracts; cloud Go
1.26.5 was unavailable, and no toolchain or system settings were changed.
