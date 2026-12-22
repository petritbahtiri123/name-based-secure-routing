# NBSR Client — desktop first milestone

Base: 9c53d40e40e03ebda77c21106dec7919747527c2, development branch.

## Intent and approach
Provide a small Windows/Linux desktop interface for requesting access, showing
the last verified access result, opening the approved private test service,
disconnecting and exporting redacted diagnostics. IT retains the NBSR shell.
Keep all identity/authority/transport rules in existing backends, not the GUI.

Approaches: a new protocol/client duplicates the reviewed Go path and is out;
a web dashboard adds an unnecessary browser/server dependency and is out;
a thin desktop front end with a narrow backend seam preserves the protocol.
Use Tk for a dependency-light **isolated lab UX milestone**, not a product
packaging decision. The shared interface does not grant anything.

## Reviewed baseline
- `scripts/lab/split_pair_shell.py` and the split enrollment Go test worker
  provide the previously verified lab pairing and private index flow. Their
  admin bridge is SSH, not a supported customer enrollment transport.
- The actual Go entrypoint `cmd/nbsr-client` is Stage 6 fixture-only.
- `EnrollmentHTTPClient.Enroll`, `ClientRuntime.StartInitial/StartPersisted`,
  `AcquireRoute`, `Ready`, `Close` and the proxy adapter are reusable
  production-directed parts, not a complete installed client.
- Linux enrollment state/locking currently return ErrStorageUnsupported;
  no Linux persistence guarantee or assumed desktop keyring.

## Milestone A: lab desktop
Use the existing, private, pinned-SSH lab invocation and exact Go worker.
No new network listeners except the existing owned loopback browser stub;
no new routes, wire types, grants, or authority. Display the code only after
the existing submit operation returns pending. Never store/export pairing
codes, signed artifacts, raw logs, local endpoint addresses or private keys.
The desktop may show the last successful application response and its time;
a pending or failed check cannot show authorization. A denied response after
success means access denied, not a proven reason. Permit only the fixed
fixture browser URL. Disconnect must stop only the owned worker and listener.
Bound UI activity, do not block the UI event loop.
The lab is explicitly marked synthetic; no claim of customer readiness.

## Milestone B: standalone client gate
Use the existing authenticated ACP design with a concrete approved bootstrap
and operator approval binding. No SSH required for the ordinary client; no
new unauthenticated control endpoint. Reuse existing independently verified
Go enrollment/RouteGrant/freshness and proxy paths. Complete protected Linux
identity state and confirm Windows/Linux keys/identity continuity after restart.
A fresh standard-user device with no checkout must be able to install, request
approval, remain denied before grant, open the named dummy application after
grant, and be denied after revoke; no direct-origin fallback. No real service
or pilot until separate acceptance. Package without secrets; no signing bypass.

## Scope
No benchmark, SPHERE, changes to current laptop checkout, firewall, CAELUM,
production, protocol, or push. Ubuntu lab acceptance only when the benchmark
and cleanup have finished and resources are free.
