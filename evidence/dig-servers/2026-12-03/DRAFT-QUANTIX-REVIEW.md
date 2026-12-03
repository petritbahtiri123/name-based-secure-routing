# DRAFT â€” NBSR functional trial on the Quantix/DIG-4K VM pair

For operator review only. Not sent to Quantix. Trial date: 3 December 2026.

The bounded functional trial completed on `nbsr-connector` and `nbsr-gateway`,
using their existing private network (`10.74.20.2` â†’ `10.74.20.3`, `enp7s0`).
The following are two separate results, with distinct implementations and claims.

## 1. Go Connector / Rust Gateway registration fixture

The adapted existing Go/Rust test ran across the two DIG VMs over real QUIC/TLS.

| Case | Observed result | Cleanup-inclusive duration |
|---|---|---:|
| `allow` | Registration and renewal succeeded under the supplied test authority | 25.756 s |
| `proof-clock-loss` | Registration was refused when the fixture authority could not validate time | 23.989 s |

Both cases passed the existing worker/receipt checks, reported zero remaining
owners and released sockets, and confirmed removal of their temporary staging
directories. Each has a retained `result.json` and `redacted.log`.

This is a development fixture with supplied authority/time inputs. It does not
establish operational registration authority, real revocation delivery, a real
authority-clock failure, production readiness, or application forwarding by the
Go/Rust pair.

## 2. Application delivery and denial across the DIG pair

A separate bounded adapter reused the package's unchanged Python `NameRelay`,
binding/proof verification and route policy code. The client ran on
`nbsr-connector`; the TLS relay and a disposable loopback-only service ran on
`nbsr-gateway`. The relay listened only on the gateway's private IP. This was
executed on DIG; it is not the package's original single-machine demonstration.

| Case | Gateway observed the private client | Service connections | Service requests | Client result |
|---|---|---:|---:|---|
| Authorized | Yes | 1 | 1 | Challenge-bound response verified over TLS 1.3 |
| Route disabled by policy | Yes | 0 | 0 | Explicit admission rejection |
| Invalid session proof | Yes | 0 | 0 | Explicit admission rejection |

The negative cases transmitted a framed request and pipelined application
payload. In each, the actual relay rejected admission before initiating an
origin connection. The invalid-proof case retained the signed binding and
enabled route but corrupted the session proof. Durations including cleanup were
18.352 s, 20.694 s and 19.541 s respectively.

These results demonstrate application ALLOW/DENY across the assigned DIG VMs
using the package's Python relay and disposable issuer/resolver/service fixtures.
They do **not** demonstrate an integrated Go/Rust registration-to-application
data path, external issuer/identity governance, a production backend, or Stage 4.

## Provenance, isolation and cleanup

- Original ZIP SHA-256: `dfde18944a2f29f22db6b35953bc651e15944c3139019257b404153e1a3e7cc9`.
  The README was read before execution; the original archive remained unchanged.
- All 162 manifest-pinned source files were recovered with matching hashes.
  Only a separate copy was adapted for the assigned private addresses, hostnames,
  interface and SSH endpoints. Address allowlists, peer checks, deadlines and
  cleanup checks remained enforced. New binary/source/controller pins are retained.
- Go binary SHA-256: `3f07642f373849ee6657ad7b5d0b20d6dbc22545b36f138aafd73cf2a99fe96d`.
- Rust binary SHA-256: `6de36fde118d473f43ccd7b084c9e6716ceb3f0ce65d4c221de0ddaf12885c12`.
  Rust was built in the debug test profile; this was not a performance test.
- The first Rust build reached the 95-second work limit and was stopped; its
  failed receipt/log are retained. A subsequent bounded build using the generated
  cache succeeded in 65.034 seconds. Dependency-cache failures are also retained.
- Private ICMP passed in both directions before functional execution. Strict SSH
  host-key checking remained enabled. TLS verification was not disabled.
- All five functional cases passed and confirmed cleanup. A separate final
  inspection found no remaining trial staging directories, trial processes or
  application listener ports on either VM.
- The temporary SSH public key was removed from both VMs, including the malformed
  first insertion on the client. Authentication with the retired key was then
  rejected on both hosts. Its local private/public key files were deleted.
- No VM was deleted. No hostname, interface, IP, firewall or `sshd` setting was
  changed. Python dependencies were staged only inside disposable trial directories;
  no system package installation was performed on either VM.
- No SPHERE endpoint, 16k/20k benchmark or Stage 4 workload was run or modified.
  No message or result was sent to Quantix.

## Evidence and remaining limits

This GitHub publication includes all five result/log pairs, original and derived
manifests, source provenance, binary/dependency hashes, build attempts and
independent cleanup/key-removal receipts. See `publication-manifest.json` for
original and published hashes and `SHA256SUMS` for this directory. The complete
local archive additionally retains the adapted binaries, source and application
adapter; it is not uploaded in this text-only publication.

This is a bounded functional demonstration, not throughput/capacity evidence,
an endurance test, production certification, or independent Quantix attestation.
The two results must remain separate in any external statement. An integrated
Go/Rust application delivery claim remains unproven by this work.
