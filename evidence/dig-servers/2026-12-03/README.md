# DIG servers â€” functional verification, 3 December 2026

**Five functional cases passed on the two Quantix/DIG-4K VMs.** All cases
confirmed cleanup. Independent post-trial inspection confirmed absence of trial
processes, staging directories and application listeners. Temporary SSH access
was retired and the retired key was verified to fail authentication.

| Separate test path | Case | Result | Service connections / requests |
|---|---|---|---|
| Existing Go/Rust registration fixture | Registration and renewal (`allow`) | PASS | Not an application-relay test |
| Existing Go/Rust registration fixture | `proof-clock-loss` fail-closed denial | PASS | Not an application-relay test |
| Python NameRelay across the DIG pair | Authorized application request | PASS | 1 / 1; response verified |
| Python NameRelay across the DIG pair | Route disabled by policy | PASS | 0 / 0 |
| Python NameRelay across the DIG pair | Invalid session proof | PASS | 0 / 0 |

The Python cases used a client on one VM and the unchanged package relay plus
a disposable service on the other. TLS listeners were private-network-only;
the service was loopback-only behind the remote gateway. The issuer and resolver
were explicit fixtures. These results do not establish a composed Go/Rust
registration-to-application path, production authority/readiness, multi-hop,
throughput/capacity or independent provider attestation.

## Retained evidence

- [Result index](result.json) links to all five original case layouts, each with
  `result.json` and `redacted.log`.
- [Review report](DRAFT-QUANTIX-REVIEW.md) describes scope, observations and limits.
- [Final VM cleanup](final-vm-cleanup.json) and
  [temporary-key retirement](temporary-key-removal.json) record the final state.
- [Binary hashes](dig-binary-hashes.json), [source provenance](source-provenance.json)
  and the original/derived manifests in `kit-copy/nbsr-dig4k-functional-kit-v2/`
  bind the evidence to the executed network-adapted copy.
- The focused binary checks and build/dependency logs retain both successes and
  failures. The first Rust build stopped at its 95-second work budget; the next
  bounded build succeeded. No failed attempt was relabelled as passing.
- [Publication manifest](publication-manifest.json) maps original hashes to
  published copies. [SHA256SUMS](SHA256SUMS) covers every other file here.

This is a text-only publication. Public SSH addresses and local user filesystem
paths are redacted. No credentials, temporary private keys, private authorization
handoffs or email correspondence are included. Original local evidence is unchanged.
The full local archive, including adapted sources/binaries and the application
adapter, is retained with SHA-256
`e09f3d8666d341634cd2104b82b5f83c236b1a54c4ed3013b3bb0fad987517ac`;
that archive is not uploaded in this commit.

## Verification of this publication

From this directory, verify file integrity with `sha256sum -c SHA256SUMS`.
JSON parsing, the five PASS/cleanup receipts, positive/negative service counts,
hash consistency and a scoped sensitive-content review were checked before
publication. This commit adds evidence only: no executable source, protocol,
workflow, main-branch or VM configuration changes, and no functional rerun.
It makes no new hosted-CI success claim.

The historical package scripts are not instructions to reconnect using retired
credentials. Any future run needs fresh authorization/access and fresh evidence.
SPHERE, the 16k/20k benchmarks and Stage 4 remain separate.
