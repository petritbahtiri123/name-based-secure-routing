# Implementation and evidence map

Updated 16 December 2026 against development branch codex/nbsr-wp3-wp0 at f31da341; the finite 16k archive was inherited from 19a8999e. "Development" means team-run tests with test identities, authority and/or synthetic services as recorded by each receipt. It does not mean a deployable customer pilot. The [protocol status](protocol/status.md) describes implementation, while the [V3.6 vision](architecture/NBSR_Protocol_Vision_V3.6.md) describes the target architecture.

## Connector and application access

| Stage | Evidence | Limit |
| --- | --- | --- |
| 1–2 | [Offline connector contract and single-service configuration](protocol/status.md) | Valid configuration is not runtime READY. |
| 3 | [Development registration and cleanup](reviews/2026-11-29-connector-stage3-development-evidence.json) | Test authority and logical recovery; no production commissioning or physical power-loss claim. |
| 4 | [Two-VM authority-outage development closeout](reviews/2026-12-11-stage4-two-vm-closure.json) | Named fixture and development authority. |
| 5 | [Private test origin, allow and deny checks](reviews/2026-12-12-stage5-two-vm-origin.json) | Synthetic origin; no customer application. |
| 6 | [Revocation before origin dispatch](reviews/2026-12-12-stage6-matrix.json) | This is separate from terminating an already active stream. |
| 7 | [Disposable deployment and fault cases](reviews/2026-12-12-stage7-closure.json) | Test authority; no operational deadline claim. |
| 8 | [Recovery and configuration evidence](reviews/2026-12-12-stage8-kvm.json) | Bounded development environment. |
| 9 | [SoftHSM key-custody evidence](reviews/2026-12-13-stage9-softhsm.json) | Software PKCS#11, not hardware token custody. |
| 10 | [Isolated operator rehearsal](reviews/2026-12-13-stage10-kvm.json) | Not a real customer pilot. |
| 11 | [Selective revocation, six development trials](reviews/stage11-selective/remote/README.md) | Two clients on one private test service. Termination stopped the revoked stream and left the other stream live; both policy modes denied a new stream. The intersite trial relayed QUIC over SSH; direct intersite UDP was not verified. |

## Performance: preserve the lifecycle and branch context

- [P2B, August 2026](../evidence/performance/stream-establishment-profile-p2b/final-report.md): historical **new-stream establishment** profile. Under that profile's 50% load, source admission wait/read explained 82.9% of the measured incremental **mean** NBSR cost. It was profiling, not a fix, and is not a diagnosis of the current finite-load run.
- [Original P2C candidate](../evidence/performance/pipelined-stream-open-p2c/final-report.md): the pipeline trial increased throughput but failed the p99 gate and was reverted. Keep that result separate from later credit work.
- [Opt-in credit-v1 on this development branch](https://github.com/petritbahtiri123/name-based-secure-routing/blob/f31da341f337dd07199319db4f7fb07a46999ee0/docs/benchmarks/P2C_STREAM_ESTABLISHMENT.md): removes the serialized per-stream control exchange for that profile. Verified on short Windows loopback tests with legacy retained as the default there. Not evidence of same-condition SPHERE improvement or default production behavior.
- [Connected 16k, Attempt 29](../evidence/performance/2026-12-15-connected16k/README.md): team-run two-VM finite pair, 16,000 offers/s for 20 seconds, 320,000 completions and zero misses, errors or timeouts. 351.548 µs is the median of 19 steady-window p99 samples, not one p99 across all requests. This does not establish the strict 16k gate, sustained capacity, a maximum, independent reproduction, or revocation under that load. The [sanitized source export](../benchmarks/connected16k/README.md) is not a live deployment package.

## Open validation

Operator-managed grant/revoke and audit for a real private application, customer pilot, independent reproduction, production authority and same-condition validation of opt-in performance improvements remain separate gates. Do not use the finite benchmark to infer those outcomes.
