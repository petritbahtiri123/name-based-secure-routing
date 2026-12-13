# Selective revocation during live traffic

**6 of 6 development trials passed.** Two clients streamed data from one private test service through two gateways and a registered Connector. Revoking client A's grant stopped its active stream under the termination policy. Client B kept receiving new data on its original stream in every trial.

The comparison policy allowed A's existing stream to continue. Both policies rejected A's next stream before HTTP dispatch. The origin recorded exactly one request per client in each trial.

## Results

Each client received two frames before revocation. The last two columns count frames generated and received **after** enforcement and the rejected retry. Select a result for the event trace or a cleanup entry for the execution receipt.

| Deployment | Policy | Result | Cleanup | A after | B after |
| --- | --- | --- | --- | ---: | ---: |
| Ubuntu Docker | `terminate` | [PASS](sel-026b4d1a9d4b.json) | [Verified](sel-026b4d1a9d4b.receipt.json) | 0 | 2 |
| Ubuntu Docker | `deny` | [PASS](sel-3fdc50bc940a.json) | [Verified](sel-3fdc50bc940a.receipt.json) | 2 | 2 |
| SPHERE VM pair | `terminate` | [PASS](sel-23f98a22d594.json) | [Initial check failed](sel-23f98a22d594.receipt.json), [verified separately](sel-23f98a22d594.recovery.json) | 0 | 2 |
| SPHERE VM pair | `deny` | [PASS](sel-536070436860.json) | [Verified](sel-536070436860.receipt.json) | 2 | 2 |
| Ubuntu to SPHERE via Windows SSH | `terminate` | [PASS](sel-774a96f36a54.json) | [Verified](sel-774a96f36a54.receipt.json) | 0 | 2 |
| Ubuntu to SPHERE via Windows SSH | `deny` | [PASS](sel-bd80b7eec5c5.json) | [Verified](sel-bd80b7eec5c5.receipt.json) | 2 | 2 |

## What the traces establish

- Each client had a distinct identity, proof, grant and stream. Both streams were active when the test issuer revoked only A's grant.
- Under `terminate`, the gateway verified and applied the decision, the destination confirmed revocation, the Connector observed cancellation, A observed a remote reset and the origin observed EOF for A. The service then produced two more frames for B. A timeout or natural stream completion could not satisfy these checks.
- Under `deny`, only new use was blocked. Both original streams delivered the two later frames. In all six runs the same Connector registration remained eligible until cleanup.
- The traces record monotonic times per process. Go used elapsed time, Rust used Instant and the controller used Python monotonic_ns. Cross-clock uncertainty is unknown. The ordering relies on observed events and explicit generation barriers. No cross-host latency is inferred.

## Deployment and cleanup

Ubuntu Docker used six containers on one host. The native SPHERE runs placed both clients and the Rust destination gateway on one VM, with the Go ingress gateway, Connector and origin on the other. In the SPHERE termination run the initial cleanup probe encountered unrelated process entries. The separate recovery receipt records the follow-up check of worker names and both run directories.

For the cross-host runs, Ubuntu hosted the clients and Go gateway. **Windows relayed two independent QUIC sessions over temporary SSH channels** to the Rust gateway on SPHERE. The Connector and origin ran on the second VM. Direct UDP preflight between sites timed out. The six results exclude that path. Each relay receipt records datagrams in both directions, four socket release checks, process exits and removal of the three temporary directories. A [separate post-check](cross-post.json) confirmed cleanup after both runs.

## Evidence and scope

[Evidence index and SHA-256 digests](index.json) · [Local full-path reproduction and test overlay](../../stage11-selective-ingress.md#fresh-reproduction) · [Tested source](https://github.com/petritbahtiri123/name-based-secure-routing/tree/21d809f006452884f1b3f2833d19e5725bb72f8c)

The test builds used the development Rust overlay and deployment-specific placement changes. The reports identify the binaries and controller inputs. Commands retain the controller filename and mode with workstation directories removed. The index distinguishes original and published report hashes. Remote controllers and private host configuration are outside this public evidence set. The linked local runner reproduces the policy comparison in Docker.

These engineering results cover a synthetic origin and test authority. They establish neither a customer pilot nor production readiness, general credential invalidation, direct intersite UDP connectivity or capacity.
