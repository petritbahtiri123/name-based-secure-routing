# Split-host operator and browser lab

This fixture is for an isolated, authorized private lab only. It is not an installed NBSR authority, a public access endpoint, or a packaged client. Start with the loopback rehearsal in the [single-instance README](../../deploy/single-instance/README.md). Run the split fixture only if you already have a private routed UDP path between the hosts, with the Ubuntu UDP test port scoped to the Windows test host. Do not alter production DNS or open a public port. Administrative transport uses a separate pinned SSH connection; application traffic uses direct QUIC.

## Prepare

- Use a disposable Windows lab folder and an owned mode-0700 Ubuntu directory created with `umask 077; mktemp -d /tmp/nbsr-split-lab.XXXXXXXX`. Copy this script to both directories as `split_pair_shell.py`. Copy only a small, non-sensitive HTML fixture to the Ubuntu directory as `lab-index.html` (no real site access needed). Only the root page is served; the browser stub blocks scripts, remote subresources and forms.
- From `interop/nbsr-go-peer`, build the test worker for each host: `go test -c -mod=readonly -tags=connector_development,stage6_quic,stage11_quic,roadmap_join,roadmap_fixture,nbsr_live_enrollment_lab -o <output> ./wirepeer`. The Windows executable is `client.exe`; the Ubuntu binary is `worker`. When cross-compiling set GOOS/GOARCH for the Ubuntu test host and `CGO_ENABLED=0`.
- Set `NBSR_LAB_LISTEN` (the Ubuntu private bind address and port) and `NBSR_LAB_DIAL` (the private address and matching UDP port reachable from Windows) on **both** consoles. Only private IPv4 addresses, distinct addresses and matching nonprivileged ports are accepted by the worker. Do not include private topology or credentials in evidence.
- In the Ubuntu directory, run `python3 -B split_pair_shell.py admin`. From the Windows directory run `python -B .\split_pair_shell.py client <ubuntu-directory> ssh <strict-host-key-verified-options-and-target>`. The SSH user must own the private Ubuntu lab directory. The local Unix control socket is not a network service.

## Rehearse

1. Open the printed `before` browser URL. Expect 403 and zero origin receipts.
2. Type `pair` in Windows, then `approve C <code>` in Ubuntu. Use a trusted out-of-band channel to pass the lab code; it expires after two minutes and must not be shared in reports. Approval is not authorization.
3. In Ubuntu type `grant C service.example`, then open the Windows `allowed` URL. Expect 200 and an exact digest match to the test HTML.
4. Type `revoke C` in Ubuntu. Open the separate `revoked` URL while the grant would still be valid. Expect 403 and no new receipt. The displayed page may stay on screen; the proof concerns a fresh request.
5. Exit Windows, then Ubuntu. Compare the Windows `private-index-proof-*.json` and Ubuntu `manual-shell-proof.json` by request ID. The successful ID should appear once at the origin between grant and revoke on Ubuntu's clock. The other IDs must be absent. Check the owned control socket and listeners closed. Do not infer cross-host latency from wall clocks.

The loopback HTTP endpoint is only a browser test stub. This does not support navigation, login, an installed/runnable client package, or an outside operator's deployment. Review the redacted reports before sharing them.
