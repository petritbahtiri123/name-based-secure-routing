//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/netip"
	"os"
)

// The test controller passes public bootstrap material over private stdio.
// The two peers have distinct PID namespaces. Never infer identity from a PID.
const containerA = "10.203.17.2"

func OpenContainerIngress(ctx context.Context, now uint64, denied bool) (*FixtureIngress, error) {
	if _, ok := ctx.Deadline(); !ok || os.Getenv("NBSR_STAGE6_PAIR") != "vm" || now == 0 {
		return nil, errIngress
	}
	var h workloadHello
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&h); err != nil || h.PID <= 0 || len(h.Proof) != 32 {
		return nil, errIngress
	}
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	return serveWorkload(ctx, server, h, os.Stdout, netip.AddrPortFrom(netip.MustParseAddr(containerA), 0).String(), now, denied)
}
