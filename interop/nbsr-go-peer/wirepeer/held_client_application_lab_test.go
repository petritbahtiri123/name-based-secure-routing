//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"
)

func TestHeldApplicationGatewayPins(t *testing.T) {
	cert, e := fixtureLeafUntil("edge-b", x509.ExtKeyUsageServerAuth, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	_, proof, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	scope := RoadmapCommissionedRouteScope{SourceOperator: "source.operator", SourceEdge: "edge-a", DestinationOperator: "target.operator", DestinationEdge: "edge-b", Service: "service.internal", IssuerKID: "nbsr-roadmap-test-route", Port: 443}
	cfg := HeldLabApplicationConfig{Endpoint: "127.0.0.1:44333", TLS: cert.Certificate[0], TLSHash: sha256.Sum256(cert.Certificate[0]), Route: scope}
	p, e := NewHeldLabApplication(cfg, proof)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	leaf, e := x509.ParseCertificate(p.Leaf())
	if e != nil || leaf.VerifyHostname(scope.SourceEdge) != nil {
		t.Fatal("invalid independently created leaf", e)
	}
	for _, bad := range []HeldLabApplicationConfig{
		{Endpoint: "192.0.2.1:44333", TLS: cfg.TLS, TLSHash: cfg.TLSHash, Route: scope},
		{Endpoint: cfg.Endpoint, TLS: cfg.TLS, TLSHash: [32]byte{1}, Route: scope},
		{Endpoint: cfg.Endpoint, TLS: cfg.TLS, TLSHash: cfg.TLSHash, Route: RoadmapCommissionedRouteScope{}},
	} {
		if p, e := NewHeldLabApplication(bad, proof); e == nil {
			p.Close()
			t.Fatal("unverified configuration accepted")
		}
	}
}
