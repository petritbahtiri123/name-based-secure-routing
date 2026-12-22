//go:build roadmap_fixture && (windows || linux)

package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/authority"
)

var desktopSourceKeyNames = [...]string{"anchor.key", "route.key", "acp.key", "enrollment.key", "tls.key"}

// Reopen requires separately retained, trusted public commissioning material.
// The caller owns the prior endpoint and the corresponding client proof key.
func OpenDesktopLab(runtimeDir string, commissioning DesktopLabCommissioning) (*DesktopLabServer, error) {
	host, port, err := net.SplitHostPort(commissioning.Endpoint)
	n, numErr := strconv.Atoi(port)
	if err != nil || numErr != nil || host != "127.0.0.1" || n < 1 || n > 65535 {
		return nil, authority.ErrInvalidAuthority
	}
	return startDesktopLab(runtimeDir, commissioning.Route.Key.ProofThumbprint, &commissioning, true)
}

func prepareProtectedDesktopSourceMaterial(dir string, route authority.AcquireRequest, restore *DesktopLabCommissioning) (result *desktopSourceMaterial, resultErr error) {
	root := filepath.Join(dir, "desktop-source")
	keyDir := filepath.Join(root, "keys")
	commission := DesktopLabCommissioning{Route: route}
	if restore == nil {
		if err := authority.CreateLocalOperatorDirectory(root); err != nil {
			return nil, err
		}
		if err := authority.CreateLocalOperatorDirectory(keyDir); err != nil {
			return nil, err
		}
		for i, name := range desktopSourceKeyNames {
			pub, err := authority.NewDesktopLabProtectedKey(filepath.Join(keyDir, name))
			if err != nil {
				return nil, err
			}
			commission.Pins[i] = pub
		}
	} else {
		commission = *restore
	}
	m := &desktopSourceMaterial{commissioning: &commission}
	success := false
	defer func() {
		if !success {
			m.clear()
		}
	}()
	keys := [...]*ed25519.PrivateKey{&m.anchor, &m.route, &m.acp, &m.enrollment, &m.tlsKey}
	for i, name := range desktopSourceKeyNames {
		key, err := authority.OpenDesktopLabProtectedKey(filepath.Join(keyDir, name), commission.Pins[i])
		if err != nil {
			return nil, err
		}
		*keys[i] = key
	}
	if restore == nil {
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		if err != nil {
			return nil, err
		}
		now := time.Now()
		template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "nbsr-demo-acp"}, DNSNames: []string{"nbsr-demo-acp"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		commission.Certificate, err = x509.CreateCertificate(rand.Reader, template, template, m.tlsKey.Public(), m.tlsKey)
		if err != nil {
			return nil, err
		}
	}
	cert, err := x509.ParseCertificate(commission.Certificate)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, commission.Pins[4][:]) {
		return nil, authority.ErrBindingMismatch
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: "nbsr-demo-acp"}); err != nil {
		return nil, err
	}
	m.certificate = tls.Certificate{Certificate: [][]byte{append([]byte(nil), commission.Certificate...)}, PrivateKey: m.tlsKey, Leaf: cert}
	m.roots = roots
	success = true
	return m, nil
}

func prepareProtectedDesktopSourceOperator(dir string, route authority.AcquireRequest, registry *desktopRegistry, policy *desktopRouteIssuer, m *desktopSourceMaterial, reopen bool) (*authority.DesktopLabOperator, error) {
	root := filepath.Join(dir, "desktop-source")
	action := authority.ProvisionDesktopLabPolicy
	if reopen {
		action = authority.OpenDesktopLabPolicy
	}
	return action(context.Background(), filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, m.commissioning.Pins[0], m.anchor, DesktopLabNow, registry, policy)
}
