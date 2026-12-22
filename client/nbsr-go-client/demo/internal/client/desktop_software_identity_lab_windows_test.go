//go:build windows && roadmap_fixture

package client

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
)

func TestDesktopControlUsesProtectedWindowsIdentityAndDeniesLostState(t *testing.T) {
	ctx := t.Context()
	dir := testfixture.TempDir(t)
	s, err := NewDesktopControlSession(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	root := filepath.Join(dir, "desktop-device")
	if _, err = os.Stat(filepath.Join(root, "device-software.dpapi")); err != nil {
		t.Fatal("desktop used no protected key", err)
	}
	p, err := s.Pair(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Operator([]string{"approve", "C", p.Code, p.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(ctx); err != nil || got != "policy_denied" {
		t.Fatal(got, err)
	}
	state := filepath.Join(root, "enrollment-state.bin")
	if _, err = os.Stat(state); err != nil {
		t.Fatal("desktop did not retain enrollment", err)
	}
	if _, err = s.Operator([]string{"grant", "C", "nbsr-demo-service-a-v1"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(ctx); err != nil || got != "grant_verified" {
		t.Fatal(got, err)
	}
	// Only the owned test state's enrollment file is removed. The exact
	// previous grant may no longer be presented as a current verified check.
	if err = os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(ctx); err == nil || got != "unverified" {
		t.Fatal("deleted state retained grant", got, err)
	}
	if s.runtime.Ready() {
		t.Fatal("deleted state left runtime ready")
	}
}

func TestDesktopControlProofCustodyRejectsMissingKey(t *testing.T) {
	dir := testfixture.TempDir(t)
	s, err := NewDesktopControlSession(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	path := filepath.Join(dir, "desktop-proof", "transport-proof.key")
	if _, err = os.Stat(path); err != nil {
		t.Fatal("no protected proof key", err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Pair(t.Context()); err == nil {
		t.Fatal("missing proof key allowed a new pairing")
	}
}

func TestDesktopProofReopenAndRejectCorruptOrReplaced(t *testing.T) {
	dir := testfixture.TempDir(t)
	owner, check, err := newDesktopControlProof(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(owner.private)
	pin := owner.public
	reopened, err := openDesktopControlProof(dir, pin)
	if err != nil || reopened.KeyRef() != owner.KeyRef() {
		t.Fatal("proof identity changed", err)
	}
	clear(reopened.private)
	badPin := pin
	badPin[0] ^= 1
	if wrong, err := openDesktopControlProof(dir, badPin); err == nil {
		clear(wrong.private)
		t.Fatal("wrong pin accepted")
	}
	if replacement, _, err := newDesktopControlProof(dir); err == nil {
		clear(replacement.private)
		t.Fatal("duplicate proof provisioning")
	}
	path := filepath.Join(dir, "desktop-proof", "transport-proof.key")
	if err = os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = check(); err == nil {
		t.Fatal("damaged key accepted")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err = authority.NewLocalOperatorKey(path); err != nil {
		t.Fatal(err)
	}
	if err = check(); err == nil {
		t.Fatal("replacement key accepted")
	}
}
func TestDesktopControlProofLossAfterGrantFailsClosed(t *testing.T) {
	dir := testfixture.TempDir(t)
	s, err := NewDesktopControlSession(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := s.Pair(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Operator([]string{"approve", "C", p.Code, p.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(t.Context()); err != nil || got != "policy_denied" {
		t.Fatal(got, err)
	}
	if _, err = s.Operator([]string{"grant", "C", "nbsr-demo-service-a-v1"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(t.Context()); err != nil || got != "grant_verified" {
		t.Fatal(got, err)
	}
	keyPath := filepath.Join(dir, "desktop-proof", "transport-proof.key")
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(t.Context()); err == nil || got != "unverified" || s.runtime.Ready() {
		t.Fatal("proof loss retained readiness", got, err)
	}
	if _, err = s.ProveSignedApplication(t.Context(), "not-a-gateway"); !errors.Is(err, authority.ErrNotReady) {
		t.Fatal("proof loss allowed application attempt", err)
	}
}
