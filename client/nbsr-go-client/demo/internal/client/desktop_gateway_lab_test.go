//go:build roadmap_fixture

package client

import (
	"context"
	"fmt"
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"os"
	"testing"
	"time"
)

func TestDesktopControlSignedGatewayApplicationReceipt(t *testing.T) {
	binary := os.Getenv("NBSR_DESKTOP_TEST_GATEWAY")
	if binary == "" {
		t.Skip("explicit signed lab gateway build required")
	}
	testfixture.UseAliasedTemp(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	s, err := NewDesktopControlSession(testfixture.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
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
	if _, err = s.Operator([]string{"grant", "C", "nbsr-demo-service-a-v1"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(ctx); err != nil || got != "grant_verified" {
		t.Fatal(got, err)
	}
	receipt, err := s.ProveSignedApplication(ctx, binary)
	if err != nil || receipt.HTTPStatus != 200 || receipt.OriginHits != 1 || !receipt.CleanupConfirmed {
		t.Fatal("real signed gateway proof", receipt, err)
	}
	t.Log(fmt.Sprintf("verified origin HTTP %d, exact hits %d, SHA256=%s, cleanup=%t", receipt.HTTPStatus, receipt.OriginHits, receipt.BodySHA256, receipt.CleanupConfirmed))
	if _, err = s.ProveSignedApplication(ctx, binary); err == nil {
		t.Fatal("one-shot application unexpectedly replayed")
	}
}
