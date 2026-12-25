//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type authorityV3PendingPublicInput struct {
	SourceDir, GatewayDir        string
	Profile                      wirepeer.RoadmapAuthorityV3Profile
	Owner, SourcePin, GatewayPin [32]byte
	Terminal                     wirepeer.RoadmapAuthorityV3Terminal
}

func exerciseAuthorityV3PendingPublicReader(ctx context.Context, input authorityV3PendingPublicInput) error {
	raw, e := json.Marshal(input)
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAuthorityV3PendingSourcePublicReader$")
	cmd.Env = append(os.Environ(), "NBSR_V3_SOURCE_PUBLIC_READER=1")
	cmd.Stdin = bytes.NewReader(raw)
	output, e := cmd.CombinedOutput()
	if e != nil {
		return fmt.Errorf("independent public expectation reader: %w: %s", e, output)
	}
	if !bytes.Contains(output, []byte("public expectation verified")) {
		return ErrBindingMismatch
	}
	return nil
}

func TestAuthorityV3PendingSourcePublicReader(t *testing.T) {
	if os.Getenv("NBSR_V3_SOURCE_PUBLIC_READER") != "1" {
		t.Skip("only invoked by actual joined proof")
	}
	var in authorityV3PendingPublicInput
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 32<<10))
	if e != nil || len(raw) == 0 || json.Unmarshal(raw, &in) != nil {
		t.Fatal("invalid public reader input")
	}
	rec, e := readSourceAuthorityV3Expectation(in.SourceDir, in.Profile, in.Owner, in.SourcePin)
	if e != nil {
		t.Fatal(e)
	}
	if e = wirepeer.VerifyRoadmapAuthorityV3PendingTerminal(in.GatewayDir, in.Profile, in.GatewayPin, in.Terminal, rec.Body.Applied); e != nil {
		t.Fatal(e)
	}
	fmt.Println("public expectation verified")
}
