package authority

import (
	"encoding/json"
	"os"
	"testing"
)

func TestEnrollmentPurposeStandalone(t *testing.T) {
	got, err := EnrollmentResultSigningPurpose()
	if err != nil || got == 0 {
		t.Fatalf("standalone lookup: got %d, error %v", got, err)
	}
}

func TestEnrollmentPurposeMatchesRegistry(t *testing.T) {
	data, err := os.ReadFile("../../../../docs/protocol/registries/federation-v0.1-development.json")
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Registries struct {
			Purposes []struct {
				Name  string
				Value uint16
			} `json:"key_purposes"`
		} `json:"registries"`
	}
	if err := json.Unmarshal(data, &registry); err != nil {
		t.Fatal(err)
	}
	got, err := EnrollmentResultSigningPurpose()
	if err != nil {
		t.Fatal(err)
	}
	matches := 0
	for _, purpose := range registry.Registries.Purposes {
		if purpose.Name == "ENROLLMENT_RESULT_SIGNING" {
			matches++
			if got != purpose.Value {
				t.Fatalf("purpose=%d; registry=%d", got, purpose.Value)
			}
		}
	}
	if matches != 1 {
		t.Fatalf("expected one registry assignment; got %d", matches)
	}
}
