//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"encoding/json"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"testing"
)

func TestCommissionedPairFrames(t *testing.T) {
	profile := wirepeer.RoadmapAuthorityV3CommissionedProfileName
	good := commissionedPairFrame{Profile: profile, Seq: 1, Op: "provision", Body: json.RawMessage("{}")}
	raw, _ := json.Marshal(good)
	for _, tc := range []struct {
		name string
		line []byte
		seq  uint64
		ok   bool
	}{
		{"canonical", raw, 1, true},
		{"replayed", raw, 2, false},
		{"duplicate", bytes.Replace(raw, []byte(`"Seq":1`), []byte(`"Seq":1,"Seq":1`), 1), 1, false},
		{"wrong profile", bytes.Replace(raw, []byte(profile), []byte("legacy"), 1), 1, false},
		{"unknown command", bytes.Replace(raw, []byte("provision"), []byte("execute"), 1), 1, false},
		{"oversize", bytes.Repeat([]byte("x"), commissionedSourceBootstrapMax+1), 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := bufio.NewReaderSize(bytes.NewReader(append(bytes.Clone(tc.line), '\n')), commissionedSourceBootstrapMax)
			_, e := readCommissionedPairFrame(reader, tc.seq)
			if (e == nil) != tc.ok {
				t.Fatalf("unexpected frame result: %v", e)
			}
		})
	}
}
