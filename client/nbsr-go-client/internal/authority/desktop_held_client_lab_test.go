//go:build (linux || windows) && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"encoding/json"
	"testing"
)

func TestHeldClientPrivateFrames(t *testing.T) {
	body := heldClientProvision{SourceOperator: "source.operator", Profile: "test"}
	b, _ := json.Marshal(body)
	f := heldClientFrame{Seq: 1, Op: "provision", Body: b}
	wire, _ := json.Marshal(f)
	check := func(raw []byte) error {
		_, e := readHeldClientFrame(bufio.NewReaderSize(bytes.NewReader(append(raw, '\n')), heldClientMaxFrame), 1)
		return e
	}
	if e := check(wire); e != nil {
		t.Fatal(e)
	}
	for _, raw := range [][]byte{
		[]byte(`{"Seq":1,"Op":"provision","Op":"check","Body":{}}`),
		[]byte(`{"Seq":2,"Op":"provision","Body":{}}`),
		[]byte(`{"Seq":1,"Op":"operator","Body":{}}`),
		[]byte(`{"Seq":1,"Op":"check","Body":{},"grant":true}`),
	} {
		if check(raw) == nil {
			t.Fatal("unsupported/replayed command accepted")
		}
	}
}
