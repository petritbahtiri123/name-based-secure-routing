//go:build (linux || windows) && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"testing"
)

func TestHeldClientAppControlFrames(t *testing.T) {
	for _, op := range []string{"app_open", "app_read", "app_deny", "app_fresh_deny", "app_additional"} {
		b := []byte(`{"Seq":1,"Op":"` + op + `","Body":{}}` + "\n")
		if _, e := readHeldClientFrame(bufio.NewReaderSize(bytes.NewReader(b), heldClientMaxFrame), 1); e != nil {
			t.Fatal("new app operation unavailable", op, e)
		}
	}
}
