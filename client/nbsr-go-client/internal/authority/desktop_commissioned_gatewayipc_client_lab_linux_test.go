//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestCommissionedGatewayIPCClient(t *testing.T) {
	for _, kind := range []string{"valid", "rejected", "wrong-seq", "wrong-profile", "wrong-shape", "oversize", "duplicate-field", "deadline", "eof"} {
		t.Run(kind, func(t *testing.T) {
			fromSource, sourceOut, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			sourceIn, toSource, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer sourceIn.Close()
			defer sourceOut.Close()
			c, err := newCommissionedGatewayIPC(fromSource, toSource)
			if err != nil {
				t.Fatal(err)
			}
			defer c.close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer sourceOut.Close()
				scanner := bufio.NewScanner(sourceIn)
				if !scanner.Scan() {
					return
				}
				var q commissionedGatewayCommand
				if json.Unmarshal(scanner.Bytes(), &q) != nil || q.Seq != 1 || q.Op != "deadline" || q.ProfileName != wirepeer.RoadmapAuthorityV3CommissionedProfileName {
					return
				}
				r := commissionedGatewayReply{ProfileName: q.ProfileName, Seq: q.Seq, Op: "deadline", Deadline: 123}
				switch kind {
				case "rejected":
					r.Op, r.Deadline = "rejected", 0
				case "wrong-seq":
					r.Seq++
				case "wrong-profile":
					r.ProfileName = "legacy"
				case "wrong-shape":
					r.Roster = &wirepeer.RoadmapAuthorityV3Commission{}
				case "oversize":
					_, _ = sourceOut.Write([]byte(strings.Repeat("x", commissionedGatewayMaxLine+1) + "\n"))
					return
				case "duplicate-field":
					raw, _ := json.Marshal(r)
					_, _ = sourceOut.Write(append([]byte("{\"Seq\":1,"), append(raw[1:], '\n')...))
					return
				case "deadline":
					scanner.Scan()
					return
				case "eof":
					return
				}
				_ = json.NewEncoder(sourceOut).Encode(r)
				if kind == "valid" || kind == "rejected" {
					if !scanner.Scan() || json.Unmarshal(scanner.Bytes(), &q) != nil || q.Seq != 2 {
						return
					}
					_ = json.NewEncoder(sourceOut).Encode(commissionedGatewayReply{ProfileName: q.ProfileName, Seq: q.Seq, Op: "deadline", Deadline: 456})
				}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			r, err := c.call(ctx, commissionedGatewayCommand{Op: "deadline", Owner: [32]byte{1}})
			if kind == "valid" {
				if err != nil || r.Deadline != 123 {
					t.Fatal(r, err)
				}
			} else if err == nil {
				t.Fatal("invalid reply accepted")
			}
			ctx2, cancel2 := context.WithTimeout(t.Context(), time.Second)
			defer cancel2()
			r, err = c.call(ctx2, commissionedGatewayCommand{Op: "deadline", Owner: [32]byte{1}})
			if kind == "valid" || kind == "rejected" {
				if err != nil || r.Deadline != 456 {
					t.Fatal("valid next call", r, err)
				}
			} else if err == nil {
				t.Fatal("broken pipe reused")
			}
			c.close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("peer stuck")
			}
		})
	}
}
