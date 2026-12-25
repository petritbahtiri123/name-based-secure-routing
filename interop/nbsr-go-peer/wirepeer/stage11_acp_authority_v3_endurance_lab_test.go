//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import "testing"

// Enumerate every reachable signed deadline with a late-wake allowance less
// than the renewal margin. This is a finite schedule proof, not elapsed time.
func TestAuthorityV3ElapsedScheduleBound(t *testing.T) {
	const hard, ttl, margin = 28800, 180, 35
	// Every accepted renewal may arrive at any integral second in its margin.
	// Deadline increments strictly, so this DAG can be processed in order.
	longest := make([]int, hard+1)
	longest[ttl] = 1
	for deadline := ttl; deadline < hard; deadline++ {
		if longest[deadline] == 0 {
			continue
		}
		for delay := 0; delay < margin; delay++ {
			at := deadline - margin + delay
			next := min(hard, at+ttl)
			if at >= deadline || next <= deadline || next-at > ttl || next > hard {
				t.Fatal("invalid schedule", at, next)
			}
			longest[next] = max(longest[next], longest[deadline]+1)
		}
	}
	if longest[hard] != 199 || uint64(longest[hard]) > authorityV3MaxGeneration {
		t.Fatalf("8h maximum generation = %d", longest[hard])
	}
	t.Logf("all reachable integer-second renewal schedules; max %d generations, exact hard cutoff, no short grant >180s", longest[hard])
}
