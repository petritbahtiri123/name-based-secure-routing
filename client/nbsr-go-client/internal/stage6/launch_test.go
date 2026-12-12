package stage6

import "testing"

func TestExplicitSelection(t *testing.T) {
	for _, scope := range []string{"vm", "local"} {
		for _, role := range []string{"client", "operator"} {
			args := []string{"--profile", "development", "--scope", scope}
			if role == "client" {
				if allowed(role, args, scope, scope) {
					t.Fatal("implicit enrollment")
				}
				args = append(args, "--enroll-initial")
			}
			if !allowed(role, args, scope, scope) || allowed(role, args, scope, "") || allowed(role, args, "", "") || allowed(role, append(args, "--enroll-initial"), scope, scope) || allowed("unknown", args, scope, scope) {
				t.Fatal(role, scope)
			}
			for _, mode := range []string{"pilot", "production", ""} {
				args[1] = mode
				if allowed(role, args, scope, scope) {
					t.Fatal(mode)
				}
			}
		}
	}
}
