//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import "os"

func distinctHeldClientPipes(in, out *os.File) bool {
	a, e := in.Stat()
	if e != nil {
		return false
	}
	b, e := out.Stat()
	return e == nil && a.Mode()&os.ModeNamedPipe != 0 && b.Mode()&os.ModeNamedPipe != 0 && !os.SameFile(a, b)
}
