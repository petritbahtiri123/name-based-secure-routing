//go:build windows && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"encoding/binary"
	"os"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Windows reports identical os.SameFile metadata for unrelated anonymous
// pipes. Require two explicit, single-instance, local-only named pipe clients,
// and independently compare the actual kernel pipe names instead.
func distinctHeldClientPipes(in, out *os.File) bool {
	a, ok := heldClientPipeName(in)
	b, ok2 := heldClientPipeName(out)
	return ok && ok2 && a != b
}

func heldClientPipeName(f *os.File) (string, bool) {
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		return "", false
	}
	h := windows.Handle(f.Fd())
	var flags, count uint32
	const localOnlyByteClientPipe = 8 // PIPE_REJECT_REMOTE_CLIENTS, byte type, client end
	if windows.GetNamedPipeInfo(h, &flags, nil, nil, &count) != nil || flags != localOnlyByteClientPipe || count != 1 {
		return "", false
	}
	var buf [256]byte
	if windows.GetFileInformationByHandleEx(h, windows.FileNameInfo, &buf[0], uint32(len(buf))) != nil {
		return "", false
	}
	n := int(binary.LittleEndian.Uint32(buf[:4]))
	if n <= 0 || n%2 != 0 || n > len(buf)-4 {
		return "", false
	}
	words := make([]uint16, n/2)
	for i := range words {
		words[i] = binary.LittleEndian.Uint16(buf[4+2*i:])
	}
	name := string(utf16.Decode(words))
	suffix, ok := strings.CutPrefix(name, "\\nbsr-held-client-")
	if !ok || len(suffix) != 32 {
		return "", false
	}
	for _, c := range suffix {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return "", false
		}
	}
	return name, true
}
