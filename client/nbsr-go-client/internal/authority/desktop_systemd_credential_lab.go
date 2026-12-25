//go:build roadmap_fixture

package authority

import "bytes"

const desktopSystemdCredentialMaxBytes = 16 << 10

// Only fixed, distinct lab purposes may enter the OS credential interface.
func desktopSystemdCredentialArgs(purpose string, encrypt bool, raw []byte) ([]string, error) {
	switch purpose {
	case "nbsr-desktop-enrollment-integrity-v1", "nbsr-desktop-device-seed-v1", "nbsr-desktop-transport-proof-v1", "nbsr-desktop-anchor-v1", "nbsr-desktop-route-v1", "nbsr-desktop-acp-v1", "nbsr-desktop-enrollment-v1", "nbsr-desktop-tls-v1", "nbsr-desktop-gateway-receipt-v1", "nbsr-desktop-retention-anchor-v1", "nbsr-desktop-retention-clock-v1", "nbsr-desktop-precommission-admin-v1", "nbsr-desktop-precommission-auditor-v1":
	default:
		return nil, ErrInvalidAuthority
	}
	if len(raw) == 0 || len(raw) > desktopSystemdCredentialMaxBytes {
		return nil, ErrInvalidAuthority
	}
	args := []string{"--user", "--uid=self"}
	if encrypt {
		return append(args, "--with-key=host", "--name="+purpose, "encrypt", "-", "-"), nil
	}
	return append(args, "--name="+purpose, "decrypt", "-", "-"), nil
}

type desktopSystemdCredentialOutput struct{ buffer bytes.Buffer }

func (o *desktopSystemdCredentialOutput) Len() int      { return o.buffer.Len() }
func (o *desktopSystemdCredentialOutput) Bytes() []byte { return o.buffer.Bytes() }

func (o *desktopSystemdCredentialOutput) Write(p []byte) (int, error) {
	if len(p) > desktopSystemdCredentialMaxBytes-o.Len() {
		return 0, ErrInvalidAuthority
	}
	return o.buffer.Write(p)
}
