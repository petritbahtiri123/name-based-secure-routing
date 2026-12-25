//go:build roadmap_fixture

package authority

import (
	"bytes"
	"io"
	"reflect"
	"testing"
)

func TestDesktopSystemdCredentialCommandContract(t *testing.T) {
	cases := []struct {
		encrypt  bool
		expected []string
	}{
		{true, []string{"--user", "--uid=self", "--with-key=host", "--name=nbsr-desktop-device-seed-v1", "encrypt", "-", "-"}},
		{false, []string{"--user", "--uid=self", "--name=nbsr-desktop-device-seed-v1", "decrypt", "-", "-"}},
	}
	for _, c := range cases {
		args, err := desktopSystemdCredentialArgs("nbsr-desktop-device-seed-v1", c.encrypt, []byte{1})
		if err != nil || !reflect.DeepEqual(args, c.expected) {
			t.Fatalf("unsafe credential args: %v, %v", args, err)
		}
	}
	receiptArgs, err := desktopSystemdCredentialArgs("nbsr-desktop-gateway-receipt-v1", true, []byte{1})
	if err != nil || !reflect.DeepEqual(receiptArgs, []string{"--user", "--uid=self", "--with-key=host", "--name=nbsr-desktop-gateway-receipt-v1", "encrypt", "-", "-"}) {
		t.Fatal("gateway receipt role not isolated")
	}
	for _, name := range []string{"", "--with-key=null", "../device", "nbsr-unknown", "nbsr-desktop-device-seed-v1\n"} {
		if _, err := desktopSystemdCredentialArgs(name, true, []byte{1}); err == nil {
			t.Fatal("accepted unknown purpose")
		}
	}
	for _, data := range [][]byte{nil, make([]byte, 16385)} {
		if _, err := desktopSystemdCredentialArgs("nbsr-desktop-device-seed-v1", true, data); err == nil {
			t.Fatal("accepted invalid input length")
		}
	}
}

func TestDesktopSystemdCredentialOutputBound(t *testing.T) {
	var out desktopSystemdCredentialOutput
	if n, err := out.Write(bytes.Repeat([]byte{1}, 16384)); err != nil || n != 16384 {
		t.Fatalf("valid output rejected: %d %v", n, err)
	}
	if _, err := out.Write([]byte{2}); err == nil || out.Len() != 16384 {
		t.Fatal("overflow accepted or mutated output")
	}
}

func TestDesktopSystemdCredentialCopyBound(t *testing.T) {
	var out desktopSystemdCredentialOutput
	input := io.LimitReader(bytes.NewReader(bytes.Repeat([]byte{1}, 16385)), 16385)
	if _, err := io.Copy(&out, input); err == nil || out.Len() > 16384 {
		t.Fatal("copy bypassed bounded output")
	}
}
