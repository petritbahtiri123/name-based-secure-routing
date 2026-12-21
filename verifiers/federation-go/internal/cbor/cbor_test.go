package cbor

import (
	"encoding/hex"
	"testing"
)

func TestCanonicalRoundTripAndRejections(t *testing.T) {
	good := []string{"00", "20", "4100", "6161", "8201f6", "a201020203", "a26000181800", "d28440a04040"}
	for _, h := range good {
		b, _ := hex.DecodeString(h)
		v, err := Decode(b)
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		out, err := Encode(v)
		if err != nil || hex.EncodeToString(out) != h {
			t.Fatalf("round trip %s: %x %v", h, out, err)
		}
	}
	bad := []string{"1800", "5f40ff", "a201020103", "a202030102", "f90000", "00ff"}
	for _, h := range bad {
		b, _ := hex.DecodeString(h)
		if _, err := Decode(b); err == nil {
			t.Fatalf("accepted %s", h)
		}
	}
}

func TestCanonicalUnsignedEncodingWidths(t *testing.T) {
	for _, n := range []uint64{23, 24, 255, 256, 65535, 65536, 1<<24 - 1, 1<<32 - 1, 1 << 32, 1<<56 - 1, ^uint64(0)} {
		v := Value{Kind: Uint, Uint: n}
		raw, err := Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(raw)
		if err != nil || got.Kind != Uint || got.Uint != n {
			t.Errorf("round trip %d: got %d, error %v", n, got.Uint, err)
		}
	}
	for _, h := range []string{"1900ff", "1a0000ffff", "1b00000000ffffffff"} {
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(raw); err == nil {
			t.Errorf("accepted over-wide encoding %s", h)
		}
	}
}
