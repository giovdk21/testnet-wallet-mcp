package encoding

import (
	"bytes"
	"testing"
)

func TestHexRoundTrip(t *testing.T) {
	cases := [][]byte{
		{},
		{0x00},
		{0x00, 0x00, 0x01},
		{0xde, 0xad, 0xbe, 0xef},
		bytes.Repeat([]byte{0xff}, 32),
	}
	for _, c := range cases {
		enc := HexEncode(c)
		for _, prefixed := range []string{enc, "0x" + enc, "0X" + enc} {
			dec, err := HexDecode(prefixed)
			if err != nil {
				t.Fatalf("HexDecode(%q): %v", prefixed, err)
			}
			if !bytes.Equal(dec, c) {
				t.Errorf("round trip %x via %q: got %x", c, prefixed, dec)
			}
		}
	}
}

func TestHexEncodeLowercase(t *testing.T) {
	if got := HexEncode([]byte{0xde, 0xad, 0xbe, 0xef}); got != "deadbeef" {
		t.Errorf("HexEncode: got %q, want %q", got, "deadbeef")
	}
}

func TestHexDecodeUppercase(t *testing.T) {
	b, err := HexDecode("DEADBEEF")
	if err != nil {
		t.Fatalf("HexDecode: %v", err)
	}
	if !bytes.Equal(b, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Errorf("HexDecode: got %x", b)
	}
}

func TestHexDecodeErrors(t *testing.T) {
	for _, s := range []string{
		"abc",   // odd length
		"0xabc", // odd length after prefix
		"zz",    // invalid hex
		"0xgg",  // invalid hex after prefix
		"0x1 2", // space
	} {
		if _, err := HexDecode(s); err == nil {
			t.Errorf("HexDecode(%q): expected error, got nil", s)
		}
	}
	if _, err := HexDecode("deadbeef"); err != nil {
		t.Errorf("HexDecode(deadbeef): unexpected error %v", err)
	}
}
