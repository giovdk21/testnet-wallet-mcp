package encoding

import "testing"

// mustHex decodes s or fails the test.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := HexDecode(s)
	if err != nil {
		t.Fatalf("mustHex(%q): %v", s, err)
	}
	return b
}

// mustPrivHex decodes a 32-byte private key hex string into a [32]byte.
func mustPrivHex(t *testing.T, s string) [32]byte {
	t.Helper()
	b := mustHex(t, s)
	if len(b) != 32 {
		t.Fatalf("mustPrivHex(%q): got %d bytes, want 32", s, len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}
