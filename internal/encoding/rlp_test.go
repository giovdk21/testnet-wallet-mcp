package encoding

import (
	"bytes"
	"math/big"
	"testing"
)

// RLP encoding examples published in the Ethereum documentation.
// Source: https://ethereum.org/en/developers/docs/data-structures-and-encoding/rlp/
func TestRLPEncodeVectors(t *testing.T) {
	const lorem = "Lorem ipsum dolor sit amet, consectetur adipisicing elit"
	cases := []struct {
		name    string
		in      any
		wantHex string
	}{
		{"string dog", "dog", "83646f67"},
		{"list cat,dog", []any{"cat", "dog"}, "c88363617483646f67"},
		{"empty string", "", "80"},
		{"empty list", []any{}, "c0"},
		{"int 0", uint64(0), "80"},
		{"byte 0x00", []byte{0x00}, "00"},
		{"byte 0x0f", []byte{0x0f}, "0f"},
		{"int 1024", uint64(1024), "820400"},
		{"big.Int 1024", big.NewInt(1024), "820400"},
		{"big.Int 0", big.NewInt(0), "80"},
		{"nested list (three)", []any{[]any{}, []any{[]any{}}, []any{[]any{}, []any{[]any{}}}}, "c7c0c1c0c3c0c1c0"},
		{"long string (56 bytes)", lorem, "b838" + HexEncode([]byte(lorem))},
	}
	for _, tc := range cases {
		got, err := RLPEncode(tc.in)
		if err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
			continue
		}
		if HexEncode(got) != tc.wantHex {
			t.Errorf("%s: got %s, want %s", tc.name, HexEncode(got), tc.wantHex)
		}
	}
}

// TestRLPEncodeLongString checks the >55-byte string rule: a 1024-byte
// string encodes as 0xb9 0x04 0x00 followed by the string.
// Source: https://ethereum.org/en/developers/docs/data-structures-and-encoding/rlp/
func TestRLPEncodeLongString(t *testing.T) {
	in := bytes.Repeat([]byte{'x'}, 1024)
	got, err := RLPEncode(in)
	if err != nil {
		t.Fatalf("RLPEncode: %v", err)
	}
	want := append([]byte{0xb9, 0x04, 0x00}, in...)
	if !bytes.Equal(got, want) {
		t.Errorf("got %x..., want %x...", got[:8], want[:8])
	}
}

// TestRLPEncodeLongList checks the >55-byte list payload rule: 56 empty
// strings produce a 56-byte payload, prefixed with 0xf8 0x38.
func TestRLPEncodeLongList(t *testing.T) {
	items := make([]any, 56)
	for i := range items {
		items[i] = ""
	}
	got, err := RLPEncode(items)
	if err != nil {
		t.Fatalf("RLPEncode: %v", err)
	}
	want := append([]byte{0xf8, 0x38}, bytes.Repeat([]byte{0x80}, 56)...)
	if !bytes.Equal(got, want) {
		t.Errorf("got %x, want %x", got, want)
	}
}

// TestRLPEncodeUint64Boundaries checks integer encoding edge cases:
// minimal big-endian byte strings, single bytes < 0x80 encoding as
// themselves, and zero encoding as the empty string.
func TestRLPEncodeUint64Boundaries(t *testing.T) {
	cases := []struct {
		in      uint64
		wantHex string
	}{
		{0, "80"},
		{1, "01"},
		{0x0f, "0f"},
		{0x7f, "7f"},
		{0x80, "8180"},
		{1024, "820400"},
		{0x0102030405060708, "880102030405060708"},
	}
	for _, tc := range cases {
		got, err := RLPEncode(tc.in)
		if err != nil {
			t.Errorf("RLPEncode(%d): %v", tc.in, err)
			continue
		}
		if HexEncode(got) != tc.wantHex {
			t.Errorf("RLPEncode(%d): got %s, want %s", tc.in, HexEncode(got), tc.wantHex)
		}
	}
}

func TestRLPEncodeErrors(t *testing.T) {
	if _, err := RLPEncode(big.NewInt(-1)); err == nil {
		t.Errorf("negative *big.Int: expected error, got nil")
	}
	var nilBig *big.Int
	if _, err := RLPEncode(nilBig); err == nil {
		t.Errorf("nil *big.Int: expected error, got nil")
	}
	for _, v := range []any{nil, 42, 4.2, true} {
		if _, err := RLPEncode(v); err == nil {
			t.Errorf("RLPEncode(%T): expected error, got nil", v)
		}
	}
	// An unsupported type nested in a list propagates the error.
	if _, err := RLPEncode([]any{"dog", 42}); err == nil {
		t.Errorf("nested unsupported type: expected error, got nil")
	}
}
