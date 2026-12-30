package encoding

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// HexEncode returns the lowercase hex encoding of b.
func HexEncode(b []byte) string {
	return hex.EncodeToString(b)
}

// HexDecode decodes a hex string. An optional "0x"/"0X" prefix is allowed;
// the remaining digits must be even in length and valid hex.
func HexDecode(s string) ([]byte, error) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("encoding: odd-length hex string %q", s)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("encoding: invalid hex %q: %w", s, err)
	}
	return b, nil
}
