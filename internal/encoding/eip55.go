package encoding

import (
	"fmt"
	"strings"
)

// EIP55Checksum returns the EIP-55 mixed-case checksum encoding of an
// Ethereum address. The input is 40 hex characters in any case, optionally
// prefixed with "0x"/"0X"; the output is "0x"-prefixed with each hex letter
// uppercased iff the corresponding nibble of the keccak256 hash of the
// lowercase hex address is >= 8.
func EIP55Checksum(addr string) (string, error) {
	hexPart := addr
	if strings.HasPrefix(hexPart, "0x") || strings.HasPrefix(hexPart, "0X") {
		hexPart = hexPart[2:]
	}
	if len(hexPart) != 40 {
		return "", fmt.Errorf("encoding: EIP-55 address must have 40 hex characters, got %d", len(hexPart))
	}
	lower := strings.ToLower(hexPart)
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", fmt.Errorf("encoding: invalid hex character %q in address", c)
		}
	}
	hash := HexEncode(Keccak256([]byte(lower)))
	var sb strings.Builder
	sb.WriteString("0x")
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if c >= '0' && c <= '9' {
			sb.WriteByte(c)
			continue
		}
		if hash[i] >= '8' {
			sb.WriteByte(c - 'a' + 'A')
		} else {
			sb.WriteByte(c)
		}
	}
	return sb.String(), nil
}
