package encoding

import (
	"fmt"
	"math/big"
)

// RLPEncode encodes v using Ethereum's Recursive Length Prefix (RLP)
// encoding. Supported types: []byte, string, uint64, *big.Int, and []any
// (recursive lists). Integers encode as minimal big-endian byte strings;
// zero encodes as the empty string.
func RLPEncode(v any) ([]byte, error) {
	switch t := v.(type) {
	case []byte:
		return encodeRLPBytes(t), nil
	case string:
		return encodeRLPBytes([]byte(t)), nil
	case uint64:
		if t == 0 {
			return encodeRLPBytes(nil), nil
		}
		var buf [8]byte
		n := t
		i := len(buf)
		for n > 0 {
			i--
			buf[i] = byte(n)
			n >>= 8
		}
		return encodeRLPBytes(buf[i:]), nil
	case *big.Int:
		if t == nil {
			return nil, fmt.Errorf("encoding: cannot RLP-encode a nil *big.Int")
		}
		if t.Sign() < 0 {
			return nil, fmt.Errorf("encoding: cannot RLP-encode negative integer %s", t)
		}
		return encodeRLPBytes(t.Bytes()), nil
	case []any:
		var payload []byte
		for _, item := range t {
			enc, err := RLPEncode(item)
			if err != nil {
				return nil, err
			}
			payload = append(payload, enc...)
		}
		return encodeRLPList(payload), nil
	default:
		return nil, fmt.Errorf("encoding: unsupported RLP type %T", v)
	}
}

// encodeRLPBytes encodes a byte string: a single byte in [0x00, 0x7f]
// encodes as itself; anything else gets a length prefix.
func encodeRLPBytes(b []byte) []byte {
	if len(b) == 1 && b[0] < 0x80 {
		return b
	}
	return append(encodeRLPLength(len(b), 0x80), b...)
}

// encodeRLPList encodes an already-encoded concatenation of list items.
func encodeRLPList(payload []byte) []byte {
	return append(encodeRLPLength(len(payload), 0xc0), payload...)
}

// encodeRLPLength returns the RLP length prefix for a payload of l bytes
// with the given offset (0x80 for strings, 0xc0 for lists).
func encodeRLPLength(l int, offset byte) []byte {
	if l < 56 {
		return []byte{offset + byte(l)}
	}
	var buf [8]byte
	n := uint64(l)
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte(n)
		n >>= 8
	}
	bl := buf[i:]
	out := make([]byte, 0, 1+len(bl))
	out = append(out, offset+55+byte(len(bl)))
	out = append(out, bl...)
	return out
}
