package encoding

import (
	"bytes"
	"fmt"
	"math/big"
	"strings"
)

// bitcoinBase58Alphabet is the Bitcoin base58 alphabet (excludes 0, O, I, l).
const bitcoinBase58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58Radix = big.NewInt(58)

// Base58Encode encodes b using the Bitcoin base58 alphabet. Leading zero
// bytes encode as leading '1' characters.
func Base58Encode(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	n := new(big.Int).SetBytes(b)
	mod := new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, base58Radix, mod)
		out = append(out, bitcoinBase58Alphabet[mod.Int64()])
	}
	for i := 0; i < zeros; i++ {
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// Base58Decode decodes a Bitcoin-alphabet base58 string. Leading '1'
// characters decode as leading zero bytes.
func Base58Decode(s string) ([]byte, error) {
	n := new(big.Int)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(bitcoinBase58Alphabet, s[i])
		if idx < 0 {
			return nil, fmt.Errorf("encoding: invalid base58 character %q", s[i])
		}
		n.Mul(n, base58Radix)
		n.Add(n, big.NewInt(int64(idx)))
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	body := n.Bytes()
	out := make([]byte, zeros+len(body))
	copy(out[zeros:], body)
	return out, nil
}

// Base58CheckEncode encodes version||payload with a 4-byte Hash256 checksum
// appended (Bitcoin base58check).
func Base58CheckEncode(version byte, payload []byte) string {
	body := make([]byte, 0, 1+len(payload)+4)
	body = append(body, version)
	body = append(body, payload...)
	sum := Hash256(body)
	body = append(body, sum[:4]...)
	return Base58Encode(body)
}

// Base58CheckDecode decodes a base58check string, verifying the 4-byte
// Hash256 checksum. It returns the version byte and the payload.
func Base58CheckDecode(s string) (version byte, payload []byte, err error) {
	raw, err := Base58Decode(s)
	if err != nil {
		return 0, nil, err
	}
	if len(raw) < 5 {
		return 0, nil, fmt.Errorf("encoding: base58check input too short (%d bytes)", len(raw))
	}
	body, checksum := raw[:len(raw)-4], raw[len(raw)-4:]
	sum := Hash256(body)
	if !bytes.Equal(sum[:4], checksum) {
		return 0, nil, fmt.Errorf("encoding: base58check checksum mismatch")
	}
	return body[0], body[1:], nil
}
