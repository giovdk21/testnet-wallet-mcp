package encoding

import (
	"fmt"
	"strings"
)

// Bech32Variant selects the checksum variant: BIP-173 bech32 or BIP-350
// bech32m (same encoding, different final checksum constant).
type Bech32Variant int

const (
	VariantBech32  Bech32Variant = iota // BIP-173
	VariantBech32m                      // BIP-350
)

// Checksum constants xored into the final polymod value (BIP-173 / BIP-350).
const (
	bech32Const  uint32 = 1
	bech32mConst uint32 = 0x2bc830a3
)

// bech32Charset is the bech32 data alphabet (BIP-173).
const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32Generator holds the BCH generator polynomial coefficients.
var bech32Generator = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

// bech32Polymod computes the BCH checksum polymod over 5-bit values
// (BIP-173 reference implementation).
func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= bech32Generator[i]
			}
		}
	}
	return chk
}

// bech32ExpandHRP expands the human-readable part for checksum computation.
func bech32ExpandHRP(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// bech32VerifyChecksum returns the variant matching the checksum, if any.
func bech32VerifyChecksum(hrp string, data []byte) (Bech32Variant, bool) {
	sum := bech32Polymod(append(bech32ExpandHRP(hrp), data...))
	switch sum {
	case bech32Const:
		return VariantBech32, true
	case bech32mConst:
		return VariantBech32m, true
	}
	return 0, false
}

// bech32CreateChecksum returns the 6 checksum values for hrp+data.
func bech32CreateChecksum(hrp string, data []byte, v Bech32Variant) []byte {
	constVal := bech32Const
	if v == VariantBech32m {
		constVal = bech32mConst
	}
	values := append(bech32ExpandHRP(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ constVal
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		out[i] = byte((polymod >> uint(5*(5-i))) & 31)
	}
	return out
}

// Bech32Encode encodes data5 (a slice of 5-bit values) under the given HRP
// and checksum variant. The HRP must be 1-83 lowercase US-ASCII characters
// (33-126); the total string must not exceed 90 characters.
func Bech32Encode(hrp string, data5 []byte, v Bech32Variant) (string, error) {
	if v != VariantBech32 && v != VariantBech32m {
		return "", fmt.Errorf("encoding: unknown bech32 variant %d", int(v))
	}
	if len(hrp) < 1 || len(hrp) > 83 {
		return "", fmt.Errorf("encoding: invalid bech32 HRP length %d", len(hrp))
	}
	for i := 0; i < len(hrp); i++ {
		c := hrp[i]
		if c < 33 || c > 126 {
			return "", fmt.Errorf("encoding: bech32 HRP character %q out of range", c)
		}
		if c >= 'A' && c <= 'Z' {
			return "", fmt.Errorf("encoding: bech32 HRP must be lowercase")
		}
	}
	if len(hrp)+1+len(data5)+6 > 90 {
		return "", fmt.Errorf("encoding: bech32 string exceeds 90 characters")
	}
	for _, d := range data5 {
		if d >= 32 {
			return "", fmt.Errorf("encoding: invalid bech32 data value %d (must be < 32)", d)
		}
	}
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range data5 {
		sb.WriteByte(bech32Charset[d])
	}
	for _, c := range bech32CreateChecksum(hrp, data5, v) {
		sb.WriteByte(bech32Charset[c])
	}
	return sb.String(), nil
}

// Bech32Decode decodes a bech32/bech32m string, returning the HRP, the 5-bit
// data values (checksum stripped), and the checksum variant. The string must
// be entirely lowercase or entirely uppercase; mixed case is rejected.
func Bech32Decode(s string) (hrp string, data5 []byte, v Bech32Variant, err error) {
	if len(s) > 90 {
		return "", nil, 0, fmt.Errorf("encoding: bech32 string too long (%d characters)", len(s))
	}
	if s != strings.ToLower(s) && s != strings.ToUpper(s) {
		return "", nil, 0, fmt.Errorf("encoding: mixed-case bech32 string")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 33 || s[i] > 126 {
			return "", nil, 0, fmt.Errorf("encoding: bech32 character 0x%02x out of range", s[i])
		}
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return "", nil, 0, fmt.Errorf("encoding: invalid bech32 separator position")
	}
	hrp = s[:pos]
	data := make([]byte, 0, len(s)-pos-1)
	for i := pos + 1; i < len(s); i++ {
		idx := strings.IndexByte(bech32Charset, s[i])
		if idx < 0 {
			return "", nil, 0, fmt.Errorf("encoding: invalid bech32 data character %q", s[i])
		}
		data = append(data, byte(idx))
	}
	variant, ok := bech32VerifyChecksum(hrp, data)
	if !ok {
		return "", nil, 0, fmt.Errorf("encoding: invalid bech32 checksum")
	}
	return hrp, data[:len(data)-6], variant, nil
}

// ConvertBits regroups a byte slice from fromBits bits per value to toBits
// bits per value (BIP-173 convertbits). When pad is true, the final value is
// zero-padded; when false, leftover bits must be zero and fewer than
// fromBits, otherwise an error is returned.
func ConvertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	if fromBits == 0 || toBits == 0 || fromBits > 8 || toBits > 8 {
		return nil, fmt.Errorf("encoding: invalid convertbits widths %d->%d", fromBits, toBits)
	}
	acc := 0
	bits := uint(0)
	maxv := (1 << toBits) - 1
	maxAcc := (1 << (fromBits + toBits - 1)) - 1
	var out []byte
	for _, value := range data {
		if int(value)>>fromBits != 0 {
			return nil, fmt.Errorf("encoding: value %d does not fit in %d bits", value, fromBits)
		}
		acc = (acc<<fromBits | int(value)) & maxAcc
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || (acc<<(toBits-bits))&maxv != 0 {
		return nil, fmt.Errorf("encoding: non-zero or excessive padding in converted data")
	}
	return out, nil
}

// EncodeSegWitAddress encodes a native segwit address (BIP-173 as amended by
// BIP-350): witness version 0 uses bech32, versions 1-16 use bech32m. The
// program must be 2-40 bytes; version 0 programs must be 20 or 32 bytes
// (BIP-141).
func EncodeSegWitAddress(hrp string, version byte, program []byte) (string, error) {
	if version > 16 {
		return "", fmt.Errorf("encoding: invalid witness version %d", version)
	}
	if len(program) < 2 || len(program) > 40 {
		return "", fmt.Errorf("encoding: invalid witness program length %d", len(program))
	}
	variant := VariantBech32m
	if version == 0 {
		if len(program) != 20 && len(program) != 32 {
			return "", fmt.Errorf("encoding: invalid v0 witness program length %d (must be 20 or 32)", len(program))
		}
		variant = VariantBech32
	}
	data5, err := ConvertBits(program, 8, 5, true)
	if err != nil {
		return "", err
	}
	data5 = append([]byte{version}, data5...)
	return Bech32Encode(hrp, data5, variant)
}

// DecodeSegWitAddress decodes a native segwit address, returning the HRP,
// witness version, and witness program. Callers MUST check the returned HRP
// against the expected network (e.g. "tb" for testnet): the checksum alone
// does not pin the HRP. Version 0 requires the bech32 variant and a 20- or
// 32-byte program; versions 1-16 require bech32m (BIP-350).
func DecodeSegWitAddress(s string) (hrp string, version byte, program []byte, err error) {
	h, data5, variant, derr := Bech32Decode(s)
	if derr != nil {
		return "", 0, nil, derr
	}
	if len(data5) == 0 {
		return "", 0, nil, fmt.Errorf("encoding: empty segwit data section")
	}
	v := data5[0]
	if v > 16 {
		return "", 0, nil, fmt.Errorf("encoding: invalid witness version %d", v)
	}
	prog, cerr := ConvertBits(data5[1:], 5, 8, false)
	if cerr != nil {
		return "", 0, nil, fmt.Errorf("encoding: invalid witness program: %w", cerr)
	}
	if len(prog) < 2 || len(prog) > 40 {
		return "", 0, nil, fmt.Errorf("encoding: invalid witness program length %d", len(prog))
	}
	if v == 0 {
		if variant != VariantBech32 {
			return "", 0, nil, fmt.Errorf("encoding: witness v0 requires the bech32 variant")
		}
		if len(prog) != 20 && len(prog) != 32 {
			return "", 0, nil, fmt.Errorf("encoding: invalid v0 witness program length %d (must be 20 or 32)", len(prog))
		}
	} else if variant != VariantBech32m {
		return "", 0, nil, fmt.Errorf("encoding: witness v%d requires the bech32m variant", v)
	}
	return h, v, prog, nil
}
