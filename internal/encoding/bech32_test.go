package encoding

import (
	"bytes"
	"strings"
	"testing"
)

// Bech32/bech32m checksum test vectors.
// Sources:
//   BIP-173: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0173.mediawiki
//   BIP-350: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0350.mediawiki

var bech32ValidVectors = []struct {
	s       string
	variant Bech32Variant
}{
	// BIP-173 valid bech32 strings.
	{"A12UEL5L", VariantBech32},
	{"a12uel5l", VariantBech32},
	{"an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs", VariantBech32},
	{"abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", VariantBech32},
	{"11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j", VariantBech32},
	{"split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", VariantBech32},
	{"?1ezyfcl", VariantBech32},
	// BIP-350 valid bech32m strings.
	{"A1LQFN3A", VariantBech32m},
	{"a1lqfn3a", VariantBech32m},
	{"an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6", VariantBech32m},
	{"abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx", VariantBech32m},
	{"11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8", VariantBech32m},
	{"split1checkupstagehandshakeupstreamerranterredcaperredlc445v", VariantBech32m},
	{"?1v759aa", VariantBech32m},
}

var bech32InvalidVectors = []string{
	// BIP-173 invalid bech32 strings (reasons in the BIP text).
	" 1nwldj5",    // HRP character out of range (0x20)
	"\x7f1axkwrx", // HRP character out of range (0x7f)
	"\x801eym55h", // HRP character out of range (0x80)
	"an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx", // overall max length exceeded
	"pzry9x0s0muk",  // no separator character
	"1pzry9x0s0muk", // empty HRP
	"x1b4n0q5v",     // invalid data character
	"li1dgmt3",      // too short checksum
	"de1lg7wt\xff",  // invalid character in checksum (0xff)
	"A1G7SGD8",      // checksum calculated with uppercase form of HRP
	"10a06t8",       // empty HRP
	"1qzzfhee",      // empty HRP
	// BIP-350 invalid bech32m strings.
	" 1xj0phk",    // HRP character out of range (0x20)
	"\x7f1g6xzxy", // HRP character out of range (0x7f)
	"\x801vctc34", // HRP character out of range (0x80)
	"an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4", // overall max length exceeded
	"qyrz8wqd2c9m",  // no separator character
	"1qyrz8wqd2c9m", // empty HRP
	"y1b0jsk6g",     // invalid data character
	"lt1igcx5c0",    // invalid data character
	"in1muywd",      // too short checksum
	"mm1crxm3i",     // invalid character in checksum
	"au1s5cgom",     // invalid character in checksum
	"M1VUXWEZ",      // checksum calculated with uppercase form of HRP
	"16plkw9",       // empty HRP
	"1p2gdwpf",      // empty HRP
	// Mixed case is always invalid.
	"A12uel5l",
}

func TestBech32DecodeValidVectors(t *testing.T) {
	for _, tc := range bech32ValidVectors {
		hrp, data5, variant, err := Bech32Decode(tc.s)
		if err != nil {
			t.Errorf("Bech32Decode(%q): %v", tc.s, err)
			continue
		}
		if variant != tc.variant {
			t.Errorf("Bech32Decode(%q): variant %d, want %d", tc.s, variant, tc.variant)
		}
		// Re-encoding the decoded values must reproduce the string
		// (in lowercase canonical form).
		enc, err := Bech32Encode(hrp, data5, variant)
		if err != nil {
			t.Errorf("Bech32Encode(re-decode of %q): %v", tc.s, err)
			continue
		}
		if enc != strings.ToLower(tc.s) {
			t.Errorf("re-encode of %q: got %q, want %q", tc.s, enc, strings.ToLower(tc.s))
		}
	}
}

func TestBech32DecodeInvalidVectors(t *testing.T) {
	for _, s := range bech32InvalidVectors {
		if _, _, _, err := Bech32Decode(s); err == nil {
			t.Errorf("Bech32Decode(%q): expected error, got nil", s)
		}
	}
}

// TestBech32EncodeEmptyData documents that an empty data section is valid at
// the bech32 layer (it is only invalid as a segwit address — see
// TestDecodeSegWitAddressInvalid).
// Source: BIP-173 invalid segwit vector "bc1gmk9yu" (empty data section).
func TestBech32EncodeEmptyData(t *testing.T) {
	enc, err := Bech32Encode("bc", nil, VariantBech32)
	if err != nil {
		t.Fatalf("Bech32Encode: %v", err)
	}
	if enc != "bc1gmk9yu" {
		t.Errorf("Bech32Encode(bc, nil): got %q, want %q", enc, "bc1gmk9yu")
	}
	hrp, data5, variant, err := Bech32Decode("bc1gmk9yu")
	if err != nil {
		t.Fatalf("Bech32Decode: %v", err)
	}
	if hrp != "bc" || len(data5) != 0 || variant != VariantBech32 {
		t.Errorf("Bech32Decode(bc1gmk9yu): got hrp=%q data5=%v variant=%d", hrp, data5, variant)
	}
}

func TestBech32EncodeErrors(t *testing.T) {
	longHRP := strings.Repeat("a", 84)
	okHRP := strings.Repeat("a", 83)
	for _, tc := range []struct {
		name  string
		hrp   string
		data5 []byte
		v     Bech32Variant
	}{
		{"empty HRP", "", nil, VariantBech32},
		{"HRP too long", longHRP, nil, VariantBech32},
		{"uppercase HRP", "BC", nil, VariantBech32},
		{"HRP char too low", " a", nil, VariantBech32},
		{"HRP char too high", "a\x7f", nil, VariantBech32},
		{"data value >= 32", "bc", []byte{32}, VariantBech32},
		{"total too long", okHRP, []byte{0, 0}, VariantBech32}, // 83+1+2+6 = 92 > 90
		{"unknown variant", "bc", nil, Bech32Variant(5)},
	} {
		if _, err := Bech32Encode(tc.hrp, tc.data5, tc.v); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
	// Boundary: 83-char HRP + empty data = exactly 90 chars is allowed.
	if _, err := Bech32Encode(okHRP, nil, VariantBech32); err != nil {
		t.Errorf("90-char boundary: unexpected error %v", err)
	}
}

// ConvertBits tests (BIP-173 reference semantics).
func TestConvertBitsRoundTrip(t *testing.T) {
	cases := [][]byte{
		{},
		{0x00},
		{0xff},
		{0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6},
		bytes.Repeat([]byte{0xab}, 32),
	}
	for _, c := range cases {
		data5, err := ConvertBits(c, 8, 5, true)
		if err != nil {
			t.Fatalf("ConvertBits(8->5, %x): %v", c, err)
		}
		back, err := ConvertBits(data5, 5, 8, false)
		if err != nil {
			t.Fatalf("ConvertBits(5->8, %x): %v", data5, err)
		}
		if !bytes.Equal(back, c) {
			t.Errorf("round trip %x: got %x", c, back)
		}
	}
}

func TestConvertBitsErrors(t *testing.T) {
	// Value does not fit in fromBits.
	if _, err := ConvertBits([]byte{0x20}, 5, 8, true); err == nil {
		t.Errorf("value 0x20 in 5 bits: expected error")
	}
	// Non-zero padding when pad=false (0xff leaves non-zero leftover bits).
	if _, err := ConvertBits([]byte{0xff}, 8, 5, false); err == nil {
		t.Errorf("non-zero padding: expected error")
	}
	// More than fromBits-1 leftover bits when pad=false ("zero padding of
	// more than 4 bits" in BIP-173 terms): 9 values * 5 bits = 45 bits
	// leave 5 leftover bits after emitting 5 bytes.
	if _, err := ConvertBits(make([]byte, 9), 5, 8, false); err == nil {
		t.Errorf("excessive padding: expected error")
	}
	// Exactly 8 values * 5 bits = 40 bits is fine (no leftover).
	out, err := ConvertBits(make([]byte, 8), 5, 8, false)
	if err != nil {
		t.Errorf("40 exact bits: unexpected error %v", err)
	}
	if !bytes.Equal(out, make([]byte, 5)) {
		t.Errorf("40 exact bits: got %x, want 5 zero bytes", out)
	}
	// Invalid widths.
	for _, w := range [][2]uint{{0, 5}, {8, 0}, {9, 5}, {5, 9}} {
		if _, err := ConvertBits([]byte{0}, w[0], w[1], true); err == nil {
			t.Errorf("widths %d->%d: expected error", w[0], w[1])
		}
	}
}

// Segwit address test vectors: HRP, address, and the scriptPubKey they
// translate to (hex). Sources: BIP-173 and BIP-350 mediawiki texts.
var segwitValidVectors = []struct {
	hrp       string
	address   string
	scriptHex string
}{
	// BIP-350 valid segwit addresses (includes the bech32m corrections for
	// v1+ outputs that supersede the original BIP-173 vectors).
	{"bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
	{"tb", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"},
	{"bc", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y", "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"},
	{"bc", "BC1SW50QGDZ25J", "6002751e"},
	{"bc", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"},
	{"tb", "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
	{"tb", "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
	{"bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
	// BIP-173 Examples section (all use pubkey 0279be66...; v0 outputs).
	{"bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
	{"tb", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
	{"bc", "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"},
}

// scriptToVersionProgram splits a scriptPubKey (OP_n <push> <program>) into
// the witness version and program.
func scriptToVersionProgram(t *testing.T, scriptHex string) (byte, []byte) {
	t.Helper()
	script := mustHex(t, scriptHex)
	if len(script) < 4 {
		t.Fatalf("script too short: %s", scriptHex)
	}
	op := script[0]
	var version byte
	switch {
	case op == 0x00:
		version = 0
	case op >= 0x51 && op <= 0x60:
		version = op - 0x50
	default:
		t.Fatalf("unexpected script op 0x%02x in %s", op, scriptHex)
	}
	if int(script[1]) != len(script)-2 {
		t.Fatalf("script push length mismatch in %s", scriptHex)
	}
	return version, script[2:]
}

func TestSegWitAddressVectors(t *testing.T) {
	for _, tc := range segwitValidVectors {
		version, program := scriptToVersionProgram(t, tc.scriptHex)
		// Decode.
		hrp, v, prog, err := DecodeSegWitAddress(tc.address)
		if err != nil {
			t.Errorf("DecodeSegWitAddress(%q): %v", tc.address, err)
			continue
		}
		if hrp != tc.hrp {
			t.Errorf("DecodeSegWitAddress(%q): hrp %q, want %q", tc.address, hrp, tc.hrp)
		}
		if v != version {
			t.Errorf("DecodeSegWitAddress(%q): version %d, want %d", tc.address, v, version)
		}
		if !bytes.Equal(prog, program) {
			t.Errorf("DecodeSegWitAddress(%q): program %x, want %x", tc.address, prog, program)
		}
		// Encode must reproduce the address (lowercase canonical form).
		enc, err := EncodeSegWitAddress(tc.hrp, version, program)
		if err != nil {
			t.Errorf("EncodeSegWitAddress(%q, %d, %x): %v", tc.hrp, version, program, err)
			continue
		}
		if enc != strings.ToLower(tc.address) {
			t.Errorf("EncodeSegWitAddress for %q: got %q, want %q", tc.address, enc, strings.ToLower(tc.address))
		}
	}
}

// Invalid segwit addresses from BIP-173 and BIP-350 (reasons in the BIP
// texts). The two "tc1..." vectors are handled separately in
// TestSegWitAddressHRPMismatch because this API returns the HRP for the
// caller to check instead of taking an expected HRP.
var segwitInvalidVectors = []string{
	// BIP-173 invalid segwit addresses.
	"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", // invalid checksum
	"BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2", // invalid witness version (17)
	"bc1rw5uspcuh", // invalid program length (1 byte)
	"bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90", // invalid program length (41 bytes)
	"BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",                                         // invalid program length for witness v0
	"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",               // mixed case
	"bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",                                        // zero padding of more than 4 bits
	"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",               // non-zero padding in 8-to-5 conversion
	"bc1gmk9yu", // empty data section
	// BIP-350 invalid segwit addresses.
	"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd", // bech32 instead of bech32m
	"tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf", // bech32 instead of bech32m
	"BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL", // bech32 instead of bech32m
	"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",                     // bech32m instead of bech32
	"tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47", // bech32m instead of bech32
	"bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4", // invalid character in checksum
	"BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R", // invalid witness version
	"bc1pw5dgrnzv", // invalid program length (1 byte)
	"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav", // invalid program length (41 bytes)
	"tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",               // mixed case
	"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",             // zero padding of more than 4 bits
	"tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",               // non-zero padding in 8-to-5 conversion
	// Original BIP-173 v1+ vectors used plain bech32; BIP-350 (which
	// BIP-173 declares as its proposed replacement) requires bech32m for
	// v1+ outputs, so these are invalid under the implemented contract.
	"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
	"BC1SW50QA3JX3S",
	"bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj",
}

func TestDecodeSegWitAddressInvalid(t *testing.T) {
	for _, s := range segwitInvalidVectors {
		if _, _, _, err := DecodeSegWitAddress(s); err == nil {
			t.Errorf("DecodeSegWitAddress(%q): expected error, got nil", s)
		}
	}
}

// TestSegWitAddressHRPMismatch documents the behavior for the BIP
// "invalid human-readable part" vectors: the checksum is valid for the HRP
// actually present in the string, so decoding succeeds and returns that
// HRP — callers MUST compare it against the expected network HRP.
// Sources: BIP-173 / BIP-350 invalid segwit vectors "tc1...".
func TestSegWitAddressHRPMismatch(t *testing.T) {
	hrp, version, program, err := DecodeSegWitAddress("tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty")
	if err != nil {
		t.Fatalf("DecodeSegWitAddress: %v", err)
	}
	if hrp != "tc" {
		t.Errorf("hrp: got %q, want %q (caller must reject != expected network HRP)", hrp, "tc")
	}
	if version != 0 || HexEncode(program) != "751e76e8199196d454941c45d1b3a323f1433bd6" {
		t.Errorf("got version %d program %x", version, program)
	}

	hrp, version, program, err = DecodeSegWitAddress("tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut")
	if err != nil {
		t.Fatalf("DecodeSegWitAddress: %v", err)
	}
	if hrp != "tc" {
		t.Errorf("hrp: got %q, want %q", hrp, "tc")
	}
	if version != 1 || HexEncode(program) != "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" {
		t.Errorf("got version %d program %x", version, program)
	}
}

func TestEncodeSegWitAddressErrors(t *testing.T) {
	prog20 := bytes.Repeat([]byte{0x11}, 20)
	prog32 := bytes.Repeat([]byte{0x22}, 32)
	for _, tc := range []struct {
		name    string
		hrp     string
		version byte
		program []byte
	}{
		{"version too large", "bc", 17, prog20},
		{"program too short", "bc", 0, []byte{0x01}},
		{"program too long", "bc", 1, bytes.Repeat([]byte{0x01}, 41)},
		{"v0 program wrong length (2)", "bc", 0, []byte{0x01, 0x02}},
		{"v0 program wrong length (40)", "bc", 0, bytes.Repeat([]byte{0x01}, 40)},
		{"uppercase HRP", "BC", 0, prog20},
	} {
		if _, err := EncodeSegWitAddress(tc.hrp, tc.version, tc.program); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
	// Valid boundaries: v0 with 20 and 32 bytes; v1 and v16 with 2 and 40 bytes.
	for _, tc := range []struct {
		version byte
		program []byte
	}{
		{0, prog20},
		{0, prog32},
		{1, []byte{0x01, 0x02}},
		{1, prog32},
		{16, bytes.Repeat([]byte{0x01}, 40)},
	} {
		addr, err := EncodeSegWitAddress("tb", tc.version, tc.program)
		if err != nil {
			t.Errorf("EncodeSegWitAddress(v%d, %d bytes): %v", tc.version, len(tc.program), err)
			continue
		}
		hrp, v, prog, err := DecodeSegWitAddress(addr)
		if err != nil {
			t.Errorf("DecodeSegWitAddress(%q): %v", addr, err)
			continue
		}
		if hrp != "tb" || v != tc.version || !bytes.Equal(prog, tc.program) {
			t.Errorf("round trip v%d: got hrp=%q v=%d prog=%x", tc.version, hrp, v, prog)
		}
	}
}

// TestSegWitAddressBIP173Example derives the BIP-173 mainnet P2WPKH example
// end to end: the example pubkey 0279be66... hashes (Hash160) to the witness
// program of bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.
// Source: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0173.mediawiki (Examples).
func TestSegWitAddressBIP173Example(t *testing.T) {
	pubkey := mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	program := Hash160(pubkey)
	addr, err := EncodeSegWitAddress("bc", 0, program[:])
	if err != nil {
		t.Fatalf("EncodeSegWitAddress: %v", err)
	}
	const want = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	if addr != want {
		t.Errorf("got %q, want %q", addr, want)
	}
	// Testnet HRP variant from the same BIP-173 examples section.
	addr, err = EncodeSegWitAddress("tb", 0, program[:])
	if err != nil {
		t.Fatalf("EncodeSegWitAddress: %v", err)
	}
	const wantTB = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
	if addr != wantTB {
		t.Errorf("got %q, want %q", addr, wantTB)
	}
}
