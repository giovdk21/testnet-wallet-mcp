package encoding

import (
	"bytes"
	"testing"
)

// TestBase58CheckWikiAddress checks the full published legacy-address
// derivation: pubkey -> Hash160 -> base58check address.
// Source: https://en.bitcoin.it/wiki/Technical_background_of_version_1_Bitcoin_addresses
// (pubkey 0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352
// -> hash160 f54a5851e9372b87810a8e60cdd2e7cfd80b6e31
// -> address 1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs).
func TestBase58CheckWikiAddress(t *testing.T) {
	pubkey := mustHex(t, "0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352")
	h160 := Hash160(pubkey)
	const wantHash = "f54a5851e9372b87810a8e60cdd2e7cfd80b6e31"
	if got := HexEncode(h160[:]); got != wantHash {
		t.Fatalf("Hash160(pubkey): got %s, want %s", got, wantHash)
	}
	const wantAddr = "1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs"
	if got := Base58CheckEncode(0x00, h160[:]); got != wantAddr {
		t.Errorf("Base58CheckEncode: got %q, want %q", got, wantAddr)
	}
	version, payload, err := Base58CheckDecode(wantAddr)
	if err != nil {
		t.Fatalf("Base58CheckDecode: %v", err)
	}
	if version != 0x00 {
		t.Errorf("version: got 0x%02x, want 0x00", version)
	}
	if !bytes.Equal(payload, h160[:]) {
		t.Errorf("payload: got %x, want %x", payload, h160)
	}
}

// TestBase58CheckPuzzleAddress checks base58check encoding of the pubkey
// hash 751e76e8199196d454941c45d1b3a323f1433bd6 (the Hash160 of the BIP-173
// example pubkey 0279be66..., i.e. Bitcoin puzzle #1's key = 1) to the
// published address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH.
// Sources: hash160 — https://raw.githubusercontent.com/bitcoin/bips/master/bip-0173.mediawiki;
// address — https://elementarybitcoin.org/chapters/09-keys-addresses.html
func TestBase58CheckPuzzleAddress(t *testing.T) {
	pubkey := mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	h160 := Hash160(pubkey)
	const wantHash = "751e76e8199196d454941c45d1b3a323f1433bd6"
	if got := HexEncode(h160[:]); got != wantHash {
		t.Fatalf("Hash160(pubkey): got %s, want %s", got, wantHash)
	}
	const wantAddr = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
	if got := Base58CheckEncode(0x00, h160[:]); got != wantAddr {
		t.Errorf("Base58CheckEncode: got %q, want %q", got, wantAddr)
	}
	version, payload, err := Base58CheckDecode(wantAddr)
	if err != nil {
		t.Fatalf("Base58CheckDecode: %v", err)
	}
	if version != 0x00 {
		t.Errorf("version: got 0x%02x, want 0x00", version)
	}
	if !bytes.Equal(payload, h160[:]) {
		t.Errorf("payload: got %x, want %x", payload, h160)
	}
}

func TestBase58RoundTrip(t *testing.T) {
	cases := [][]byte{
		{},
		{0x00},
		{0x00, 0x00},
		{0x00, 0x00, 0x01},
		{0x01},
		{0xff},
		{0xde, 0xad, 0xbe, 0xef},
		bytes.Repeat([]byte{0xab}, 32),
		{0x00, 0x00, 0xff, 0x00, 0x01},
	}
	for _, c := range cases {
		enc := Base58Encode(c)
		dec, err := Base58Decode(enc)
		if err != nil {
			t.Fatalf("Base58Decode(%q): %v", enc, err)
		}
		if !bytes.Equal(dec, c) {
			t.Errorf("round trip %x: got %x (enc %q)", c, dec, enc)
		}
	}
}

func TestBase58LeadingZeros(t *testing.T) {
	// Leading zero bytes encode as leading '1's and decode back.
	if got := Base58Encode([]byte{0x00, 0x00, 0x01}); got != "112" {
		t.Errorf("Base58Encode(000001): got %q, want %q", got, "112")
	}
	dec, err := Base58Decode("112")
	if err != nil {
		t.Fatalf("Base58Decode: %v", err)
	}
	if !bytes.Equal(dec, []byte{0x00, 0x00, 0x01}) {
		t.Errorf("Base58Decode(112): got %x", dec)
	}
	if got := Base58Encode(nil); got != "" {
		t.Errorf("Base58Encode(nil): got %q, want empty", got)
	}
	dec, err = Base58Decode("")
	if err != nil {
		t.Fatalf("Base58Decode(\"\"): %v", err)
	}
	if len(dec) != 0 {
		t.Errorf("Base58Decode(\"\"): got %x, want empty", dec)
	}
}

func TestBase58DecodeInvalidCharacters(t *testing.T) {
	// 0, O, I and l are excluded from the Bitcoin alphabet.
	for _, s := range []string{"0", "O", "I", "l", "abc0def", "1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs "} {
		if _, err := Base58Decode(s); err == nil {
			t.Errorf("Base58Decode(%q): expected error, got nil", s)
		}
	}
}

func TestBase58CheckDecodeErrors(t *testing.T) {
	// Too short to hold version + 4-byte checksum.
	if _, _, err := Base58CheckDecode("1"); err == nil {
		t.Errorf("Base58CheckDecode(1): expected error, got nil")
	}
	// Corrupted checksum: last character of the published wiki address changed.
	if _, _, err := Base58CheckDecode("1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAt"); err == nil {
		t.Errorf("Base58CheckDecode(corrupted): expected error, got nil")
	}
	// Invalid base58 character.
	if _, _, err := Base58CheckDecode("1PMycacnJaSqwwJqjawXBErnLsZ7RkXUAs0"); err == nil {
		t.Errorf("Base58CheckDecode(invalid char): expected error, got nil")
	}
}

func TestBase58CheckRoundTrip(t *testing.T) {
	for _, version := range []byte{0x00, 0x6f, 0x80, 0xef} {
		for _, payload := range [][]byte{
			{},
			{0x01},
			bytes.Repeat([]byte{0x42}, 20),
			bytes.Repeat([]byte{0x42}, 32),
		} {
			enc := Base58CheckEncode(version, payload)
			v, p, err := Base58CheckDecode(enc)
			if err != nil {
				t.Fatalf("Base58CheckDecode(%q): %v", enc, err)
			}
			if v != version {
				t.Errorf("version: got 0x%02x, want 0x%02x", v, version)
			}
			if !bytes.Equal(p, payload) {
				t.Errorf("payload: got %x, want %x", p, payload)
			}
		}
	}
}
