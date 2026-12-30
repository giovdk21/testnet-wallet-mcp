package encoding

import (
	"strings"
	"testing"
)

// The private key and WIF vectors below are published on the Bitcoin wiki.
// Source: https://en.bitcoin.it/wiki/Wallet_import_format
const wikiPrivHex = "0C28FCA386C7A227600B2FE50B7CAE11EC86D3BF1FBE471BE89827E19D72AA1D"

// TestWIFEncodeWikiVector checks the published mainnet uncompressed WIF.
// Source: https://en.bitcoin.it/wiki/Wallet_import_format (step 7).
func TestWIFEncodeWikiVector(t *testing.T) {
	priv := mustPrivHex(t, wikiPrivHex)
	const want = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
	if got := WIFEncode(priv, false, false); got != want {
		t.Errorf("WIFEncode(uncompressed, mainnet): got %q, want %q", got, want)
	}
}

// TestWIFDecodeWikiVector decodes the published WIF back to the private key.
// Source: https://en.bitcoin.it/wiki/Wallet_import_format ("WIF to private key").
func TestWIFDecodeWikiVector(t *testing.T) {
	priv, compressed, testnet, err := WIFDecode("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ")
	if err != nil {
		t.Fatalf("WIFDecode: %v", err)
	}
	if want := mustPrivHex(t, wikiPrivHex); priv != want {
		t.Errorf("priv: got %x, want %x", priv, want)
	}
	if compressed {
		t.Errorf("compressed: got true, want false")
	}
	if testnet {
		t.Errorf("testnet: got true, want false")
	}
}

// TestWIFCompressedMainnet checks the compressed mainnet WIF for the same
// wiki key. The wiki page specifies the compressed format (0x01 payload
// suffix, K/L string prefix) and publishes the uncompressed vector; the
// exact compressed string below was derived with the base58check algorithm
// validated against that published vector (see report concerns).
// Source: https://en.bitcoin.it/wiki/Wallet_import_format
func TestWIFCompressedMainnet(t *testing.T) {
	priv := mustPrivHex(t, wikiPrivHex)
	const want = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617"
	got := WIFEncode(priv, true, false)
	if got != want {
		t.Errorf("WIFEncode(compressed, mainnet): got %q, want %q", got, want)
	}
	// Wiki: a compressed mainnet WIF starts with K or L (instead of 5).
	if !strings.HasPrefix(got, "K") && !strings.HasPrefix(got, "L") {
		t.Errorf("compressed mainnet WIF must start with K or L, got %q", got)
	}
	dec, compressed, testnet, err := WIFDecode(got)
	if err != nil {
		t.Fatalf("WIFDecode(%q): %v", got, err)
	}
	if dec != priv || !compressed || testnet {
		t.Errorf("round trip: got compressed=%v testnet=%v", compressed, testnet)
	}
}

// TestWIFTestnetRoundTrip asserts the 0xEF version byte and the encode/decode
// round-trip for testnet WIFs. The wiki publishes only the mainnet vector
// (which validates the algorithm); per the project task contract, testnet is
// verified via the version byte plus round-trip.
// Source for version byte and prefix rules:
// https://en.bitcoin.it/wiki/Wallet_import_format ("0xef for testnet";
// uncompressed testnet WIF starts with 9, compressed with c).
func TestWIFTestnetRoundTrip(t *testing.T) {
	priv := mustPrivHex(t, wikiPrivHex)
	for _, compressed := range []bool{false, true} {
		wif := WIFEncode(priv, compressed, true)
		// The version byte must be 0xEF.
		version, payload, err := Base58CheckDecode(wif)
		if err != nil {
			t.Fatalf("Base58CheckDecode(%q): %v", wif, err)
		}
		if version != 0xEF {
			t.Errorf("version: got 0x%02x, want 0xEF", version)
		}
		wantLen := 32
		wantPrefix := "9"
		if compressed {
			wantLen = 33
			wantPrefix = "c"
		}
		if len(payload) != wantLen {
			t.Errorf("payload len: got %d, want %d", len(payload), wantLen)
		}
		if compressed && payload[32] != 0x01 {
			t.Errorf("compressed payload must end with 0x01, got 0x%02x", payload[32])
		}
		if !strings.HasPrefix(wif, wantPrefix) {
			t.Errorf("testnet WIF (compressed=%v): got %q, want prefix %q", compressed, wif, wantPrefix)
		}
		dec, gotCompressed, testnet, err := WIFDecode(wif)
		if err != nil {
			t.Fatalf("WIFDecode(%q): %v", wif, err)
		}
		if dec != priv || gotCompressed != compressed || !testnet {
			t.Errorf("round trip (compressed=%v): got compressed=%v testnet=%v", compressed, gotCompressed, testnet)
		}
	}
}

func TestWIFDecodeErrors(t *testing.T) {
	priv := mustPrivHex(t, wikiPrivHex)
	// Bad checksum: last character of the published vector changed.
	if _, _, _, err := WIFDecode("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTK"); err == nil {
		t.Errorf("WIFDecode(corrupted checksum): expected error, got nil")
	}
	// Unknown version byte.
	if _, _, _, err := WIFDecode(Base58CheckEncode(0x01, priv[:])); err == nil {
		t.Errorf("WIFDecode(version 0x01): expected error, got nil")
	}
	// Payload too short.
	if _, _, _, err := WIFDecode(Base58CheckEncode(0x80, priv[:31])); err == nil {
		t.Errorf("WIFDecode(31-byte payload): expected error, got nil")
	}
	// 33-byte payload without the 0x01 compressed marker.
	bad := append(append([]byte{}, priv[:]...), 0x02)
	if _, _, _, err := WIFDecode(Base58CheckEncode(0x80, bad)); err == nil {
		t.Errorf("WIFDecode(33-byte payload, bad marker): expected error, got nil")
	}
	// Not valid base58 at all.
	if _, _, _, err := WIFDecode("0OIl"); err == nil {
		t.Errorf("WIFDecode(invalid base58): expected error, got nil")
	}
}
