package zcash

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// TestAddressDerivationVectors derives addresses from primary-source private
// keys and compares every step: secp256k1 pubkey (decred), Hash160, and the
// base58check address with the two-byte prefix. bip32Vectors come from the
// official BIP-32 test vectors (privkey/pubkey extracted from the xprv/xpub
// payloads); testnetVectors are BIP-32 m/44'/1'/… derivations whose pipeline
// was validated against all 15 official zip_0320.json mainnet vectors. The
// expected hash160 and addresses were computed with an independent
// pure-Python secp256k1 + base58check implementation.
func TestAddressDerivationVectors(t *testing.T) {
	vectors := append(append([]keyVector{}, bip32Vectors...), testnetVectors...)
	for i, v := range vectors {
		privBytes := mustUnhex(t, v.privKeyHex)
		if len(privBytes) != 32 {
			t.Fatalf("vector %d (%s): privkey is %d bytes", i, v.path, len(privBytes))
		}
		priv := secp256k1.PrivKeyFromBytes(privBytes)
		pub := priv.PubKey().SerializeCompressed()
		if hex.EncodeToString(pub) != v.pubKeyHex {
			t.Errorf("vector %d (%s): pubkey = %x, want %s", i, v.path, pub, v.pubKeyHex)
		}
		h := encoding.Hash160(pub)
		if hex.EncodeToString(h[:]) != v.hash160Hex {
			t.Errorf("vector %d (%s): hash160 = %x, want %s", i, v.path, h, v.hash160Hex)
		}
		addr, err := addressFromPubKey(pub)
		if err != nil {
			t.Fatalf("vector %d (%s): addressFromPubKey: %v", i, v.path, err)
		}
		if addr != v.tmAddress {
			t.Errorf("vector %d (%s): tm address = %s, want %s", i, v.path, addr, v.tmAddress)
		}
		// The same hash160 with the mainnet prefix must give the t1… address.
		mainnetAddr, err := encodeTransparentAddress(mainnetP2PKHPrefix, h)
		if err != nil {
			t.Fatalf("vector %d (%s): mainnet encode: %v", i, v.path, err)
		}
		if mainnetAddr != v.t1Address {
			t.Errorf("vector %d (%s): t1 address = %s, want %s", i, v.path, mainnetAddr, v.t1Address)
		}
		// Round-trip: decoding the tm… address returns the same hash160.
		decoded, err := decodeTransparentAddress(addr)
		if err != nil {
			t.Fatalf("vector %d (%s): decode tm address: %v", i, v.path, err)
		}
		if decoded != h {
			t.Errorf("vector %d (%s): decoded hash160 = %x, want %x", i, v.path, decoded, h)
		}
	}
}

// TestMainnetAddressVectors checks the two-byte-prefix base58check codec
// against the official zip_0320.json mainnet address/hash160 pairs (the
// same code path as testnet, different prefix constant).
func TestMainnetAddressVectors(t *testing.T) {
	for i, v := range mainnetVectors {
		h := mustUnhex(t, v.hash160Hex)
		if len(h) != 20 {
			t.Fatalf("vector %d: hash160 is %d bytes", i, len(h))
		}
		var payload [20]byte
		copy(payload[:], h)
		addr, err := encodeTransparentAddress(mainnetP2PKHPrefix, payload)
		if err != nil {
			t.Fatalf("vector %d: encode: %v", i, err)
		}
		if addr != v.t1Address {
			t.Errorf("vector %d: address = %s, want %s", i, addr, v.t1Address)
		}
	}
}

// TestLiveAnchorAddress verifies the testnet prefix and payload extraction
// against a real chain address whose hash160 also appears in its UTXO
// scriptPubKey (cross-verified on the live chain, see address_vectors_test.go).
func TestLiveAnchorAddress(t *testing.T) {
	decoded, err := decodeTransparentAddress(liveAnchorAddress)
	if err != nil {
		t.Fatalf("decode live anchor: %v", err)
	}
	if hex.EncodeToString(decoded[:]) != liveAnchorHash160 {
		t.Errorf("live anchor hash160 = %x, want %s", decoded, liveAnchorHash160)
	}
	// Re-encoding must reproduce the address exactly.
	re, err := encodeTransparentAddress(testnetP2PKHPrefix, decoded)
	if err != nil {
		t.Fatalf("re-encode: %v", err)
	}
	if re != liveAnchorAddress {
		t.Errorf("re-encoded address = %s, want %s", re, liveAnchorAddress)
	}
	// The hash160 must appear in the canonical P2PKH scriptPubKey.
	script := p2pkhScript(decoded)
	want := "76a914" + liveAnchorHash160 + "88ac"
	if hex.EncodeToString(script) != want {
		t.Errorf("scriptPubKey = %x, want %s", script, want)
	}
}

// TestValidateAddress checks accept and reject cases: valid tm… addresses,
// mainnet prefixes (ADR 0002), testnet P2SH (ADR 0008 scope), bad checksum,
// wrong length and garbage.
func TestValidateAddress(t *testing.T) {
	c := New("")
	// Accept: all derived vector addresses and the live anchor.
	vectors := append(append([]keyVector{}, bip32Vectors...), testnetVectors...)
	for i, v := range vectors {
		if err := c.ValidateAddress(v.tmAddress); err != nil {
			t.Errorf("vector %d: ValidateAddress(%s) = %v, want nil", i, v.tmAddress, err)
		}
	}
	if err := c.ValidateAddress(liveAnchorAddress); err != nil {
		t.Errorf("ValidateAddress(live anchor) = %v, want nil", err)
	}
	// Reject: mainnet P2PKH addresses must name the testnet-only scope.
	for i, v := range mainnetVectors {
		err := c.ValidateAddress(v.t1Address)
		if err == nil {
			t.Errorf("vector %d: ValidateAddress(%s) = nil, want mainnet rejection", i, v.t1Address)
		} else if !strings.Contains(err.Error(), "testnet-only") {
			t.Errorf("vector %d: mainnet rejection error = %q, want it to mention testnet-only scope", i, err)
		}
	}
	for i, v := range vectors {
		err := c.ValidateAddress(v.t1Address)
		if err == nil || !strings.Contains(err.Error(), "testnet-only") {
			t.Errorf("vector %d: derived t1 address rejection = %v, want testnet-only error", i, err)
		}
	}
	// Reject: testnet P2SH (t2…) — out of the P2PKH-only scope.
	// t2… address for the all-zero hash160, computed with the same codec.
	var zero [20]byte
	t2, err := encodeTransparentAddress(testnetP2SHPrefix, zero)
	if err != nil {
		t.Fatalf("encode t2: %v", err)
	}
	if !strings.HasPrefix(t2, "t2") {
		t.Fatalf("testnet P2SH address %q does not start with t2", t2)
	}
	if err := c.ValidateAddress(t2); err == nil || !strings.Contains(err.Error(), "P2SH") {
		t.Errorf("ValidateAddress(%s) = %v, want P2SH scope error", t2, err)
	}
	// Reject: bad checksum (flip a character of a valid address).
	good := testnetVectors[0].tmAddress
	bad := good[:len(good)-1] + string([]byte{good[len(good)-1] ^ 0x01})
	if bad == good {
		bad = good[:len(good)-1] + "1"
	}
	if err := c.ValidateAddress(bad); err == nil {
		t.Errorf("ValidateAddress(%q) = nil, want checksum error", bad)
	}
	// Reject: truncated address (wrong length).
	if err := c.ValidateAddress(good[:20]); err == nil {
		t.Errorf("ValidateAddress(truncated) = nil, want length error")
	}
	// Reject: garbage / invalid base58.
	for _, bad := range []string{"", "0OIl", "tm!!!", "zzzz"} {
		if err := c.ValidateAddress(bad); err == nil {
			t.Errorf("ValidateAddress(%q) = nil, want error", bad)
		}
	}
}

// TestNewWalletDerivation checks that NewWallet produces a valid tm…
// address that matches its stored private key, and that ValidateAddress
// accepts it.
func TestNewWalletDerivation(t *testing.T) {
	c := New("")
	for i := 0; i < 5; i++ {
		w, err := c.NewWallet("test")
		if err != nil {
			t.Fatalf("NewWallet: %v", err)
		}
		if !strings.HasPrefix(w.Address, "tm") {
			t.Errorf("wallet address %q does not start with tm", w.Address)
		}
		if err := c.ValidateAddress(w.Address); err != nil {
			t.Errorf("ValidateAddress(%s) = %v", w.Address, err)
		}
		keyBytes, err := encoding.HexDecode(w.PrivateKeyHex)
		if err != nil || len(keyBytes) != 32 {
			t.Fatalf("PrivateKeyHex is not 32 bytes of hex: %v", err)
		}
		priv := secp256k1.PrivKeyFromBytes(keyBytes)
		addr, err := addressFromPubKey(priv.PubKey().SerializeCompressed())
		if err != nil {
			t.Fatalf("addressFromPubKey: %v", err)
		}
		if addr != w.Address {
			t.Errorf("address %s does not match private key (derived %s)", w.Address, addr)
		}
		if w.Chain != "zec-testnet" {
			t.Errorf("wallet chain = %q, want zec-testnet", w.Chain)
		}
	}
}

// TestChainMetadata checks the static contract points.
func TestChainMetadata(t *testing.T) {
	c := New("")
	if c.ID() != "zec-testnet" {
		t.Errorf("ID() = %q, want zec-testnet", c.ID())
	}
	if c.DisplayName() != "Zcash testnet" {
		t.Errorf("DisplayName() = %q", c.DisplayName())
	}
	if c.Decimals() != 8 {
		t.Errorf("Decimals() = %d, want 8", c.Decimals())
	}
	info := c.Info()
	if info.Blockchain != "Zcash" || info.Network != "testnet" || info.Currency != "TAZ" || info.CurrencyName != "Testnet Zcash" {
		t.Errorf("Info() = %+v", info)
	}
	if got := c.ExplorerTxURL("abc123"); got != "https://testnet.zecblock.com/tx/abc123" {
		t.Errorf("ExplorerTxURL = %q", got)
	}
	// The factory registration must exist.
	registered, err := chains.Get(chains.IDZEC, chains.Config{})
	if err != nil {
		t.Fatalf("chain not registered: %v", err)
	}
	if registered.ID() != "zec-testnet" {
		t.Errorf("registered chain ID = %q", registered.ID())
	}
}
