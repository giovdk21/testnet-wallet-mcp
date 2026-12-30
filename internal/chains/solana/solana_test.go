package solana

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

func TestNewDefaults(t *testing.T) {
	c := New("")
	if c.ID() != chains.IDSOL {
		t.Errorf("ID() = %q, want %q", c.ID(), chains.IDSOL)
	}
	if c.Decimals() != 9 {
		t.Errorf("Decimals() = %d, want 9", c.Decimals())
	}
	if got := c.DisplayName(); got != "Solana Testnet" {
		t.Errorf("DisplayName() = %q, want %q", got, "Solana Testnet")
	}
	if got := c.ExplorerTxURL("abc123"); got != "https://explorer.solana.com/tx/abc123?cluster=testnet" {
		t.Errorf("ExplorerTxURL = %q", got)
	}
}

func TestNewDevnet(t *testing.T) {
	c := New("https://api.devnet.solana.com")
	if got := c.DisplayName(); got != "Solana Devnet" {
		t.Errorf("DisplayName() = %q, want %q", got, "Solana Devnet")
	}
	if got := c.ExplorerTxURL("abc123"); got != "https://explorer.solana.com/tx/abc123?cluster=devnet" {
		t.Errorf("ExplorerTxURL = %q", got)
	}
	// Any configured URL containing "devnet" selects the devnet cluster
	// parameter (e.g. a self-hosted endpoint).
	c2 := New("http://localhost:8899/devnet")
	if got := c2.ExplorerTxURL("abc123"); !strings.HasSuffix(got, "?cluster=devnet") {
		t.Errorf("ExplorerTxURL = %q, want devnet cluster suffix", got)
	}
}

func TestFactoryRegistration(t *testing.T) {
	c, err := chains.Get(chains.IDSOL, chains.Config{})
	if err != nil {
		t.Fatalf("chains.Get(IDSOL): %v", err)
	}
	if c.ID() != chains.IDSOL {
		t.Errorf("ID() = %q, want %q", c.ID(), chains.IDSOL)
	}
	c2, err := chains.Get(chains.IDSOL, chains.Config{SOLRPCURL: "https://api.devnet.solana.com"})
	if err != nil {
		t.Fatalf("chains.Get(IDSOL, devnet): %v", err)
	}
	if got := c2.DisplayName(); got != "Solana Devnet" {
		t.Errorf("DisplayName() = %q, want %q", got, "Solana Devnet")
	}
}

func TestNewWalletValidateAddressRoundTrip(t *testing.T) {
	c := New("")
	w, err := c.NewWallet("test wallet")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	if w.ID != "" {
		t.Errorf("Wallet.ID = %q, want empty (store assigns)", w.ID)
	}
	if w.Chain != chains.IDSOL {
		t.Errorf("Wallet.Chain = %q, want %q", w.Chain, chains.IDSOL)
	}
	if w.Label != "test wallet" {
		t.Errorf("Wallet.Label = %q", w.Label)
	}
	if w.CreatedAt.IsZero() {
		t.Errorf("Wallet.CreatedAt is zero")
	}
	if err := c.ValidateAddress(w.Address); err != nil {
		t.Errorf("ValidateAddress(NewWallet().Address): %v", err)
	}
	// The stored key must be the 32-byte ed25519 seed and must derive the
	// address: pubkey = base58(ed25519.NewKeyFromSeed(seed).Public()).
	seed, err := encoding.HexDecode(w.PrivateKeyHex)
	if err != nil {
		t.Fatalf("HexDecode(PrivateKeyHex): %v", err)
	}
	if len(seed) != ed25519.SeedSize {
		t.Fatalf("private key is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("unexpected public key type %T", priv.Public())
	}
	if got := encoding.Base58Encode(pub); got != w.Address {
		t.Errorf("derived address = %s, want %s", got, w.Address)
	}
}

func TestValidateAddressInvalid(t *testing.T) {
	c := New("")
	cases := []struct {
		name    string
		address string
	}{
		{"empty", ""},
		{"not base58", "0OIl-not-base58!"},
		{"too short (31 bytes)", strings.Repeat("1", 31)},
		{"too long (33 bytes)", strings.Repeat("1", 33)},
		{"hex string", "79726da52d99d60b07ead73b2f6f0bf6083cc85c77a94e34d691d78f8bcafec9"},
	}
	for _, tc := range cases {
		if err := c.ValidateAddress(tc.address); err == nil {
			t.Errorf("%s: ValidateAddress(%q) succeeded, want error", tc.name, tc.address)
		}
	}
	// The system program address (32 zero bytes) is a valid 32-byte
	// base58 string and must pass address validation.
	if err := c.ValidateAddress(systemProgramAddress); err != nil {
		t.Errorf("ValidateAddress(system program): %v", err)
	}
}
