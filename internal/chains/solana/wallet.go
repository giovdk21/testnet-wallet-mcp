package solana

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// NewWallet generates a fresh ed25519 keypair (ADR 0005). The private key
// seed (32 bytes) is stored hex-encoded in Wallet.PrivateKeyHex — the
// 64-byte Solana keypair is seed||pubkey and is reconstructed from the
// seed when signing — and the address is the base58-encoded 32-byte public
// key. Wallet.ID is left empty; the store assigns it. No network access.
func (c *chain) NewWallet(label string) (*chains.Wallet, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("solana: generate ed25519 key: %w", err)
	}
	return &chains.Wallet{
		Chain:         chains.IDSOL,
		Label:         label,
		Address:       encoding.Base58Encode(pub),
		PrivateKeyHex: encoding.HexEncode(priv.Seed()),
		CreatedAt:     time.Now().UTC(),
	}, nil
}

// ValidateAddress returns an error unless address is a base58 string
// decoding to exactly 32 bytes (an ed25519 public key). Solana addresses
// carry no network information, so this cannot distinguish testnet from
// mainnet — cluster enforcement happens via the genesis-hash check
// (ADR 0002).
func (c *chain) ValidateAddress(address string) error {
	b, err := encoding.Base58Decode(address)
	if err != nil {
		return fmt.Errorf("solana: invalid address: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return fmt.Errorf("solana: invalid address: decodes to %d bytes, want %d", len(b), ed25519.PublicKeySize)
	}
	return nil
}

// decodePubkey base58-decodes s and requires exactly 32 bytes, returning
// them as a fixed-size array.
func decodePubkey(s string) ([32]byte, error) {
	var out [32]byte
	b, err := encoding.Base58Decode(s)
	if err != nil {
		return out, fmt.Errorf("base58 decode: %w", err)
	}
	if len(b) != len(out) {
		return out, fmt.Errorf("decodes to %d bytes, want %d", len(b), len(out))
	}
	copy(out[:], b)
	return out, nil
}
