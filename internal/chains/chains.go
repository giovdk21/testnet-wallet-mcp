// Package chains defines the per-network contract every chain module
// implements, the wallet and transaction types shared across the server,
// the chain registry, and display<->base unit amount conversion.
//
// Chain packages (internal/chains/bitcoin, .../ethereum, .../solana) import
// this package and register themselves via Register in init(); this package
// never imports chain packages (no import cycle).
package chains

import (
	"context"
	"time"
)

// ID identifies a supported network. The registry is hard-coded and
// testnet-only (ADR 0002).
type ID string

const (
	IDTBTC      ID = "tbtc"         // Bitcoin testnet3
	IDTBTC4     ID = "tbtc4"        // Bitcoin testnet4 (BIP-94)
	IDETH       ID = "eth-hoodi"    // Ethereum Hoodi, chain ID 560048
	IDSOL       ID = "sol-testnet"  // Solana testnet (devnet selectable via config)
	IDZEC       ID = "zec-testnet"  // Zcash testnet, transparent-only (ADR 0008)
	IDETHSEP    ID = "eth-sepolia"  // Ethereum Sepolia, chain ID 11155111 (ADR 0009)
	IDBASESEP   ID = "base-sepolia" // Base Sepolia, chain ID 84532 (ADR 0009)
	IDBTCSIGNET ID = "btc-signet"   // Bitcoin signet (ADR 0010)
	IDLTC       ID = "ltc-testnet"  // Litecoin testnet (ADR 0011)
	IDDOGE      ID = "doge-testnet" // Dogecoin testnet (ADR 0012)
)

// Valid reports whether id is one of the known chain IDs.
func (id ID) Valid() bool {
	switch id {
	case IDTBTC, IDTBTC4, IDETH, IDSOL, IDZEC, IDETHSEP, IDBASESEP, IDBTCSIGNET, IDLTC, IDDOGE:
		return true
	}
	return false
}

// Wallet is one stored wallet: a single random 32-byte private key and the
// address derived from it (ADR 0005). PrivateKeyHex is the raw key,
// hex-encoded; it must never appear in tool output, logs, or errors (ADR 0003).
type Wallet struct {
	ID            string    `json:"id"` // "<chain>-<n>", assigned by the store
	Chain         ID        `json:"chain"`
	Label         string    `json:"label,omitempty"`
	Address       string    `json:"address"`
	PrivateKeyHex string    `json:"private_key_hex"`
	CreatedAt     time.Time `json:"created_at"`
}

// Tx is one transaction involving a wallet address. Amounts are decimal
// strings in BASE units (sat / wei / lamport) — never floats.
type Tx struct {
	Hash          string    `json:"hash"`
	From          string    `json:"from"`
	To            string    `json:"to"`
	AmountBase    string    `json:"amount_base"`
	FeeBase       string    `json:"fee_base"`
	Time          time.Time `json:"time"`
	Incoming      bool      `json:"incoming"`
	Confirmations int64     `json:"confirmations"`    // 0 when unknown (e.g. Solana)
	Status        string    `json:"status,omitempty"` // e.g. "confirmed", "finalized", "pending", "failed"
}

// ChainInfo is the static per-chain metadata every wallet-bearing tool
// output carries (ADR 0007): unambiguous blockchain, network, and
// cryptocurrency identification for users and agent clients.
type ChainInfo struct {
	Blockchain   string // e.g. "Bitcoin", "Ethereum", "Solana", "Zcash"
	Network      string // e.g. "testnet3", "testnet4", "Hoodi", "Sepolia", "signet"
	Currency     string // ticker, e.g. "TBTC", "ETH", "SOL", "TAZ"
	CurrencyName string // e.g. "Testnet Bitcoin", "Hoodi testnet ETH"
}

// Chain is the contract every chain package implements. All amounts cross
// this interface in base units as decimal strings; the MCP layer converts
// to/from display units with ParseAmount/FormatAmount.
type Chain interface {
	// ID returns the chain identifier (e.g. IDTBTC).
	ID() ID
	// Info returns the static chain metadata carried by tool outputs
	// (ADR 0007). Every chain package defines its own values.
	Info() ChainInfo
	// DisplayName is the human-readable network name.
	DisplayName() string
	// Decimals is the number of decimal places of the display unit
	// (8 for BTC, 18 for ETH, 9 for SOL).
	Decimals() int
	// NewWallet generates a fresh random private key and derives the
	// address. Wallet.ID is left empty; the store assigns it.
	NewWallet(label string) (*Wallet, error)
	// ValidateAddress returns an error if address is not valid for this
	// network.
	ValidateAddress(address string) error
	// Balance returns the confirmed balance in base units, decimal string.
	Balance(ctx context.Context, address string) (string, error)
	// ListTransactions returns recent transactions involving address,
	// newest first, capped at limit entries.
	ListTransactions(ctx context.Context, address string, limit int) ([]Tx, error)
	// Send builds, signs locally, and broadcasts a transfer of amountBase
	// (base units, decimal string) from w to address `to`; it returns the
	// broadcast transaction hash.
	Send(ctx context.Context, w *Wallet, to string, amountBase string) (string, error)
	// ExplorerTxURL returns the human-facing explorer URL for a tx hash.
	ExplorerTxURL(txHash string) string
}
