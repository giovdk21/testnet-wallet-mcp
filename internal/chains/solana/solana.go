// Package solana implements the chains.Chain contract for Solana testnet
// (devnet selectable via the RPC URL). Plain SOL system transfers only
// in v1.
//
// Keys are ed25519 (stdlib, ADR 0004/0005): the stored private key is the
// 32-byte seed, the address is the base58-encoded 32-byte public key, and
// amounts are decimal strings of lamports (decimals 9). The configured
// endpoint is verified on first use against the known cluster genesis
// hashes (ADR 0002): testnet and devnet are accepted, mainnet-beta and
// unknown clusters are refused.
package solana

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/rpc"
)

// DefaultRPCURL is the Solana testnet JSON-RPC endpoint used when the
// configured URL is empty (ADR 0006). Use "https://api.devnet.solana.com"
// for devnet.
const DefaultRPCURL = "https://api.testnet.solana.com"

// decimals is the number of decimal places of the display unit:
// 1 SOL = 1e9 lamports.
const decimals = 9

// Known cluster genesis hashes. Verified 2026-12-29 against the live
// clusters (getGenesisHash on api.mainnet-beta.solana.com,
// api.devnet.solana.com, api.testnet.solana.com) and against
// solana-labs/solana sdk/src/genesis_config.rs. Only testnet and devnet
// are accepted (ADR 0002 testnet-only enforcement).
//
// Note: the task spec listed different devnet/testnet values; the values
// below are the ones the live clusters and the Solana source actually
// return (see the report concerns).
const (
	genesisHashMainnetBeta = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
	genesisHashDevnet      = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
	genesisHashTestnet     = "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY"
)

// systemProgramAddress is the base58 form of the system program ID
// (32 zero bytes).
const systemProgramAddress = "11111111111111111111111111111111"

// chain implements chains.Chain for Solana testnet/devnet.
type chain struct {
	rpcURL string
	client *rpc.Client
	devnet bool // configured RPC URL contains "devnet" (explorer cluster param)

	genesisOnce sync.Once
	genesisErr  error
}

// New returns a chains.Chain for Solana testnet. Empty rpcURL returns the
// DefaultRPCURL endpoint; use "https://api.devnet.solana.com" for devnet.
func New(rpcURL string) chains.Chain {
	if rpcURL == "" {
		rpcURL = DefaultRPCURL
	}
	return &chain{
		rpcURL: rpcURL,
		client: rpc.New(rpcURL),
		devnet: strings.Contains(rpcURL, "devnet"),
	}
}

func init() {
	chains.RegisterFactory(chains.IDSOL, func(cfg chains.Config) chains.Chain {
		return New(cfg.SOLRPCURL)
	})
}

// ID returns the chain identifier.
func (c *chain) ID() chains.ID { return chains.IDSOL }

// DisplayName is the human-readable network name.
func (c *chain) DisplayName() string {
	if c.devnet {
		return "Solana Devnet"
	}
	return "Solana Testnet"
}

// Info returns the static chain metadata (ADR 0007), reflecting the
// configured cluster (devnet selectable via the RPC URL).
func (c *chain) Info() chains.ChainInfo {
	if c.devnet {
		return chains.ChainInfo{Blockchain: "Solana", Network: "devnet", Currency: "SOL", CurrencyName: "Devnet SOL"}
	}
	return chains.ChainInfo{Blockchain: "Solana", Network: "testnet", Currency: "SOL", CurrencyName: "Testnet SOL"}
}

// Decimals returns the number of decimal places of SOL (9).
func (c *chain) Decimals() int { return decimals }

// ExplorerTxURL returns the human-facing explorer URL for a transaction
// signature, with the cluster parameter matching the configured endpoint.
func (c *chain) ExplorerTxURL(txHash string) string {
	cluster := "testnet"
	if c.devnet {
		cluster = "devnet"
	}
	return "https://explorer.solana.com/tx/" + txHash + "?cluster=" + cluster
}

// checkGenesis verifies on first use (lazy, sync.Once) that the configured
// endpoint belongs to an accepted cluster by comparing getGenesisHash
// against the known genesis hashes (ADR 0002). Mainnet-beta and unknown
// clusters are refused with an error mentioning the ADR 0002 testnet-only
// enforcement. The outcome (including RPC errors) is cached for the
// lifetime of the chain value. Offline methods (NewWallet, ValidateAddress)
// deliberately do not trigger the check: wallet creation and address
// derivation stay fully offline (ADR 0006).
func (c *chain) checkGenesis(ctx context.Context) error {
	c.genesisOnce.Do(func() {
		var hash string
		if err := c.client.Call(ctx, "getGenesisHash", nil, &hash); err != nil {
			c.genesisErr = fmt.Errorf("solana: getGenesisHash: %w", err)
			return
		}
		switch hash {
		case genesisHashTestnet, genesisHashDevnet:
			// accepted cluster
		case genesisHashMainnetBeta:
			c.genesisErr = fmt.Errorf("solana: endpoint is mainnet-beta (genesis hash %s), refusing: ADR 0002 testnet-only enforcement", hash)
		default:
			c.genesisErr = fmt.Errorf("solana: unknown cluster genesis hash %q, refusing: ADR 0002 testnet-only enforcement (want testnet or devnet)", hash)
		}
	})
	return c.genesisErr
}
