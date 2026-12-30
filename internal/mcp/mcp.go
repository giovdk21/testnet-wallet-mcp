// Package mcp builds the MCP server and its tools (docs/design.md tool
// table): a local, testnet-only crypto wallet exposed to AI agents over
// stdio. Amounts cross the MCP boundary in DISPLAY units (decimal strings)
// and are converted with chains.ParseAmount/chains.FormatAmount and the
// chain's Decimals(). No tool output, log line, or error ever contains
// private key material (ADR 0003): the output structs below do not even
// have a field for it.
//
// Tool errors are returned as ordinary Go errors from the handlers; the
// go-sdk's AddTool wrapper converts them into IsError CallToolResults so
// the client LLM can see and self-correct (same pattern as the reference
// project git-broker-mcp).
package mcp

import (
	"fmt"
	"strings"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/wallet"
)

// Deps carries everything the tool handlers need.
type Deps struct {
	Store   *wallet.Store
	Config  chains.Config
	Version string

	// ChainGetter resolves a chain by ID; when nil, chains.Get(id, Config)
	// is used. Tests inject fake chains here.
	ChainGetter func(id chains.ID) (chains.Chain, error)
}

// chain resolves id via ChainGetter when set, else the default registry.
func (d *Deps) chain(id chains.ID) (chains.Chain, error) {
	if d.ChainGetter != nil {
		return d.ChainGetter(id)
	}
	return chains.Get(id, d.Config)
}

// NewServer builds the MCP server ("testnet-wallet-mcp") with all six
// wallet tools registered. The caller runs it over a transport, e.g.
// srv.Run(ctx, &gomcp.StdioTransport{}).
func NewServer(d *Deps) *gomcp.Server {
	s := gomcp.NewServer(&gomcp.Implementation{
		Name:    "testnet-wallet-mcp",
		Version: d.Version,
	}, nil)
	registerTools(s, d)
	return s
}

// registerTools registers the six binding tool names (docs/design.md).
func registerTools(s *gomcp.Server, d *Deps) {
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "list_wallets",
		Description: "List the wallets in the local testnet wallet store, optionally filtered by chain and including on-chain balances. Private keys are never returned.",
	}, ListWallets(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "create_wallet",
		Description: "Create a new testnet wallet on the given chain (tbtc, tbtc4, eth-hoodi, sol-testnet): generates a fresh random private key, derives the address, and stores the wallet in the local store. The private key is never returned.",
	}, CreateWallet(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "get_balance",
		Description: "Get the confirmed on-chain balance of a wallet, in display units and base units (sat/wei/lamport).",
	}, GetBalance(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "list_transactions",
		Description: "List recent transactions involving a wallet, newest first, with amounts and fees in display units and base units.",
	}, ListTransactions(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "deposit",
		Description: "Get the deposit address, payment URI, and one-line funding instructions for a wallet.",
	}, Deposit(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "withdraw",
		Description: "Send testnet funds from a wallet to another address on the same chain. The amount is in display units (e.g. \"0.005\"). Builds, signs locally, and broadcasts the transaction, then returns its hash and explorer URL. TESTNET ONLY — testnet coins have no monetary value.",
	}, Withdraw(d))
}

// unknownChainErr builds the short human-readable tool error for an
// unresolvable chain ID.
func unknownChainErr(id chains.ID) error {
	supported := chains.IDStrings()
	if len(supported) == 0 {
		return fmt.Errorf("unknown chain %q", string(id))
	}
	return fmt.Errorf("unknown chain %q (supported: %s)", string(id), strings.Join(supported, ", "))
}

// walletInfo builds the public view of a wallet shared by list_wallets and
// create_wallet. It deliberately has no field for the private key: key
// material never crosses the MCP boundary (ADR 0003).
func walletInfo(c chains.Chain, w *chains.Wallet) WalletInfo {
	return WalletInfo{
		ID:        w.ID,
		Chain:     string(w.Chain),
		ChainName: c.DisplayName(),
		Label:     w.Label,
		Address:   w.Address,
	}
}

// depositDetails returns the payment URI and one-line funding instructions
// for a chain (docs/design.md: bitcoin:<addr> for tbtc/tbtc4,
// ethereum:<addr> for eth-hoodi, plain <addr> for sol-testnet).
func depositDetails(id chains.ID, address string) (uri, instructions string) {
	switch id {
	case chains.IDTBTC:
		return "bitcoin:" + address, "Send testnet BTC (testnet3) to this address from a faucet or another testnet wallet."
	case chains.IDTBTC4:
		return "bitcoin:" + address, "Send testnet4 BTC (BIP-94) to this address from a faucet or another testnet4 wallet."
	case chains.IDETH:
		return "ethereum:" + address, "Send Hoodi testnet ETH to this address from a faucet or another Hoodi testnet wallet."
	case chains.IDSOL:
		return address, "Send testnet SOL to this address from a faucet or another testnet wallet."
	default:
		return address, "Send testnet funds to this address from a faucet or another testnet wallet."
	}
}
