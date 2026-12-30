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
		Description: "List the wallets in the local testnet wallet store, optionally filtered by chain and including on-chain balances. Each wallet states its blockchain, network, and cryptocurrency explicitly (ADR 0007). Private keys are never returned.",
	}, ListWallets(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "create_wallet",
		Description: "Create a new testnet wallet on the given chain. Supported chains (chain ID = blockchain network (cryptocurrency)): " + chainListDescription(d) + ". Generates a fresh random private key, derives the address, and stores the wallet in the local store. The private key is never returned.",
	}, CreateWallet(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "get_balance",
		Description: "Get the confirmed on-chain balance of a wallet, in display units and base units of the wallet's cryptocurrency (stated in the output).",
	}, GetBalance(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "list_transactions",
		Description: "List recent transactions involving a wallet, newest first, with amounts and fees in the wallet's cryptocurrency (display units and base units).",
	}, ListTransactions(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "deposit",
		Description: "Get the deposit address, payment URI, and funding instructions for a wallet. The output and instructions state the blockchain, network, and cryptocurrency to send (ADR 0007).",
	}, Deposit(d))
	gomcp.AddTool(s, &gomcp.Tool{
		Name:        "withdraw",
		Description: "Send testnet funds from a wallet to another address on the same blockchain. The amount is in display units of the wallet's cryptocurrency (e.g. \"0.005\"), stated in the output. Builds, signs locally, and broadcasts the transaction, then returns its hash and explorer URL. TESTNET ONLY — testnet coins have no monetary value.",
	}, Withdraw(d))
}

// chainListDescription builds the "chain ID = blockchain network
// (cryptocurrency)" list for the create_wallet tool description from the
// registered chains' metadata (ADR 0007), so it stays in sync as chains
// are added. Falls back to a static list when the registry is empty
// (unit tests inject fake chains via Deps.ChainGetter).
func chainListDescription(d *Deps) string {
	var parts []string
	for _, c := range chains.All(d.Config) {
		info := c.Info()
		parts = append(parts, fmt.Sprintf("%s = %s %s (%s)", c.ID(), info.Blockchain, info.Network, info.Currency))
	}
	if len(parts) == 0 {
		return "tbtc = Bitcoin testnet3 (TBTC); tbtc4 = Bitcoin testnet4 (TBTC); eth-hoodi = Ethereum Hoodi (ETH); sol-testnet = Solana testnet (SOL)"
	}
	return strings.Join(parts, "; ")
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
// material never crosses the MCP boundary (ADR 0003). Blockchain, network,
// and cryptocurrency metadata is included per ADR 0007.
func walletInfo(c chains.Chain, w *chains.Wallet) WalletInfo {
	meta := c.Info()
	return WalletInfo{
		ID:           w.ID,
		Chain:        string(w.Chain),
		ChainName:    c.DisplayName(),
		Blockchain:   meta.Blockchain,
		Network:      meta.Network,
		Currency:     meta.Currency,
		CurrencyName: meta.CurrencyName,
		Label:        w.Label,
		Address:      w.Address,
	}
}

// depositDetails returns the payment URI and one-line funding instructions
// for a chain. The instructions name the blockchain, network, and
// cryptocurrency explicitly (ADR 0007); the URI scheme is per chain family
// (docs/design.md: bitcoin:<addr> for the Bitcoin chains, ethereum:<addr>
// for the EVM chains, plain <addr> for sol-testnet).
func depositDetails(c chains.Chain, address string) (uri, instructions string) {
	info := c.Info()
	instructions = fmt.Sprintf("Send %s (%s) on %s %s to this address from a faucet or another %s wallet.",
		info.CurrencyName, info.Currency, info.Blockchain, info.Network, info.Network)
	switch c.ID() {
	case chains.IDTBTC, chains.IDTBTC4, chains.IDBTCSIGNET:
		return "bitcoin:" + address, instructions
	case chains.IDETH, chains.IDETHSEP, chains.IDBASESEP:
		return "ethereum:" + address, instructions
	case chains.IDZEC:
		return "zcash:" + address, instructions // ZIP-321 payment URI scheme
	case chains.IDLTC:
		return "litecoin:" + address, instructions
	case chains.IDDOGE:
		return "dogecoin:" + address, instructions
	default:
		return address, instructions
	}
}
