package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	walletcli "github.com/giovdk21/testnet-wallet-mcp/internal/cli"
	"github.com/giovdk21/testnet-wallet-mcp/internal/wallet"
	"github.com/giovdk21/testnet-wallet-mcp/internal/walletops"
)

// runCLI runs the human-facing `cli` subcommand:
//
//	testnet-wallet-mcp cli <list|create|balance|txs|deposit|withdraw> [flags]
//
// Exit codes: 0 success, 1 operation error, 2 usage error. Results go to
// stdout; prompts and errors go to stderr, so --json keeps stdout
// machine-clean. All validation and output shaping is delegated to
// internal/cli over internal/walletops — the same code path the MCP tools
// use.
func runCLI(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, cliUsage)
		return 2
	}
	sub := args[0]
	rest := args[1:]
	if sub == "help" || sub == "-h" || sub == "--help" {
		fmt.Fprint(stdout, cliUsage)
		return 0
	}

	// A single leading positional argument (chain ID or wallet ID) may
	// precede the flags: `cli create tbtc --label x`, `cli balance tbtc-1`.
	var positional string
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		positional = rest[0]
		rest = rest[1:]
	}

	fs := flag.NewFlagSet("cli "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	ef := addEndpointFlags(fs)
	var (
		jsonOut        bool
		chain          string
		label          string
		walletID       string
		to             string
		amount         string
		limit          int
		includeBalance bool
		yes            bool
	)
	fs.BoolVar(&jsonOut, "json", false, "emit the operation's JSON output (same structs as the MCP tools) instead of human-readable text")
	switch sub {
	case "list":
		fs.StringVar(&chain, "chain", "", "filter by chain ID (default: all chains)")
		fs.BoolVar(&includeBalance, "balance", false, "fetch the confirmed on-chain balance for each wallet (requires network access)")
	case "create":
		fs.StringVar(&chain, "chain", "", "chain ID to create the wallet on (or pass it as the positional argument)")
		fs.StringVar(&label, "label", "", "optional human-readable label for the wallet")
	case "balance":
		fs.StringVar(&walletID, "wallet", "", "wallet ID, e.g. tbtc-1 (or pass it as the positional argument)")
	case "txs":
		fs.StringVar(&walletID, "wallet", "", "wallet ID, e.g. tbtc-1 (or pass it as the positional argument)")
		fs.IntVar(&limit, "limit", 10, "maximum transactions to return (default 10, capped at 50)")
	case "deposit":
		fs.StringVar(&walletID, "wallet", "", "wallet ID, e.g. tbtc-1 (or pass it as the positional argument)")
	case "withdraw":
		fs.StringVar(&walletID, "wallet", "", "wallet ID to send from, e.g. tbtc-1 (or pass it as the positional argument)")
		fs.StringVar(&to, "to", "", "recipient address on the same chain (required)")
		fs.StringVar(&amount, "amount", "", "amount in display units of the wallet's currency, e.g. 0.005 (required)")
		fs.BoolVar(&yes, "yes", false, "skip the interactive confirmation prompt")
	default:
		fmt.Fprintf(stderr, "unknown cli subcommand %q (want: list, create, balance, txs, deposit, withdraw, help)\n", sub)
		return 2
	}
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "cli %s: unexpected arguments: %s\n", sub, strings.Join(fs.Args(), " "))
		return 2
	}

	// The positional argument fills the subcommand's primary identifier
	// when the corresponding flag was not given.
	switch sub {
	case "list", "create":
		if chain == "" {
			chain = positional
		}
	default:
		if walletID == "" {
			walletID = positional
		}
	}

	var missing []string
	switch sub {
	case "create":
		if chain == "" {
			missing = append(missing, "chain ID (--chain <id> or a positional chain ID)")
		}
	case "balance", "txs", "deposit":
		if walletID == "" {
			missing = append(missing, "wallet ID (--wallet <id> or a positional wallet ID)")
		}
	case "withdraw":
		if walletID == "" {
			missing = append(missing, "wallet ID (--wallet <id> or a positional wallet ID)")
		}
		if to == "" {
			missing = append(missing, "--to <address>")
		}
		if amount == "" {
			missing = append(missing, "--amount <display units>")
		}
	}
	if len(missing) > 0 {
		fmt.Fprintf(stderr, "cli %s: missing required: %s\n", sub, strings.Join(missing, ", "))
		return 2
	}

	store, err := wallet.Open(filepath.Join(*ef.dataDir, "wallets.json"))
	if err != nil {
		fmt.Fprintf(stderr, "testnet-wallet-mcp cli %s: %v\n", sub, err)
		return 1
	}
	d := &walletcli.Deps{
		Ops:    &walletops.Deps{Store: store, Config: ef.config()},
		Stdout: stdout,
		Stderr: stderr,
		Stdin:  stdin,
	}
	ctx := context.Background()
	switch sub {
	case "list":
		err = walletcli.List(ctx, d, chain, includeBalance, jsonOut)
	case "create":
		err = walletcli.Create(ctx, d, chain, label, jsonOut)
	case "balance":
		err = walletcli.Balance(ctx, d, walletID, jsonOut)
	case "txs":
		err = walletcli.Transactions(ctx, d, walletID, limit, jsonOut)
	case "deposit":
		err = walletcli.Deposit(ctx, d, walletID, jsonOut)
	case "withdraw":
		err = walletcli.Withdraw(ctx, d, walletID, to, amount, yes, jsonOut)
	}
	if err != nil {
		fmt.Fprintf(stderr, "testnet-wallet-mcp cli %s: %v\n", sub, err)
		return 1
	}
	return 0
}

const cliUsage = `testnet-wallet-mcp cli — drive the testnet wallet directly as a human (no LLM).

Usage:
  testnet-wallet-mcp cli list     [--chain <id>] [--balance] [--json] [endpoint flags]
  testnet-wallet-mcp cli create   <chain> [--label <label>] [--json] [endpoint flags]
  testnet-wallet-mcp cli balance  <wallet-id> [--json] [endpoint flags]
  testnet-wallet-mcp cli txs      <wallet-id> [--limit <n>] [--json] [endpoint flags]
  testnet-wallet-mcp cli deposit  <wallet-id> [--json] [endpoint flags]
  testnet-wallet-mcp cli withdraw <wallet-id> --to <address> --amount <amount> [--yes] [--json] [endpoint flags]
  testnet-wallet-mcp cli help     show this help

The chain ID (list, create) or wallet ID (balance, txs, deposit, withdraw)
may be passed as the first positional argument or via --chain/--wallet.
Amounts are in display units of the wallet's currency (e.g. 0.005); outputs
state blockchain, network, and cryptocurrency explicitly (ADR 0007), with
base units shown alongside. --json emits the same output structs as the
MCP tools. withdraw echoes the validated operation (from, to, amount,
chain) and requires typing 'yes' unless --yes is given. Private keys are
never printed. TESTNET ONLY (ADR 0002); plaintext keys in the data dir
(ADR 0003).

Endpoint flags (env fallback in parentheses), same as the MCP server:
  --data-dir          (TESTNET_WALLET_DATA_DIR, default ~/.testnet-wallet-mcp)
  --mempool-url       (MEMPOOL_URL, default https://mempool.space)
  --eth-rpc-url       (ETH_RPC_URL)
  --eth-explorer-api  (ETH_EXPLORER_API)
  --eth-sepolia-rpc-url     (ETH_SEPOLIA_RPC_URL)
  --eth-sepolia-history-api (ETH_SEPOLIA_HISTORY_API)
  --base-sepolia-rpc-url     (BASE_SEPOLIA_RPC_URL)
  --base-sepolia-explorer-api (BASE_SEPOLIA_EXPLORER_API)
  --sol-rpc-url       (SOL_RPC_URL)
  --zec-api-url       (ZEC_API_URL)
  --ltc-api-url       (LTC_API_URL)
  --doge-api-url      (DOGE_API_URL)
`
