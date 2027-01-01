// Command testnet-wallet-mcp runs a local MCP server that exposes a simple
// testnet-only crypto wallet (Bitcoin testnet3/testnet4/signet, Ethereum
// Hoodi / Sepolia / Base Sepolia, Solana testnet, Zcash testnet, Litecoin
// testnet, Dogecoin testnet) to AI agents over stdio, and offers the same
// wallet directly to a human via the cli subcommand.
//
// Invocation:
//
//	testnet-wallet-mcp [--data-dir dir] [...]         (stdio MCP server; no subcommand)
//	testnet-wallet-mcp cli <list|create|balance|txs|deposit|withdraw> [...]
//	                                                     (human-facing CLI)
//	testnet-wallet-mcp help                            (top-level usage)
//	testnet-wallet-mcp --version                       (print version and exit)
//
// See docs/design.md for the architecture and docs/adr/ for the decisions.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	// Chain packages register themselves in the default registry via init().
	_ "github.com/giovdk21/testnet-wallet-mcp/internal/chains/bitcoin"
	_ "github.com/giovdk21/testnet-wallet-mcp/internal/chains/dogecoin"
	_ "github.com/giovdk21/testnet-wallet-mcp/internal/chains/ethereum"
	_ "github.com/giovdk21/testnet-wallet-mcp/internal/chains/litecoin"
	_ "github.com/giovdk21/testnet-wallet-mcp/internal/chains/solana"
	_ "github.com/giovdk21/testnet-wallet-mcp/internal/chains/zcash"
	walletmcp "github.com/giovdk21/testnet-wallet-mcp/internal/mcp"
	"github.com/giovdk21/testnet-wallet-mcp/internal/wallet"
)

// Version is set at build time via -ldflags "-X main.Version=..."
// (GoReleaser injects the release tag); a plain go build keeps the
// "dev" default.
var Version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	// Top-level help/version work with or without an explicit subcommand.
	if len(args) > 0 {
		switch args[0] {
		case "help", "-h", "--help", "-help":
			fmt.Print(usage)
			return 0
		case "--version", "-version", "version":
			fmt.Printf("testnet-wallet-mcp %s\n", Version)
			return 0
		case "cli":
			return runCLI(args[1:], os.Stdout, os.Stderr, os.Stdin)
		}
		if args[0] != "" && args[0][0] != '-' {
			if args[0] == "serve" {
				fmt.Fprintln(os.Stderr, `unknown subcommand "serve": the MCP server runs with no subcommand — just invoke testnet-wallet-mcp (see help)`)
				return 2
			}
			fmt.Fprintf(os.Stderr, "unknown subcommand %q (want: cli, help)\n", args[0])
			return 2
		}
	}
	// No subcommand (flags only, or none): run the MCP server over stdio.
	return runServer(args)
}

// envOr returns the value of the environment variable key when set and
// non-empty, else fallback.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// runServer runs the MCP server over stdio until SIGINT/SIGTERM. The stdio
// transport owns stdout, so all logging goes to stderr.
func runServer(args []string) int {
	flags := flag.NewFlagSet("testnet-wallet-mcp", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	ef := addEndpointFlags(flags)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "testnet-wallet-mcp: unexpected argument %q after flags — subcommands come first (testnet-wallet-mcp cli <command> ...); see help\n", flags.Arg(0))
		return 2
	}

	cfg := ef.config()
	store, err := wallet.Open(filepath.Join(*ef.dataDir, "wallets.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "testnet-wallet-mcp: %v\n", err)
		return 1
	}
	srv := walletmcp.NewServer(&walletmcp.Deps{
		Store:   store,
		Config:  cfg,
		Version: Version,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "testnet-wallet-mcp %s: serving MCP over stdio (wallets: %s)\n",
		Version, filepath.Join(*ef.dataDir, "wallets.json"))
	if err := srv.Run(ctx, &gomcp.StdioTransport{}); err != nil {
		fmt.Fprintf(os.Stderr, "testnet-wallet-mcp: %v\n", err)
		return 1
	}
	return 0
}

const usage = `testnet-wallet-mcp — local MCP server exposing a testnet-only crypto wallet to AI agents,
plus a cli subcommand to drive the same wallet directly as a human.

Usage:
  testnet-wallet-mcp [--data-dir <dir>] [--mempool-url <url>]
                     [--eth-rpc-url <url>] [--eth-explorer-api <url>] [--sol-rpc-url <url>] [--zec-api-url <url>] [--ltc-api-url <url>] [--doge-api-url <url>]
                     [--eth-sepolia-rpc-url <url>] [--eth-sepolia-history-api <url>]
                     [--base-sepolia-rpc-url <url>] [--base-sepolia-explorer-api <url>]
                                                     run the MCP server over stdio (no subcommand)
  testnet-wallet-mcp cli <list|create|balance|txs|deposit|withdraw> [...]
                                                     drive the wallet directly as a human (see: cli help)
  testnet-wallet-mcp help                           show this help
  testnet-wallet-mcp --version                      print the version and exit

Supported chains: tbtc (Bitcoin testnet3), tbtc4 (Bitcoin testnet4),
btc-signet (Bitcoin signet), eth-hoodi (Ethereum Hoodi),
eth-sepolia (Ethereum Sepolia), base-sepolia (Base Sepolia),
sol-testnet (Solana testnet), zec-testnet (Zcash testnet, transparent-only),
ltc-testnet (Litecoin testnet), doge-testnet (Dogecoin testnet).

Flags (env fallback in parentheses):
  --data-dir          (TESTNET_WALLET_DATA_DIR, default ~/.testnet-wallet-mcp)
  --mempool-url       (MEMPOOL_URL, default https://mempool.space)
  --eth-rpc-url       (ETH_RPC_URL, default https://ethereum-hoodi-rpc.publicnode.com)
  --eth-explorer-api  (ETH_EXPLORER_API, default https://eth-hoodi.blockscout.com/api/v2)
  --sol-rpc-url       (SOL_RPC_URL, default https://api.testnet.solana.com)
  --zec-api-url       (ZEC_API_URL, default https://api.testnet.zecblock.com/v1)
  --ltc-api-url       (LTC_API_URL, default https://sochain.com/api/v3)
  --doge-api-url      (DOGE_API_URL, default https://doge-electrs-testnet-demo.qed.me)
  --eth-sepolia-rpc-url     (ETH_SEPOLIA_RPC_URL, default https://ethereum-sepolia.publicnode.com)
  --eth-sepolia-history-api (ETH_SEPOLIA_HISTORY_API, default https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api)
  --base-sepolia-rpc-url     (BASE_SEPOLIA_RPC_URL, default https://sepolia.base.org)
  --base-sepolia-explorer-api (BASE_SEPOLIA_EXPLORER_API, default https://base-sepolia.blockscout.com/api/v2)

WARNING: testnet only, plaintext keys stored in the data dir
(default ~/.testnet-wallet-mcp/wallets.json, mode 0600), no MFA.
See docs/adr/0002, 0003 and the README threat model before use.
`
