// Command testnet-wallet-mcp runs a local MCP server that exposes a simple
// testnet-only crypto wallet (Bitcoin testnet3/testnet4, Ethereum Hoodi,
// Solana testnet) to AI agents over stdio.
//
// Subcommands:
//
//	testnet-wallet-mcp serve [--data-dir dir] [...]   (default; stdio MCP server)
//	testnet-wallet-mcp help                            (top-level usage)
//	testnet-wallet-mcp --version                       (print version and exit)
//
// See docs/design.md for the architecture and docs/adr/ for the decisions.
package main

import (
	"fmt"
	"os"
)

// Version is set at build time via -ldflags "-X main.Version=..."
// (GoReleaser injects the release tag); a plain go build keeps the
// "dev" default.
var Version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cmd := "serve"
	if len(args) > 0 && args[0] != "" && args[0][0] != '-' {
		cmd = args[0]
		args = args[1:]
	}
	switch cmd {
	case "serve":
		// TODO(implementation): wire the MCP server (internal/mcp) with the
		// wallet store and chain registry; see docs/design.md.
		fmt.Fprintln(os.Stderr, "testnet-wallet-mcp: serve is not implemented yet (see docs/design.md)")
		return 1
	case "help", "-h", "--help", "-help":
		fmt.Print(usage)
		return 0
	case "--version", "-version", "version":
		fmt.Printf("testnet-wallet-mcp %s\n", Version)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (want: serve, help)\n", cmd)
		return 2
	}
}

const usage = `testnet-wallet-mcp — local MCP server exposing a testnet-only crypto wallet to AI agents.

Usage:
  testnet-wallet-mcp [serve] [--data-dir <dir>]     run the MCP server over stdio (serve is the default)
  testnet-wallet-mcp help                           show this help
  testnet-wallet-mcp --version                      print the version and exit

Supported chains: tbtc (Bitcoin testnet3), tbtc4 (Bitcoin testnet4),
eth-hoodi (Ethereum Hoodi), sol-testnet (Solana testnet).

WARNING: testnet only, plaintext keys stored in the data dir
(default ~/.testnet-wallet-mcp/wallets.json, mode 0600), no MFA.
See docs/adr/0002, 0003 and the README threat model before use.
`
