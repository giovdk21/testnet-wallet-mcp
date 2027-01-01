package main

import (
	"flag"
	"os"
	"path/filepath"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
)

// endpointFlags holds the flag pointers shared by the MCP server (no
// subcommand) and the cli subcommand: the data directory and every chain
// endpoint override (env fallbacks in parentheses, see docs/design.md).
// Registering them in one place keeps both front ends configurable
// identically.
type endpointFlags struct {
	dataDir                *string
	mempoolURL             *string
	ethRPCURL              *string
	ethExplorerAPI         *string
	ethSepoliaRPCURL       *string
	ethSepoliaHistoryAPI   *string
	baseSepoliaRPCURL      *string
	baseSepoliaExplorerAPI *string
	solRPCURL              *string
	zecAPIURL              *string
	ltcAPIURL              *string
	dogeAPIURL             *string
}

// addEndpointFlags registers the shared flags on fs and returns their
// pointers; the values are populated by fs.Parse.
func addEndpointFlags(fs *flag.FlagSet) *endpointFlags {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	f := &endpointFlags{}
	f.dataDir = fs.String("data-dir", envOr("TESTNET_WALLET_DATA_DIR", filepath.Join(home, ".testnet-wallet-mcp")),
		"directory holding wallets.json (env TESTNET_WALLET_DATA_DIR; default ~/.testnet-wallet-mcp)")
	f.mempoolURL = fs.String("mempool-url", envOr("MEMPOOL_URL", "https://mempool.space"),
		"base URL of the mempool.space-compatible API for Bitcoin testnet3/4 (env MEMPOOL_URL)")
	f.ethRPCURL = fs.String("eth-rpc-url", envOr("ETH_RPC_URL", "https://ethereum-hoodi-rpc.publicnode.com"),
		"Ethereum Hoodi JSON-RPC endpoint (env ETH_RPC_URL)")
	f.ethExplorerAPI = fs.String("eth-explorer-api", envOr("ETH_EXPLORER_API", "https://eth-hoodi.blockscout.com/api/v2"),
		"Ethereum Hoodi Blockscout v2 API base (env ETH_EXPLORER_API)")
	f.ethSepoliaRPCURL = fs.String("eth-sepolia-rpc-url", envOr("ETH_SEPOLIA_RPC_URL", "https://ethereum-sepolia.publicnode.com"),
		"Ethereum Sepolia JSON-RPC endpoint (env ETH_SEPOLIA_RPC_URL)")
	f.ethSepoliaHistoryAPI = fs.String("eth-sepolia-history-api", envOr("ETH_SEPOLIA_HISTORY_API", "https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api"),
		"Ethereum Sepolia history API base, Etherscan-compatible (env ETH_SEPOLIA_HISTORY_API)")
	f.baseSepoliaRPCURL = fs.String("base-sepolia-rpc-url", envOr("BASE_SEPOLIA_RPC_URL", "https://sepolia.base.org"),
		"Base Sepolia JSON-RPC endpoint (env BASE_SEPOLIA_RPC_URL)")
	f.baseSepoliaExplorerAPI = fs.String("base-sepolia-explorer-api", envOr("BASE_SEPOLIA_EXPLORER_API", "https://base-sepolia.blockscout.com/api/v2"),
		"Base Sepolia Blockscout v2 API base (env BASE_SEPOLIA_EXPLORER_API)")
	f.solRPCURL = fs.String("sol-rpc-url", envOr("SOL_RPC_URL", "https://api.testnet.solana.com"),
		"Solana cluster JSON-RPC endpoint (env SOL_RPC_URL; use https://api.devnet.solana.com for devnet)")
	f.zecAPIURL = fs.String("zec-api-url", envOr("ZEC_API_URL", "https://api.testnet.zecblock.com/v1"),
		"Zcash testnet explorer API base (env ZEC_API_URL)")
	f.ltcAPIURL = fs.String("ltc-api-url", envOr("LTC_API_URL", "https://sochain.com/api/v3"),
		"Litecoin testnet API base (env LTC_API_URL)")
	f.dogeAPIURL = fs.String("doge-api-url", envOr("DOGE_API_URL", "https://doge-electrs-testnet-demo.qed.me"),
		"Dogecoin testnet API base (env DOGE_API_URL)")
	return f
}

// config builds the chains.Config from the parsed flag values.
func (f *endpointFlags) config() chains.Config {
	return chains.Config{
		MempoolBaseURL:         *f.mempoolURL,
		ETHRPCURL:              *f.ethRPCURL,
		ETHExplorerAPI:         *f.ethExplorerAPI,
		SOLRPCURL:              *f.solRPCURL,
		ZECAPIURL:              *f.zecAPIURL,
		ETHSepoliaRPCURL:       *f.ethSepoliaRPCURL,
		ETHSepoliaHistoryAPI:   *f.ethSepoliaHistoryAPI,
		BaseSepoliaRPCURL:      *f.baseSepoliaRPCURL,
		BaseSepoliaExplorerAPI: *f.baseSepoliaExplorerAPI,
		LTCAPIURL:              *f.ltcAPIURL,
		DOGEAPIURL:             *f.dogeAPIURL,
	}
}
