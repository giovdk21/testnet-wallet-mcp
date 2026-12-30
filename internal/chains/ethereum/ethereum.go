// Package ethereum implements the chains.Chain contract for EVM test
// networks: Ethereum Hoodi (chain ID 560048, registry ID "eth-hoodi"),
// Ethereum Sepolia (11155111, "eth-sepolia"), and Base Sepolia (84532,
// "base-sepolia") — one implementation, parameterized by Network (ADR 0009).
// Plain ETH transfers only (no contract calls) in v1: EIP-1559 typed
// transactions are signed locally with secp256k1 and broadcast over public
// JSON-RPC, with transaction history from keyless explorer APIs (ADR 0006):
// Blockscout v2 or Etherscan-compatible (Routescan), per network. Each
// network's endpoint chain ID is verified against its own expected value on
// first use — ADR 0002 testnet-only enforcement turns a misconfigured (e.g.
// mainnet) endpoint into a loud error.
package ethereum

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	enc "github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
	"github.com/giovdk21/testnet-wallet-mcp/internal/rpc"
)

// HistoryAPI identifies the transaction-history API flavor of a Network
// (ADR 0009). Balance and sending always use JSON-RPC; only history uses
// the explorer API.
type HistoryAPI int

const (
	// HistoryBlockscout is the Blockscout v2 API:
	// GET <base>/addresses/{addr}/transactions.
	HistoryBlockscout HistoryAPI = iota
	// HistoryEtherscan is the Etherscan-compatible API (served keyless by
	// Routescan): GET <base>?module=account&action=txlist&address=….
	HistoryEtherscan
)

// Network describes one EVM test network: everything about the chain that
// differs between Hoodi, Sepolia, and Base Sepolia (ADR 0009).
type Network struct {
	// ID is the registry chain ID (e.g. chains.IDETHSEP).
	ID chains.ID
	// ChainID is the EVM chain ID used in transaction signing and the
	// ADR 0002 endpoint check (e.g. 11155111 for Sepolia).
	ChainID uint64
	// DisplayName is the human-readable network name.
	DisplayName string
	// Info is the static chain metadata carried by tool outputs (ADR 0007).
	Info chains.ChainInfo
	// DefaultRPCURL is the public JSON-RPC endpoint used when the
	// configured RPC URL is empty (ADR 0006).
	DefaultRPCURL string
	// DefaultHistoryAPI is the keyless history API base used when the
	// configured history API URL is empty.
	DefaultHistoryAPI string
	// HistoryFlavor is the response shape of the history API.
	HistoryFlavor HistoryAPI
	// ExplorerTxBase is the human-facing explorer tx URL prefix.
	ExplorerTxBase string
}

// Supported networks (ADR 0009). Endpoint values were verified live on
// 2026-12-30; see the ADR for the verification record.
var (
	// Hoodi is Ethereum Hoodi (chain ID 560048) — the original network.
	Hoodi = Network{
		ID:          chains.IDETH,
		ChainID:     560048,
		DisplayName: "Ethereum Hoodi",
		Info: chains.ChainInfo{
			Blockchain: "Ethereum", Network: "Hoodi",
			Currency: "ETH", CurrencyName: "Testnet ETH",
		},
		DefaultRPCURL:     "https://ethereum-hoodi-rpc.publicnode.com",
		DefaultHistoryAPI: "https://eth-hoodi.blockscout.com/api/v2",
		HistoryFlavor:     HistoryBlockscout,
		ExplorerTxBase:    "https://hoodi.etherscan.io/tx/",
	}
	// Sepolia is Ethereum Sepolia (chain ID 11155111). History comes from
	// the keyless Routescan Etherscan-compatible API because
	// eth-sepolia.blockscout.com refuses non-browser clients (HTTP 403).
	Sepolia = Network{
		ID:          chains.IDETHSEP,
		ChainID:     11155111,
		DisplayName: "Ethereum Sepolia",
		Info: chains.ChainInfo{
			Blockchain: "Ethereum", Network: "Sepolia",
			Currency: "ETH", CurrencyName: "Sepolia testnet ETH",
		},
		DefaultRPCURL:     "https://ethereum-sepolia.publicnode.com",
		DefaultHistoryAPI: "https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api",
		HistoryFlavor:     HistoryEtherscan,
		ExplorerTxBase:    "https://sepolia.etherscan.io/tx/",
	}
	// BaseSepolia is Base Sepolia (chain ID 84532), the Base L2 testnet.
	BaseSepolia = Network{
		ID:          chains.IDBASESEP,
		ChainID:     84532,
		DisplayName: "Base Sepolia",
		Info: chains.ChainInfo{
			Blockchain: "Base", Network: "Sepolia",
			Currency: "ETH", CurrencyName: "Base Sepolia testnet ETH",
		},
		DefaultRPCURL:     "https://sepolia.base.org",
		DefaultHistoryAPI: "https://base-sepolia.blockscout.com/api/v2",
		HistoryFlavor:     HistoryBlockscout,
		ExplorerTxBase:    "https://sepolia.basescan.org/tx/",
	}
)

// gasLimitPlainTransfer is the gas consumed by a plain ETH transfer.
const gasLimitPlainTransfer = 21000

// chain implements chains.Chain for one EVM test network.
type chain struct {
	network    Network
	rpcClient  *rpc.Client
	historyAPI string

	chainIDOnce sync.Once
	chainIDErr  error
}

// New returns a chains.Chain for the given network. An empty rpcURL defaults
// to the network's public JSON-RPC endpoint; an empty historyAPI defaults to
// the network's keyless history API (ADR 0006, ADR 0009).
func New(n Network, rpcURL, historyAPI string) chains.Chain {
	return newChain(n, rpcURL, historyAPI)
}

func newChain(n Network, rpcURL, historyAPI string) *chain {
	if rpcURL == "" {
		rpcURL = n.DefaultRPCURL
	}
	if historyAPI == "" {
		historyAPI = n.DefaultHistoryAPI
	}
	return &chain{
		network:    n,
		rpcClient:  rpc.New(rpcURL),
		historyAPI: strings.TrimRight(historyAPI, "/"),
	}
}

func init() {
	chains.RegisterFactory(chains.IDETH, func(cfg chains.Config) chains.Chain {
		return New(Hoodi, cfg.ETHRPCURL, cfg.ETHExplorerAPI)
	})
	chains.RegisterFactory(chains.IDETHSEP, func(cfg chains.Config) chains.Chain {
		return New(Sepolia, cfg.ETHSepoliaRPCURL, cfg.ETHSepoliaHistoryAPI)
	})
	chains.RegisterFactory(chains.IDBASESEP, func(cfg chains.Config) chains.Chain {
		return New(BaseSepolia, cfg.BaseSepoliaRPCURL, cfg.BaseSepoliaExplorerAPI)
	})
}

// ID returns the chain identifier.
func (c *chain) ID() chains.ID { return c.network.ID }

// DisplayName is the human-readable network name.
func (c *chain) DisplayName() string { return c.network.DisplayName }

// Info returns the static chain metadata (ADR 0007).
func (c *chain) Info() chains.ChainInfo { return c.network.Info }

// Decimals is 18: the display unit is ETH, the base unit is wei.
func (c *chain) Decimals() int { return 18 }

// ExplorerTxURL returns the human-facing explorer URL for a tx hash.
func (c *chain) ExplorerTxURL(txHash string) string { return c.network.ExplorerTxBase + txHash }

// NewWallet generates a fresh random 32-byte private key and derives its
// address (ADR 0005): keccak256 of the uncompressed pubkey without the 0x04
// prefix, last 20 bytes, EIP-55 checksummed. Wallet.ID is left empty; the
// store assigns it.
func (c *chain) NewWallet(label string) (*chains.Wallet, error) {
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return nil, fmt.Errorf("generate private key: %w", err)
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	address, err := deriveAddress(priv)
	if err != nil {
		return nil, err
	}
	return &chains.Wallet{
		Chain:         c.network.ID,
		Label:         label,
		Address:       address,
		PrivateKeyHex: hexString(priv.Serialize()),
		CreatedAt:     time.Now().UTC(),
	}, nil
}

// deriveAddress returns the EIP-55 checksummed address for priv:
// keccak256(uncompressed pubkey without 0x04 prefix)[12:].
func deriveAddress(priv *secp256k1.PrivateKey) (string, error) {
	pub := priv.PubKey().SerializeUncompressed() // 0x04 || X(32) || Y(32)
	hash := enc.Keccak256(pub[1:])
	return checksumAddress(hash[len(hash)-20:])
}

// checksumAddress returns the EIP-55 checksummed form of a 20-byte address.
func checksumAddress(addr20 []byte) (string, error) {
	sum, err := enc.EIP55Checksum("0x" + hexString(addr20))
	if err != nil {
		return "", fmt.Errorf("eip-55 checksum: %w", err)
	}
	if !strings.HasPrefix(sum, "0x") && !strings.HasPrefix(sum, "0X") {
		sum = "0x" + sum
	}
	return sum, nil
}

// ValidateAddress accepts 0x-prefixed addresses of exactly 40 hex chars in
// any case. All-lowercase and all-uppercase forms are accepted as-is;
// mixed-case forms must carry a valid EIP-55 checksum.
func (c *chain) ValidateAddress(address string) error {
	if !strings.HasPrefix(address, "0x") && !strings.HasPrefix(address, "0X") {
		return fmt.Errorf("invalid ethereum address %q: missing 0x prefix", address)
	}
	hex := address[2:]
	if len(hex) != 40 {
		return fmt.Errorf("invalid ethereum address %q: want 40 hex chars after 0x, got %d", address, len(hex))
	}
	if !isHexString(hex) {
		return fmt.Errorf("invalid ethereum address %q: non-hex character", address)
	}
	if hex == strings.ToLower(hex) || hex == strings.ToUpper(hex) {
		return nil // single case: no checksum to verify
	}
	sum, err := enc.EIP55Checksum("0x" + hex)
	if err != nil {
		return fmt.Errorf("invalid ethereum address %q: %w", address, err)
	}
	if stripHexPrefix(sum) != hex {
		return fmt.Errorf("invalid ethereum address %q: EIP-55 checksum mismatch", address)
	}
	return nil
}

// checkChainID verifies on first use, lazily and cached per instance, that
// the configured endpoint really serves this network: eth_chainId must equal
// the network's expected EVM chain ID. Any other value — including Ethereum
// mainnet (1) — is refused: ADR 0002 testnet-only enforcement turns a
// misconfigured endpoint into a loud error instead of silent mainnet usage.
func (c *chain) checkChainID(ctx context.Context) error {
	c.chainIDOnce.Do(func() {
		var idHex string
		if err := c.rpcClient.Call(ctx, "eth_chainId", []any{}, &idHex); err != nil {
			c.chainIDErr = fmt.Errorf("chain ID check (ADR 0002 testnet-only enforcement): eth_chainId: %w", err)
			return
		}
		id, err := hexQuantity(idHex)
		if err != nil {
			c.chainIDErr = fmt.Errorf("chain ID check (ADR 0002 testnet-only enforcement): unparsable eth_chainId result %q: %w", idHex, err)
			return
		}
		if id.Cmp(new(big.Int).SetUint64(c.network.ChainID)) != 0 {
			c.chainIDErr = fmt.Errorf("chain ID check (ADR 0002 testnet-only enforcement): endpoint reports chain ID %s (%s), want %s %d (0x%x)",
				id, idHex, c.network.DisplayName, c.network.ChainID, c.network.ChainID)
			return
		}
	})
	return c.chainIDErr
}

// hexQuantity parses a JSON-RPC hex quantity (e.g. "0x88bb0") into a
// big.Int. Quantities may have an odd number of hex digits, so this does
// not go through enc.HexDecode (which requires even length).
func hexQuantity(s string) (*big.Int, error) {
	t := stripHexPrefix(strings.TrimSpace(s))
	if t == "" {
		return nil, fmt.Errorf("empty hex quantity")
	}
	n, ok := new(big.Int).SetString(t, 16)
	if !ok {
		return nil, fmt.Errorf("invalid hex quantity %q", s)
	}
	return n, nil
}

// decQuantity parses a decimal string (Blockscout amounts) into a
// non-negative big.Int.
func decQuantity(s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(strings.TrimSpace(s), 10)
	if !ok {
		return nil, fmt.Errorf("invalid decimal quantity %q", s)
	}
	if n.Sign() < 0 {
		return nil, fmt.Errorf("negative decimal quantity %q", s)
	}
	return n, nil
}

// hexString hex-encodes b without a 0x prefix, tolerating either HexEncode
// prefix convention.
func hexString(b []byte) string {
	return stripHexPrefix(enc.HexEncode(b))
}

func stripHexPrefix(s string) string {
	s = strings.TrimPrefix(s, "0x")
	return strings.TrimPrefix(s, "0X")
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case '0' <= r && r <= '9':
		case 'a' <= r && r <= 'f':
		case 'A' <= r && r <= 'F':
		default:
			return false
		}
	}
	return true
}

// isEmptyCode reports whether an eth_getCode result means "no contract code"
// ("0x", possibly zero-padded).
func isEmptyCode(code string) bool {
	t := stripHexPrefix(strings.ToLower(strings.TrimSpace(code)))
	if t == "" {
		return true
	}
	n, ok := new(big.Int).SetString(t, 16)
	return ok && n.Sign() == 0
}
