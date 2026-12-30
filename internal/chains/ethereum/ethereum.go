// Package ethereum implements the chains.Chain contract for Ethereum Hoodi
// (chain ID 560048, registry ID "eth-hoodi"). Plain ETH transfers only (no
// contract calls) in v1: EIP-1559 typed transactions are signed locally with
// secp256k1 and broadcast over public JSON-RPC, with transaction history
// from the keyless Blockscout v2 API (ADR 0006). The endpoint's chain ID is
// verified against 560048 on first use — ADR 0002 testnet-only enforcement
// turns a misconfigured (e.g. mainnet) endpoint into a loud error.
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

const (
	// ChainID is the Ethereum Hoodi network chain ID (0x88bb0).
	ChainID = 560048

	// defaultRPCURL is the public Hoodi JSON-RPC endpoint (ADR 0006).
	defaultRPCURL = "https://ethereum-hoodi-rpc.publicnode.com"
	// defaultExplorerAPI is the keyless Blockscout v2 API base for Hoodi.
	defaultExplorerAPI = "https://eth-hoodi.blockscout.com/api/v2"
	// explorerTxBase is the human-facing explorer used for transaction URLs.
	explorerTxBase = "https://hoodi.etherscan.io/tx/"

	// gasLimitPlainTransfer is the gas consumed by a plain ETH transfer.
	gasLimitPlainTransfer = 21000
)

// chain implements chains.Chain for Ethereum Hoodi.
type chain struct {
	rpcClient   *rpc.Client
	explorerAPI string

	chainIDOnce sync.Once
	chainIDErr  error
}

// New returns a chains.Chain for Ethereum Hoodi. An empty rpcURL defaults to
// the public Hoodi JSON-RPC endpoint; an empty explorerAPI defaults to the
// Hoodi Blockscout v2 API (ADR 0006).
func New(rpcURL, explorerAPI string) chains.Chain {
	return newChain(rpcURL, explorerAPI)
}

func newChain(rpcURL, explorerAPI string) *chain {
	if rpcURL == "" {
		rpcURL = defaultRPCURL
	}
	if explorerAPI == "" {
		explorerAPI = defaultExplorerAPI
	}
	return &chain{
		rpcClient:   rpc.New(rpcURL),
		explorerAPI: strings.TrimRight(explorerAPI, "/"),
	}
}

func init() {
	chains.RegisterFactory(chains.IDETH, func(cfg chains.Config) chains.Chain {
		return New(cfg.ETHRPCURL, cfg.ETHExplorerAPI)
	})
}

// ID returns the chain identifier.
func (c *chain) ID() chains.ID { return chains.IDETH }

// DisplayName is the human-readable network name.
func (c *chain) DisplayName() string { return "Ethereum Hoodi" }

// Info returns the static chain metadata (ADR 0007).
func (c *chain) Info() chains.ChainInfo {
	return chains.ChainInfo{Blockchain: "Ethereum", Network: "Hoodi", Currency: "ETH", CurrencyName: "Testnet ETH"}
}

// Decimals is 18: the display unit is ETH, the base unit is wei.
func (c *chain) Decimals() int { return 18 }

// ExplorerTxURL returns the human-facing explorer URL for a tx hash.
func (c *chain) ExplorerTxURL(txHash string) string { return explorerTxBase + txHash }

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
		Chain:         chains.IDETH,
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
// the configured endpoint really serves Ethereum Hoodi: eth_chainId must
// equal 560048 (0x88bb0). Any other value is refused — ADR 0002 testnet-only
// enforcement turns a misconfigured (e.g. mainnet) endpoint into a loud
// error instead of silent mainnet usage.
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
		if id.Cmp(new(big.Int).SetUint64(ChainID)) != 0 {
			c.chainIDErr = fmt.Errorf("chain ID check (ADR 0002 testnet-only enforcement): endpoint reports chain ID %s (%s), want Ethereum Hoodi %d (0x%x)", id, idHex, ChainID, ChainID)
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
