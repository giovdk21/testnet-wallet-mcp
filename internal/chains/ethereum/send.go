package ethereum

import (
	"context"
	"fmt"
	"math/big"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	enc "github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// Send builds, signs locally, and broadcasts a plain ETH transfer of
// amountBase wei (decimal string) from w to address `to`, returning the
// broadcast transaction hash. The transaction is an EIP-1559 (type 2)
// typed transaction with empty data and an empty access list; contract
// targets are rejected (plain ETH transfers only in v1).
func (c *chain) Send(ctx context.Context, w *chains.Wallet, to string, amountBase string) (string, error) {
	if err := c.checkChainID(ctx); err != nil {
		return "", err
	}
	if w == nil {
		return "", fmt.Errorf("send: nil wallet")
	}
	if err := c.ValidateAddress(to); err != nil {
		return "", fmt.Errorf("send: invalid recipient: %w", err)
	}
	amount, err := decQuantity(amountBase)
	if err != nil {
		return "", fmt.Errorf("send: invalid amount: %w", err)
	}
	keyBytes, err := enc.HexDecode(w.PrivateKeyHex)
	if err != nil {
		return "", fmt.Errorf("send: decode wallet private key: %w", err)
	}
	if len(keyBytes) != 32 {
		return "", fmt.Errorf("send: wallet private key must be 32 bytes, got %d", len(keyBytes))
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	toBytes, err := enc.HexDecode(to)
	if err != nil {
		return "", fmt.Errorf("send: decode recipient address: %w", err)
	}
	if len(toBytes) != 20 {
		return "", fmt.Errorf("send: recipient address must be 20 bytes, got %d", len(toBytes))
	}

	// 1. Reject contract targets: eth_getCode must be empty.
	var code string
	if err := c.rpcClient.Call(ctx, "eth_getCode", []any{to, "latest"}, &code); err != nil {
		return "", fmt.Errorf("send: eth_getCode %s: %w", to, err)
	}
	if !isEmptyCode(code) {
		return "", fmt.Errorf("send: recipient %s is a contract (code %s): plain ETH transfers only in v1", to, code)
	}

	// 2. Nonce (pending, so consecutive sends don't collide).
	var hexNonce string
	if err := c.rpcClient.Call(ctx, "eth_getTransactionCount", []any{w.Address, "pending"}, &hexNonce); err != nil {
		return "", fmt.Errorf("send: eth_getTransactionCount: %w", err)
	}
	nonceBig, err := hexQuantity(hexNonce)
	if err != nil {
		return "", fmt.Errorf("send: eth_getTransactionCount: %w", err)
	}
	if !nonceBig.IsUint64() {
		return "", fmt.Errorf("send: nonce %s overflows uint64", nonceBig)
	}
	nonce := nonceBig.Uint64()

	// 3. EIP-1559 fees: priority from eth_maxPriorityFeePerGas, base fee
	// from the latest block; maxFee = 2*baseFee + priority.
	var hexPriority string
	if err := c.rpcClient.Call(ctx, "eth_maxPriorityFeePerGas", []any{}, &hexPriority); err != nil {
		return "", fmt.Errorf("send: eth_maxPriorityFeePerGas: %w", err)
	}
	priority, err := hexQuantity(hexPriority)
	if err != nil {
		return "", fmt.Errorf("send: eth_maxPriorityFeePerGas: %w", err)
	}
	var block struct {
		BaseFeePerGas string `json:"baseFeePerGas"`
	}
	if err := c.rpcClient.Call(ctx, "eth_getBlockByNumber", []any{"latest", false}, &block); err != nil {
		return "", fmt.Errorf("send: eth_getBlockByNumber: %w", err)
	}
	baseFee, err := hexQuantity(block.BaseFeePerGas)
	if err != nil {
		return "", fmt.Errorf("send: eth_getBlockByNumber: baseFeePerGas: %w", err)
	}
	maxFee := new(big.Int).Add(new(big.Int).Mul(baseFee, big.NewInt(2)), priority)

	// 4. Balance check: balance >= amount + gasLimit*maxFee.
	var hexBal string
	if err := c.rpcClient.Call(ctx, "eth_getBalance", []any{w.Address, "latest"}, &hexBal); err != nil {
		return "", fmt.Errorf("send: eth_getBalance: %w", err)
	}
	balance, err := hexQuantity(hexBal)
	if err != nil {
		return "", fmt.Errorf("send: eth_getBalance: %w", err)
	}
	required := new(big.Int).Add(amount, new(big.Int).Mul(new(big.Int).SetUint64(gasLimitPlainTransfer), maxFee))
	if balance.Cmp(required) < 0 {
		return "", fmt.Errorf("send: insufficient funds: balance %s wei, need %s wei (amount %s + %d gas x maxFee %s wei)",
			balance, required, amount, gasLimitPlainTransfer, maxFee)
	}

	// 5-7. Build the signing payload, sign, serialize, broadcast.
	fields := txFields{
		chainID:  c.network.ChainID,
		nonce:    nonce,
		priority: priority,
		maxFee:   maxFee,
		gasLimit: gasLimitPlainTransfer,
		to:       toBytes,
		value:    amount,
	}
	raw, err := fields.sign(priv)
	if err != nil {
		return "", fmt.Errorf("send: %w", err)
	}
	var txHash string
	if err := c.rpcClient.Call(ctx, "eth_sendRawTransaction", []any{"0x" + hexString(raw)}, &txHash); err != nil {
		return "", fmt.Errorf("send: eth_sendRawTransaction: %w", err)
	}
	return txHash, nil
}

// txFields are the EIP-1559 (type 2) fields of a plain ETH transfer.
type txFields struct {
	chainID  uint64
	nonce    uint64
	priority *big.Int // maxPriorityFeePerGas, wei
	maxFee   *big.Int // maxFeePerGas, wei
	gasLimit uint64
	to       []byte   // 20 raw address bytes
	value    *big.Int // wei
}

// signingPayload returns the EIP-2718/EIP-1559 signing payload:
//
//	0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
//	             gasLimit, to, value, data, accessList])
//
// with empty data and an empty access list (plain ETH transfer).
func (f txFields) signingPayload() ([]byte, error) {
	body, err := enc.RLPEncode([]any{
		f.chainID,
		f.nonce,
		f.priority,
		f.maxFee,
		f.gasLimit,
		f.to,
		f.value,
		[]byte{}, // data
		[]any{},  // accessList
	})
	if err != nil {
		return nil, fmt.Errorf("rlp-encode signing payload: %w", err)
	}
	return append([]byte{2}, body...), nil
}

// sign signs the EIP-1559 signing payload with priv (deterministic RFC 6979
// nonce, low-S normalized, via the audited decred secp256k1 library) and
// returns the full serialized typed transaction:
//
//	0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
//	             gasLimit, to, value, data, accessList,
//	             yParity, r, s])
func (f txFields) sign(priv *secp256k1.PrivateKey) ([]byte, error) {
	payload, err := f.signingPayload()
	if err != nil {
		return nil, err
	}
	sighash := enc.Keccak256(payload)

	// Compact signature: 65 bytes [header, r(32), s(32)] with
	// header = 27 + recid for uncompressed pubkeys.
	sig := ecdsa.SignCompact(priv, sighash, false)
	if len(sig) != 65 {
		return nil, fmt.Errorf("unexpected compact signature length %d", len(sig))
	}
	recid := int(sig[0]) - 27
	if recid < 0 || recid > 3 {
		return nil, fmt.Errorf("invalid compact signature header %d", sig[0])
	}
	// EIP-1559 yParity is the y-oddness bit of the ephemeral point. recid
	// bit 1 (x >= N) is unrepresentable in yParity and occurs with
	// probability ~2^-127; for recid 0/1, yParity == recid.
	yParity := uint64(recid & 1)
	r := new(big.Int).SetBytes(sig[1:33])
	s := new(big.Int).SetBytes(sig[33:65])

	body, err := enc.RLPEncode([]any{
		f.chainID,
		f.nonce,
		f.priority,
		f.maxFee,
		f.gasLimit,
		f.to,
		f.value,
		[]byte{}, // data
		[]any{},  // accessList
		yParity,
		r,
		s,
	})
	if err != nil {
		return nil, fmt.Errorf("rlp-encode signed transaction: %w", err)
	}
	return append([]byte{2}, body...), nil
}
