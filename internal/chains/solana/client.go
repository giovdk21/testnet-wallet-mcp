package solana

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// Balance returns the confirmed balance of address in lamports as a
// decimal string (getBalance).
func (c *chain) Balance(ctx context.Context, address string) (string, error) {
	if err := c.checkGenesis(ctx); err != nil {
		return "", err
	}
	if err := c.ValidateAddress(address); err != nil {
		return "", err
	}
	var out struct {
		Value uint64 `json:"value"`
	}
	if err := c.client.Call(ctx, "getBalance", []any{address}, &out); err != nil {
		return "", fmt.Errorf("solana: getBalance: %w", err)
	}
	return strconv.FormatUint(out.Value, 10), nil
}

// rpcSignatureInfo is one entry of a getSignaturesForAddress result
// (newest first). BlockTime and Err may be null.
type rpcSignatureInfo struct {
	Signature          string          `json:"signature"`
	BlockTime          *int64          `json:"blockTime"`
	ConfirmationStatus string          `json:"confirmationStatus"`
	Err                json.RawMessage `json:"err"`
}

// failed reports whether the entry carries a non-null err (a failed
// transaction).
func (s rpcSignatureInfo) failed() bool {
	return len(s.Err) > 0 && string(s.Err) != "null"
}

// rpcInstruction is the subset of a jsonParsed message instruction used
// to fill Tx.From/Tx.To for system transfers. Parsed is nil for
// partially-decoded instructions.
type rpcInstruction struct {
	ProgramID string `json:"programId"`
	Parsed    *struct {
		Type string `json:"type"`
		Info struct {
			Source      string `json:"source"`
			Destination string `json:"destination"`
		} `json:"info"`
	} `json:"parsed"`
}

// rpcTx is the subset of a getTransaction result we need. Fields are
// decoded defensively: accountKeys entries may be objects (jsonParsed) or
// plain base58 strings (other encodings), meta may be null, and
// blockTime may be null.
type rpcTx struct {
	BlockTime   *int64 `json:"blockTime"`
	Transaction struct {
		Message struct {
			AccountKeys  []json.RawMessage `json:"accountKeys"`
			Instructions []rpcInstruction  `json:"instructions"`
		} `json:"message"`
	} `json:"transaction"`
	Meta *struct {
		Fee          uint64   `json:"fee"`
		PreBalances  []uint64 `json:"preBalances"`
		PostBalances []uint64 `json:"postBalances"`
	} `json:"meta"`
}

// ListTransactions returns recent transactions involving address, newest
// first, capped at limit entries. History comes from
// getSignaturesForAddress + getTransaction (jsonParsed); failed
// transactions (err != null) are skipped. Confirmations is always 0:
// Solana exposes no confirmation count and the Tx contract allows 0 when
// unknown. Status is the signature's confirmationStatus.
func (c *chain) ListTransactions(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	if err := c.checkGenesis(ctx); err != nil {
		return nil, err
	}
	if err := c.ValidateAddress(address); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 10
	}
	var sigs []rpcSignatureInfo
	params := []any{address, map[string]any{"limit": limit}}
	if err := c.client.Call(ctx, "getSignaturesForAddress", params, &sigs); err != nil {
		return nil, fmt.Errorf("solana: getSignaturesForAddress: %w", err)
	}
	txs := make([]chains.Tx, 0, len(sigs))
	for _, si := range sigs {
		if len(txs) >= limit {
			break
		}
		if si.failed() {
			continue
		}
		tx, ok, err := c.fetchTx(ctx, si, address)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue // not parseable as involving address; skip defensively
		}
		txs = append(txs, tx)
	}
	return txs, nil
}

// fetchTx loads one transaction and builds the chains.Tx for address.
// ok is false when the transaction is unavailable or does not involve
// address in a parseable way (caller skips it); err is set for RPC and
// decode failures.
func (c *chain) fetchTx(ctx context.Context, si rpcSignatureInfo, address string) (tx chains.Tx, ok bool, err error) {
	var out rpcTx
	params := []any{si.Signature, map[string]any{
		"encoding":                       "jsonParsed",
		"maxSupportedTransactionVersion": 0,
	}}
	if err := c.client.Call(ctx, "getTransaction", params, &out); err != nil {
		return tx, false, fmt.Errorf("solana: getTransaction %s: %w", si.Signature, err)
	}
	if out.Meta == nil || len(out.Transaction.Message.AccountKeys) == 0 {
		return tx, false, nil // unavailable or pruned; skip
	}
	keys := make([]string, 0, len(out.Transaction.Message.AccountKeys))
	for _, raw := range out.Transaction.Message.AccountKeys {
		k, err := parseAccountKey(raw)
		if err != nil {
			return tx, false, fmt.Errorf("solana: getTransaction %s: %w", si.Signature, err)
		}
		keys = append(keys, k)
	}
	idx := -1
	for i, k := range keys {
		if k == address {
			idx = i
			break
		}
	}
	if idx < 0 || idx >= len(out.Meta.PreBalances) || idx >= len(out.Meta.PostBalances) {
		return tx, false, nil // address not in account keys, or malformed balances; skip
	}
	pre, post := out.Meta.PreBalances[idx], out.Meta.PostBalances[idx]
	incoming := post > pre
	var delta uint64
	if incoming {
		delta = post - pre
	} else {
		delta = pre - post
	}
	// Amount is |post - pre| at our index. For the fee payer
	// (accountKeys[0]) an outgoing delta also includes meta.fee (the
	// sender pays amount + fee), so subtract the fee to report the
	// transferred amount; incoming deltas never include the fee.
	amount := delta
	if !incoming && idx == 0 && amount >= out.Meta.Fee {
		amount -= out.Meta.Fee
	}

	tx = chains.Tx{
		Hash:          si.Signature,
		AmountBase:    strconv.FormatUint(amount, 10),
		FeeBase:       strconv.FormatUint(out.Meta.Fee, 10),
		Incoming:      incoming,
		Confirmations: 0,
		Status:        si.ConfirmationStatus,
	}
	// Time: prefer the signature entry's blockTime, fall back to the
	// transaction's; both may be null, in which case Time stays zero.
	bt := si.BlockTime
	if bt == nil {
		bt = out.BlockTime
	}
	if bt != nil {
		tx.Time = time.Unix(*bt, 0).UTC()
	}
	// From/To: our address on the known side; fill the other side from a
	// parsed system-transfer instruction when one is present.
	if incoming {
		tx.To = address
	} else {
		tx.From = address
	}
	for _, ix := range out.Transaction.Message.Instructions {
		if ix.Parsed == nil || ix.Parsed.Type != "transfer" || ix.ProgramID != systemProgramAddress {
			continue
		}
		if tx.From == "" {
			tx.From = ix.Parsed.Info.Source
		}
		if tx.To == "" {
			tx.To = ix.Parsed.Info.Destination
		}
		break
	}
	return tx, true, nil
}

// parseAccountKey decodes one message.accountKeys entry, accepting both
// the jsonParsed object form ({"pubkey": "...", "signer": ...}) and the
// plain base58 string form returned by other encodings.
func parseAccountKey(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var obj struct {
		Pubkey string `json:"pubkey"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", fmt.Errorf("decode account key: %w", err)
	}
	if obj.Pubkey == "" {
		return "", fmt.Errorf("account key object without pubkey")
	}
	return obj.Pubkey, nil
}

// Send builds, signs locally, and broadcasts a plain SOL system transfer
// of amountBase lamports from w to address `to`; it returns the transaction
// signature (base58). The transaction uses the legacy message format with
// a single system-program transfer instruction (v1 scope): getLatestBlockhash
// for the recent blockhash, ed25519 signature over the serialized message,
// then sendTransaction with the base64 wire transaction
// (shortvec(signature count) + signature + message).
func (c *chain) Send(ctx context.Context, w *chains.Wallet, to string, amountBase string) (string, error) {
	if err := c.checkGenesis(ctx); err != nil {
		return "", err
	}
	if w == nil {
		return "", fmt.Errorf("solana: nil wallet")
	}
	if w.Chain != chains.IDSOL {
		return "", fmt.Errorf("solana: wallet chain %q, want %q", w.Chain, chains.IDSOL)
	}
	if err := c.ValidateAddress(to); err != nil {
		return "", err
	}
	lamports, err := strconv.ParseUint(amountBase, 10, 64)
	if err != nil {
		return "", fmt.Errorf("solana: invalid amount %q: %w", amountBase, err)
	}
	if lamports == 0 {
		return "", fmt.Errorf("solana: amount must be positive")
	}
	seed, err := encoding.HexDecode(w.PrivateKeyHex)
	if err != nil {
		return "", fmt.Errorf("solana: decode private key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("solana: private key is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	fromPub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return "", fmt.Errorf("solana: unexpected public key type")
	}
	if encoding.Base58Encode(fromPub) != w.Address {
		return "", fmt.Errorf("solana: wallet address does not match its private key")
	}
	toKey, err := decodePubkey(to)
	if err != nil {
		return "", fmt.Errorf("solana: invalid destination address: %w", err)
	}
	var fromKey [32]byte
	copy(fromKey[:], fromPub)

	var bh struct {
		Value struct {
			Blockhash string `json:"blockhash"`
		} `json:"value"`
	}
	if err := c.client.Call(ctx, "getLatestBlockhash", []any{map[string]any{"commitment": "confirmed"}}, &bh); err != nil {
		return "", fmt.Errorf("solana: getLatestBlockhash: %w", err)
	}
	blockhash, err := decodePubkey(bh.Value.Blockhash)
	if err != nil {
		return "", fmt.Errorf("solana: invalid recent blockhash: %w", err)
	}

	msg := buildTransferMessage(fromKey, toKey, blockhash, lamports)
	sig := ed25519.Sign(priv, msg)

	// Wire format: shortvec(signature count) + signatures + message.
	wire := appendShortvec(nil, 1)
	wire = append(wire, sig...)
	wire = append(wire, msg...)

	var signature string
	params := []any{base64.StdEncoding.EncodeToString(wire), map[string]any{"encoding": "base64"}}
	if err := c.client.Call(ctx, "sendTransaction", params, &signature); err != nil {
		return "", fmt.Errorf("solana: sendTransaction: %w", err)
	}
	if signature == "" {
		return "", fmt.Errorf("solana: sendTransaction returned an empty signature")
	}
	return signature, nil
}
