// Package bitcoin implements the chains.Chain contract for Bitcoin testnet3,
// testnet4 (BIP-94), and signet (BIP-325, ADR 0010). One implementation,
// parameterized by network: all three use bech32 HRP "tb" (addresses tb1…),
// WIF version 0xEF, and native P2WPKH (witness v0, 20-byte program) addresses.
// Chain data comes from the mempool.space REST API (ADR 0006); keys are
// generated and transactions signed locally (ADR 0004, ADR 0005) — only
// signed raw transactions ever leave the process, and private key material
// never appears in errors.
package bitcoin

import (
	"context"
	"crypto/rand"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
	"github.com/giovdk21/testnet-wallet-mcp/internal/rpc"
)

// Network identifies the Bitcoin test network a Chain serves.
type Network int

const (
	// Testnet3 is the legacy Bitcoin testnet (chain ID "tbtc").
	Testnet3 Network = iota
	// Testnet4 is BIP-94 testnet4 (chain ID "tbtc4").
	Testnet4
	// Signet is the BIP-325 signet (chain ID "btc-signet", ADR 0010).
	Signet
)

// hrp is the bech32 human-readable part shared by testnet3, testnet4, and
// signet.
const hrp = "tb"

// defaultMempoolBase is the mempool.space base URL used when
// Config.MempoolBaseURL is empty (ADR 0006).
const defaultMempoolBase = "https://mempool.space"

// chain is the single bitcoin implementation, parameterized by network.
type chain struct {
	network      Network
	id           chains.ID
	displayName  string
	apiBase      string // <base>/testnet/api, <base>/testnet4/api, or <base>/signet/api
	explorerBase string // <base>/testnet/tx/ or <base>/testnet4/tx/
}

// New returns a chains.Chain for the given network. An empty mempoolBaseURL
// means "https://mempool.space"; the REST API bases are <base>/testnet/api
// (testnet3), <base>/testnet4/api (testnet4), and <base>/signet/api (signet).
// New panics on an unknown Network — a programming error, like
// chains.RegisterFactory panics on duplicate IDs.
func New(n Network, mempoolBaseURL string) chains.Chain {
	base := strings.TrimRight(mempoolBaseURL, "/")
	if base == "" {
		base = defaultMempoolBase
	}
	c := &chain{network: n}
	switch n {
	case Testnet3:
		c.id = chains.IDTBTC
		c.displayName = "Bitcoin Testnet3"
		c.apiBase = base + "/testnet/api"
		c.explorerBase = base + "/testnet/tx/"
	case Testnet4:
		c.id = chains.IDTBTC4
		c.displayName = "Bitcoin Testnet4"
		c.apiBase = base + "/testnet4/api"
		c.explorerBase = base + "/testnet4/tx/"
	case Signet:
		c.id = chains.IDBTCSIGNET
		c.displayName = "Bitcoin Signet"
		c.apiBase = base + "/signet/api"
		c.explorerBase = base + "/signet/tx/"
	default:
		panic(fmt.Sprintf("bitcoin: unknown network %d", int(n)))
	}
	return c
}

func init() {
	chains.RegisterFactory(chains.IDTBTC, func(cfg chains.Config) chains.Chain {
		return New(Testnet3, cfg.MempoolBaseURL)
	})
	chains.RegisterFactory(chains.IDTBTC4, func(cfg chains.Config) chains.Chain {
		return New(Testnet4, cfg.MempoolBaseURL)
	})
	chains.RegisterFactory(chains.IDBTCSIGNET, func(cfg chains.Config) chains.Chain {
		return New(Signet, cfg.MempoolBaseURL)
	})
}

// ID returns the chain identifier ("tbtc", "tbtc4", or "btc-signet").
func (c *chain) ID() chains.ID { return c.id }

// DisplayName is the human-readable network name.
func (c *chain) DisplayName() string { return c.displayName }

// Info returns the static chain metadata (ADR 0007).
func (c *chain) Info() chains.ChainInfo {
	switch c.network {
	case Testnet3:
		return chains.ChainInfo{Blockchain: "Bitcoin", Network: "testnet3", Currency: "TBTC", CurrencyName: "Testnet Bitcoin"}
	case Testnet4:
		return chains.ChainInfo{Blockchain: "Bitcoin", Network: "testnet4", Currency: "TBTC", CurrencyName: "Testnet Bitcoin"}
	case Signet:
		// Signet has no official ticker; SBTC keeps it distinct from TBTC
		// (ADR 0007, ADR 0010).
		return chains.ChainInfo{Blockchain: "Bitcoin", Network: "signet", Currency: "SBTC", CurrencyName: "Signet BTC"}
	default:
		return chains.ChainInfo{Blockchain: "Bitcoin", Network: "unknown", Currency: "TBTC", CurrencyName: "Bitcoin"}
	}
}

// Decimals is 8: the display unit is BTC, the base unit is the satoshi.
func (c *chain) Decimals() int { return 8 }

// ExplorerTxURL returns the human-facing mempool.space URL for a tx hash.
func (c *chain) ExplorerTxURL(txHash string) string { return c.explorerBase + txHash }

// witnessProgram returns the 20-byte P2WPKH witness program (hash160 of the
// compressed public key) for priv, along with the compressed public key.
func witnessProgram(priv *secp256k1.PrivateKey) (program [20]byte, pubKey []byte) {
	pubKey = priv.PubKey().SerializeCompressed()
	program = encoding.Hash160(pubKey)
	return program, pubKey
}

// NewWallet generates a fresh random 32-byte private key and derives its
// P2WPKH testnet address (ADR 0005). Wallet.ID is left empty; the store
// assigns it.
func (c *chain) NewWallet(label string) (*chains.Wallet, error) {
	var keyBytes [32]byte
	for {
		if _, err := rand.Read(keyBytes[:]); err != nil {
			return nil, fmt.Errorf("generate private key: %w", err)
		}
		if keyBytes != ([32]byte{}) { // the all-zero scalar is not a valid key
			break
		}
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes[:])
	program, _ := witnessProgram(priv)
	address, err := encoding.EncodeSegWitAddress(hrp, 0, program[:])
	if err != nil {
		return nil, fmt.Errorf("encode address: %w", err)
	}
	return &chains.Wallet{
		Chain:         c.id,
		Label:         label,
		Address:       address,
		PrivateKeyHex: encoding.HexEncode(keyBytes[:]),
		CreatedAt:     time.Now(),
	}, nil
}

// validateP2WPKH decodes address and requires the testnet HRP "tb", witness
// version 0, and a 20-byte program (P2WPKH only). It returns the witness
// program on success.
func validateP2WPKH(address string) ([20]byte, error) {
	var program [20]byte
	gotHRP, version, prog, err := encoding.DecodeSegWitAddress(address)
	if err != nil {
		return program, fmt.Errorf("invalid address: %w", err)
	}
	if gotHRP != hrp {
		return program, fmt.Errorf("invalid address %q: network prefix %q (want %q)", address, gotHRP, hrp)
	}
	if version != 0 {
		return program, fmt.Errorf("invalid address %q: witness version %d (only v0 P2WPKH is supported)", address, version)
	}
	if len(prog) != 20 {
		return program, fmt.Errorf("invalid address %q: program is %d bytes (want 20 for P2WPKH)", address, len(prog))
	}
	copy(program[:], prog)
	return program, nil
}

// ValidateAddress returns an error if address is not a valid testnet3/4
// P2WPKH address for this chain.
func (c *chain) ValidateAddress(address string) error {
	_, err := validateP2WPKH(address)
	return err
}

// addressInfo mirrors the mempool.space GET /address/:address response; only
// the fields this package uses are decoded.
type addressInfo struct {
	ChainStats struct {
		FundedTxoSum int64 `json:"funded_txo_sum"`
		SpentTxoSum  int64 `json:"spent_txo_sum"`
	} `json:"chain_stats"`
}

// Balance returns the confirmed balance in satoshis as a decimal string:
// chain_stats.funded_txo_sum − chain_stats.spent_txo_sum (mempool stats are
// deliberately ignored).
func (c *chain) Balance(ctx context.Context, address string) (string, error) {
	if _, err := validateP2WPKH(address); err != nil {
		return "", err
	}
	var info addressInfo
	if err := rpc.GetJSON(ctx, c.apiBase+"/address/"+address, &info); err != nil {
		return "", fmt.Errorf("balance of %s: %w", address, err)
	}
	confirmed := info.ChainStats.FundedTxoSum - info.ChainStats.SpentTxoSum
	return strconv.FormatInt(confirmed, 10), nil
}

// apiTx mirrors one transaction in the mempool.space GET
// /address/:address/txs response (esplora-style, newest first); only the
// fields this package uses are decoded. Prevout is nil for coinbase inputs
// or when the API omits prevout data.
type apiTx struct {
	Txid   string `json:"txid"`
	Status struct {
		Confirmed   bool  `json:"confirmed"`
		BlockHeight int64 `json:"block_height"`
		BlockTime   int64 `json:"block_time"`
	} `json:"status"`
	Vin []struct {
		Prevout *struct {
			ScriptpubkeyAddress string `json:"scriptpubkey_address"`
			Value               int64  `json:"value"`
		} `json:"prevout"`
	} `json:"vin"`
	Vout []struct {
		ScriptpubkeyAddress string `json:"scriptpubkey_address"`
		Value               int64  `json:"value"`
	} `json:"vout"`
}

// ListTransactions returns recent transactions involving address, newest
// first, capped at limit entries (limit <= 0 defaults to 10). Incoming means
// an output pays address; outgoing means an input spends from address (a
// self-transfer counts as outgoing, with amount = what did not come back).
func (c *chain) ListTransactions(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	if _, err := validateP2WPKH(address); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 10
	}
	var txs []apiTx
	if err := rpc.GetJSON(ctx, c.apiBase+"/address/"+address+"/txs", &txs); err != nil {
		return nil, fmt.Errorf("transactions of %s: %w", address, err)
	}
	if len(txs) > limit {
		txs = txs[:limit]
	}
	// The tip height is fetched at most once, and only when a confirmed
	// transaction actually needs it.
	tip := int64(-1)
	tipHeight := func() (int64, error) {
		if tip >= 0 {
			return tip, nil
		}
		// GET /blocks/tip/height answers with a bare number, which is
		// valid JSON and decodes into an int64.
		if err := rpc.GetJSON(ctx, c.apiBase+"/blocks/tip/height", &tip); err != nil {
			return 0, fmt.Errorf("tip height: %w", err)
		}
		return tip, nil
	}
	out := make([]chains.Tx, 0, len(txs))
	for i := range txs {
		tx, ok, err := classifyTx(address, &txs[i], tipHeight)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, tx)
		}
	}
	return out, nil
}

// classifyTx converts one API transaction into a chains.Tx. ok is false when
// the transaction does not involve address at all (defensive: the API should
// only return involving transactions). Confirmations are computed against
// the current tip for confirmed transactions; pending ones get Status
// "pending", zero confirmations and a zero Time.
func classifyTx(address string, at *apiTx, tipHeight func() (int64, error)) (chains.Tx, bool, error) {
	var inSum, outSum, toUs, notUs int64
	var fromAddr, toAddr string
	ourInput := false
	for _, vin := range at.Vin {
		if vin.Prevout == nil {
			continue // coinbase or unavailable prevout data
		}
		inSum += vin.Prevout.Value
		if vin.Prevout.ScriptpubkeyAddress == address {
			ourInput = true
		} else if fromAddr == "" {
			fromAddr = vin.Prevout.ScriptpubkeyAddress
		}
	}
	for _, vout := range at.Vout {
		outSum += vout.Value
		if vout.ScriptpubkeyAddress == address {
			toUs += vout.Value
		} else {
			notUs += vout.Value
			if toAddr == "" {
				toAddr = vout.ScriptpubkeyAddress
			}
		}
	}
	tx := chains.Tx{Hash: at.Txid}
	switch {
	case ourInput:
		// Outgoing (possibly a self-transfer): the amount is what left
		// our control — every output not paying us back; the fee is
		// inputs − outputs.
		tx.Incoming = false
		tx.From = address
		tx.To = toAddr
		if tx.To == "" {
			tx.To = address // pure self-transfer
		}
		tx.AmountBase = strconv.FormatInt(notUs, 10)
		tx.FeeBase = strconv.FormatInt(inSum-outSum, 10)
	case toUs > 0:
		tx.Incoming = true
		tx.From = fromAddr
		tx.To = address
		tx.AmountBase = strconv.FormatInt(toUs, 10)
		tx.FeeBase = "0" // the sender paid the fee, not us
	default:
		return chains.Tx{}, false, nil
	}
	if at.Status.Confirmed {
		tip, err := tipHeight()
		if err != nil {
			return chains.Tx{}, false, err
		}
		tx.Status = "confirmed"
		tx.Confirmations = tip - at.Status.BlockHeight + 1
		if tx.Confirmations < 0 {
			tx.Confirmations = 0
		}
		tx.Time = time.Unix(at.Status.BlockTime, 0).UTC()
	} else {
		tx.Status = "pending"
	}
	return tx, true, nil
}

// apiUTXO mirrors one entry of the mempool.space GET /address/:address/utxo
// response.
type apiUTXO struct {
	Txid   string `json:"txid"`
	Vout   uint32 `json:"vout"`
	Value  int64  `json:"value"`
	Status struct {
		Confirmed bool `json:"confirmed"`
	} `json:"status"`
}

// feeRecommendation mirrors the mempool.space GET /v1/fees/recommended
// response (values in sat/vB).
type feeRecommendation struct {
	FastestFee  int64 `json:"fastestFee"`
	HalfHourFee int64 `json:"halfHourFee"`
	HourFee     int64 `json:"hourFee"`
	EconomyFee  int64 `json:"economyFee"`
	MinimumFee  int64 `json:"minimumFee"`
}

// maxFeeRate bounds the fee rate accepted from the API (sat/vB); anything
// above is treated as a broken endpoint rather than signed over.
const maxFeeRate = 1000000

// Send builds, signs (locally, BIP-143 SIGHASH_ALL) and broadcasts a transfer
// of amountBase satoshis from w to address `to`, returning the broadcast
// transaction hash. Only confirmed UTXOs are spent; change above the dust
// threshold goes back to the wallet's own address.
func (c *chain) Send(ctx context.Context, w *chains.Wallet, to string, amountBase string) (string, error) {
	destProgram, err := validateP2WPKH(to)
	if err != nil {
		return "", fmt.Errorf("destination: %w", err)
	}
	amount, err := strconv.ParseInt(amountBase, 10, 64)
	if err != nil || amount <= 0 {
		return "", fmt.Errorf("invalid amount %q: must be a positive integer number of satoshis", amountBase)
	}
	keyBytes, err := encoding.HexDecode(w.PrivateKeyHex)
	if err != nil || len(keyBytes) != 32 {
		return "", fmt.Errorf("wallet %q: private key is not 32 bytes of hex", w.ID)
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	ourProgram, pubKey := witnessProgram(priv)
	ourAddress, err := encoding.EncodeSegWitAddress(hrp, 0, ourProgram[:])
	if err != nil {
		return "", fmt.Errorf("derive address: %w", err)
	}
	if ourAddress != w.Address {
		return "", fmt.Errorf("wallet %q: address does not match its private key", w.ID)
	}

	// 1. Confirmed UTXOs only.
	var utxos []apiUTXO
	if err := rpc.GetJSON(ctx, c.apiBase+"/address/"+w.Address+"/utxo", &utxos); err != nil {
		return "", fmt.Errorf("fetch utxos of %s: %w", w.Address, err)
	}
	confirmed := make([]apiUTXO, 0, len(utxos))
	for _, u := range utxos {
		if u.Status.Confirmed && u.Value > 0 {
			confirmed = append(confirmed, u)
		}
	}
	if len(confirmed) == 0 {
		return "", fmt.Errorf("insufficient funds: no confirmed utxos for %s", w.Address)
	}

	// 2. Fee rate in sat/vB (halfHourFee, with defensive fallbacks).
	var fees feeRecommendation
	if err := rpc.GetJSON(ctx, c.apiBase+"/v1/fees/recommended", &fees); err != nil {
		return "", fmt.Errorf("fetch fee recommendation: %w", err)
	}
	feeRate := fees.HalfHourFee
	for _, f := range []int64{fees.HourFee, fees.EconomyFee, fees.MinimumFee} {
		if feeRate > 0 {
			break
		}
		feeRate = f
	}
	if feeRate <= 0 {
		feeRate = 1
	}
	if feeRate > maxFeeRate {
		return "", fmt.Errorf("fee rate %d sat/vB is unreasonably high", feeRate)
	}

	// 3. Coin selection, largest first, with change above dust.
	selected, change, _, err := selectUTXOs(confirmed, amount, feeRate)
	if err != nil {
		return "", err
	}

	// 4. Build the segwit transaction (version 2, locktime 0,
	// sequence 0xFFFFFFFF).
	inputs := make([]txInput, 0, len(selected))
	for _, u := range selected {
		op, err := outpointFromTxid(u.Txid, u.Vout)
		if err != nil {
			return "", fmt.Errorf("utxo %s:%d: %w", u.Txid, u.Vout, err)
		}
		inputs = append(inputs, txInput{outpoint: op, sequence: 0xFFFFFFFF})
	}
	outputs := []txOutput{{value: amount, script: p2wpkhScript(destProgram)}}
	if change > 0 {
		outputs = append(outputs, txOutput{value: change, script: p2wpkhScript(ourProgram)})
	}
	tx := &transaction{
		version:  2,
		inputs:   inputs,
		outputs:  outputs,
		locktime: 0,
	}

	// 5. Sign every input (BIP-143, SIGHASH_ALL); the scriptCode of a
	// P2WPKH input is the P2PKH script of the spent output.
	scriptCode := p2pkhScript(ourProgram)
	for i := range tx.inputs {
		if err := signInput(tx, i, priv, pubKey, scriptCode, selected[i].Value); err != nil {
			return "", fmt.Errorf("sign input %d: %w", i, err)
		}
	}

	// 6. Serialize, hex-encode and broadcast; mempool.space answers with
	// the txid as plain text.
	raw := tx.serialize()
	txid, err := rpc.PostText(ctx, c.apiBase+"/tx", "text/plain", []byte(encoding.HexEncode(raw)))
	if err != nil {
		return "", fmt.Errorf("broadcast: %w", err)
	}
	if txid == "" {
		return "", fmt.Errorf("broadcast: empty response")
	}
	if want := txidFromRaw(raw); !strings.EqualFold(txid, want) {
		return "", fmt.Errorf("broadcast: endpoint returned txid %s but the signed transaction hashes to %s", txid, want)
	}
	return txid, nil
}
