// Package zcash implements the chains.Chain contract for Zcash testnet,
// transparent-only (ADR 0008): P2PKH tm… addresses, v5 transactions
// (ZIP-225), ZIP-244 sighash, ZIP-317 fees. No shielded (Sapling/Orchard/
// Ironwood) support.
//
// Consensus constants were verified against primary sources on 2026-12-30
// (see the worker report tmp/orchestrate/reports/zec.json):
//   - consensus branch ID 0x42E13092 (NU8, active on testnet since height
//     4,726,000), confirmed by the ZIP-280 text, the Zebra source, the live
//     testnet getblockchaininfo (consensus.chaintip) and the branch ID
//     embedded in recent testnet transaction headers;
//   - v5 transactions remain consensus-valid under NU8 (ZIP-280), so this
//     package builds v5 transactions as specified by ADR-0008;
//   - testnet P2PKH prefix 0x1D25 (protocol spec §5.6.1.1, zcashd
//     chainparams.cpp, live chain).
//
// BLAKE2b-256 with a personalization string is hand-rolled per RFC 7693
// because golang.org/x/crypto/blake2b does not expose the personalization
// field (ADR-0004 minimal-dependency policy: no new modules). It is tested
// against vectors generated with Python hashlib.blake2b and against the
// official zcash/zcash-test-vectors ZIP-244 vectors.
package zcash

import (
	"context"
	"crypto/rand"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// DefaultAPIURL is the Zcash testnet explorer API base used when
// Config.ZECAPIURL is empty (ADR 0006). Verified working on 2026-12-30;
// https://api.testnet.cipherscan.app is an alias of the same backend.
const DefaultAPIURL = "https://api.testnet.zecblock.com/v1"

// explorerTxBase is the human-facing testnet explorer transaction URL
// pattern (verified HTTP 200 on 2026-12-30).
const explorerTxBase = "https://testnet.zecblock.com/tx/"

// consensusBranchID is the consensus branch ID of the network upgrade
// currently active on Zcash testnet: NU8, active since testnet height
// 4,726,000 (ZIP-280). VERIFIED 2026-12-30 against the ZIP-280 text, the
// Zebra source (zebra-chain parameters), the live testnet node
// (getblockchaininfo consensus.chaintip = "42e13092") and recent testnet
// transaction headers. MUST be re-verified after every network upgrade:
// a stale branch ID produces transactions the network rejects, and the
// lazy network check in this package will refuse to operate once the
// chain tip moves to a new branch.
const consensusBranchID uint32 = 0x42E13092

// versionGroupIDV5 is the ZIP-225 v5 transaction version group ID
// (zcashd ZIP225_VERSION_GROUP_ID; confirmed by live v5 transactions and
// the official test vectors).
const versionGroupIDV5 uint32 = 0x26A7270A

// txVersionV5 is the v5 transaction version; the serialized header sets
// the fOverwintered flag (bit 31).
const txVersionV5 uint32 = 5

// expiryDelta is the default transaction expiry height delta in blocks.
// ZIP-203 (as amended by ZIP-218 at NU7) recommends 120 blocks (~50
// minutes at the 25-second post-NU7 target spacing); live testnet
// coinbase transactions use exactly height+120.
const expiryDelta uint32 = 120

// coinbaseMaturity is the number of confirmations required before a
// coinbase output can be spent (zcashd consensus.h COINBASE_MATURITY).
const coinbaseMaturity = 100

// chain implements chains.Chain for Zcash testnet (transparent-only).
type chain struct {
	apiBase string
	client  *apiClient

	// configErr is set by New when the configured URL clearly targets
	// mainnet (ADR 0002); every network operation returns it.
	configErr error

	netOnce sync.Once
	netErr  error
	// tipHeight caches the chain tip height reported by the network check.
	tipHeight int64
}

// New returns a chains.Chain for Zcash testnet. An empty apiURL selects
// DefaultAPIURL. A URL that clearly targets mainnet is recorded and
// refused on first use (ADR 0002 testnet-only enforcement); the endpoint
// is additionally verified lazily on first use against the live chain
// (network marker, chain id and consensus branch ID), like the solana
// package's genesis-hash check.
func New(apiURL string) chains.Chain {
	base := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	c := &chain{}
	if base == "" {
		base = DefaultAPIURL
	}
	lower := strings.ToLower(base)
	switch {
	case strings.Contains(lower, "mainnet"),
		strings.Contains(lower, "api.zecblock.com"),
		strings.Contains(lower, "api.cipherscan.app"):
		c.configErr = fmt.Errorf("zcash: configured API URL %q appears to target mainnet; this wallet is testnet-only (ADR 0002)", base)
	}
	c.apiBase = base
	c.client = newAPIClient(base)
	return c
}

func init() {
	chains.RegisterFactory(chains.IDZEC, func(cfg chains.Config) chains.Chain {
		return New(cfg.ZECAPIURL)
	})
}

// ID returns the chain identifier ("zec-testnet").
func (c *chain) ID() chains.ID { return chains.IDZEC }

// DisplayName is the human-readable network name.
func (c *chain) DisplayName() string { return "Zcash testnet" }

// Info returns the static chain metadata (ADR 0007/0008).
func (c *chain) Info() chains.ChainInfo {
	return chains.ChainInfo{
		Blockchain:   "Zcash",
		Network:      "testnet",
		Currency:     "TAZ",
		CurrencyName: "Testnet Zcash",
	}
}

// Decimals is 8: the display unit is ZEC, the base unit is the zatoshi.
func (c *chain) Decimals() int { return 8 }

// ExplorerTxURL returns the human-facing testnet explorer URL for a tx hash.
func (c *chain) ExplorerTxURL(txHash string) string { return explorerTxBase + txHash }

// NewWallet generates a fresh random 32-byte secp256k1 private key and
// derives its testnet P2PKH address (ADR 0005): compressed pubkey, Hash160,
// base58check with the two-byte testnet prefix 0x1D25. Wallet.ID is left
// empty; the store assigns it.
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
	address, err := addressFromPubKey(priv.PubKey().SerializeCompressed())
	if err != nil {
		return nil, fmt.Errorf("encode address: %w", err)
	}
	return &chains.Wallet{
		Chain:         chains.IDZEC,
		Label:         label,
		Address:       address,
		PrivateKeyHex: encoding.HexEncode(keyBytes[:]),
		CreatedAt:     time.Now(),
	}, nil
}

// ValidateAddress returns an error if address is not a valid Zcash testnet
// P2PKH (tm…) address. Mainnet prefixes are rejected with an error naming
// the testnet-only scope (ADR 0002); testnet P2SH (t2…) is rejected because
// this package is P2PKH-only (ADR 0008).
func (c *chain) ValidateAddress(address string) error {
	_, err := decodeTransparentAddress(address)
	return err
}

// checkNetwork performs the lazy testnet-only verification (ADR 0002) on
// first use and caches the result: the configured-URL check, then the live
// endpoint's network marker (meta.network == "testnet"), chain id
// (data.chain == "test") and consensus branch ID (data.consensus.chaintip
// == the branch ID this package was built for). A branch ID mismatch means
// the network upgraded and this package's constants are stale — a loud
// error instead of silently invalid transactions. It also caches the tip
// height for confirmations and expiry-height computation.
func (c *chain) checkNetwork(ctx context.Context) error {
	c.netOnce.Do(func() {
		if c.configErr != nil {
			c.netErr = c.configErr
			return
		}
		info, err := c.client.blockchainInfo(ctx)
		if err != nil {
			c.netErr = fmt.Errorf("verify testnet endpoint: %w", err)
			return
		}
		if info.Meta.Network != "testnet" {
			c.netErr = fmt.Errorf("zcash: endpoint %s reports network %q, want \"testnet\" (ADR 0002)", c.apiBase, info.Meta.Network)
			return
		}
		if info.Data.Chain != "test" {
			c.netErr = fmt.Errorf("zcash: endpoint %s reports chain %q, want \"test\" (ADR 0002)", c.apiBase, info.Data.Chain)
			return
		}
		want := fmt.Sprintf("%08x", consensusBranchID)
		if !strings.EqualFold(info.Data.Consensus.Chaintip, want) {
			c.netErr = fmt.Errorf("zcash: endpoint %s reports consensus branch ID %q, this package targets %s — the network may have upgraded; re-verify the branch ID (ADR 0008)", c.apiBase, info.Data.Consensus.Chaintip, want)
			return
		}
		c.tipHeight = info.Data.Blocks
	})
	return c.netErr
}

// Balance returns the confirmed balance in zatoshis as a decimal string.
// It sums the confirmed UTXO set (the API's utxos endpoint is explicitly
// confirmed-only, basis="confirmed").
func (c *chain) Balance(ctx context.Context, address string) (string, error) {
	if err := c.ValidateAddress(address); err != nil {
		return "", err
	}
	if err := c.checkNetwork(ctx); err != nil {
		return "", err
	}
	set, err := c.client.addressUTXOs(ctx, address)
	if err != nil {
		return "", fmt.Errorf("balance of %s: %w", address, err)
	}
	return set.TotalValueZat, nil
}

// ListTransactions returns recent transactions involving address, newest
// first, capped at limit entries (limit <= 0 defaults to 10). Each history
// entry is expanded with its transaction detail so amounts, fees,
// counterparties and confirmations are mapped the same way as the bitcoin
// package maps mempool.space data.
func (c *chain) ListTransactions(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	if err := c.ValidateAddress(address); err != nil {
		return nil, err
	}
	if err := c.checkNetwork(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 10
	}
	history, err := c.client.addressHistory(ctx, address, limit)
	if err != nil {
		return nil, fmt.Errorf("transactions of %s: %w", address, err)
	}
	out := make([]chains.Tx, 0, len(history))
	for _, h := range history {
		detail, err := c.client.transaction(ctx, h.Txid)
		if err != nil {
			return nil, fmt.Errorf("transaction %s: %w", h.Txid, err)
		}
		tx, ok := classifyTx(address, detail, c.tipHeight)
		if ok {
			out = append(out, tx)
		}
	}
	return out, nil
}

// classifyTx converts one API transaction detail into a chains.Tx, the same
// way the bitcoin package classifies mempool.space transactions. ok is
// false when the transaction does not involve address at all.
func classifyTx(address string, d *txDetail, tip int64) (chains.Tx, bool) {
	var inSum, outSum, toUs, notUs int64
	var fromAddr, toAddr string
	ourInput := false
	for _, in := range d.Inputs {
		v, err := strconv.ParseInt(in.Value, 10, 64)
		if err != nil || v < 0 {
			continue // coinbase or unavailable input value
		}
		inSum += v
		if in.Address == address {
			ourInput = true
		} else if fromAddr == "" && in.Address != "" {
			fromAddr = in.Address
		}
	}
	for _, o := range d.Outputs {
		v, err := strconv.ParseInt(o.Value, 10, 64)
		if err != nil || v < 0 {
			continue
		}
		outSum += v
		if o.Address == address {
			toUs += v
		} else {
			notUs += v
			if toAddr == "" && o.Address != "" {
				toAddr = o.Address
			}
		}
	}
	tx := chains.Tx{Hash: d.Txid}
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
		if d.FeeZat != "" {
			tx.FeeBase = d.FeeZat
		} else {
			tx.FeeBase = strconv.FormatInt(inSum-outSum, 10)
		}
	case toUs > 0:
		tx.Incoming = true
		tx.From = fromAddr
		tx.To = address
		tx.AmountBase = strconv.FormatInt(toUs, 10)
		tx.FeeBase = "0" // the sender paid the fee, not us
	default:
		return chains.Tx{}, false
	}
	if d.Confirmations > 0 {
		tx.Status = "confirmed"
		tx.Confirmations = d.Confirmations
	} else if bh := int64(d.BlockHeight); bh > 0 && tip > 0 {
		tx.Status = "confirmed"
		tx.Confirmations = tip - bh + 1
		if tx.Confirmations < 0 {
			tx.Confirmations = 0
		}
	} else {
		tx.Status = "pending"
	}
	if d.BlockTime != "" {
		if unix, err := strconv.ParseInt(d.BlockTime, 10, 64); err == nil {
			tx.Time = time.Unix(unix, 0).UTC()
		}
	}
	return tx, true
}

// Send builds, signs (locally, ZIP-244 SIGHASH_ALL) and broadcasts a
// transfer of amountBase zatoshis from w to address `to`, returning the
// broadcast transaction hash. Only confirmed, mature UTXOs are spent;
// change above the dust threshold goes back to the wallet's own address.
// The fee follows ZIP-317 (Revision 3 parameters, NU8): the conventional
// fee of 1000 zatoshis per logical action with a grace window of 2 actions.
func (c *chain) Send(ctx context.Context, w *chains.Wallet, to string, amountBase string) (string, error) {
	destHash, err := decodeTransparentAddress(to)
	if err != nil {
		return "", fmt.Errorf("destination: %w", err)
	}
	amount, err := strconv.ParseInt(amountBase, 10, 64)
	if err != nil || amount <= 0 {
		return "", fmt.Errorf("invalid amount %q: must be a positive integer number of zatoshis", amountBase)
	}
	if amount < dustThreshold {
		return "", fmt.Errorf("invalid amount %d: below the dust threshold of %d zatoshis", amount, dustThreshold)
	}
	keyBytes, err := encoding.HexDecode(w.PrivateKeyHex)
	if err != nil || len(keyBytes) != 32 {
		return "", fmt.Errorf("wallet %q: private key is not 32 bytes of hex", w.ID)
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	pubKey := priv.PubKey().SerializeCompressed()
	ourHash := encoding.Hash160(pubKey)
	ourAddress, err := encodeTransparentAddress(testnetP2PKHPrefix, ourHash)
	if err != nil {
		return "", fmt.Errorf("derive address: %w", err)
	}
	if ourAddress != w.Address {
		return "", fmt.Errorf("wallet %q: address does not match its private key", w.ID)
	}

	if err := c.checkNetwork(ctx); err != nil {
		return "", err
	}
	height := c.tipHeight

	// 1. Confirmed, mature UTXOs only.
	set, err := c.client.addressUTXOs(ctx, w.Address)
	if err != nil {
		return "", fmt.Errorf("fetch utxos of %s: %w", w.Address, err)
	}
	spendable := make([]utxo, 0, len(set.UTXOs))
	for _, u := range set.UTXOs {
		v, err := strconv.ParseInt(u.ValueZat, 10, 64)
		if err != nil || v <= 0 {
			continue
		}
		if u.Coinbase && u.Confirmations < coinbaseMaturity {
			continue // coinbase outputs need 100 confirmations
		}
		scriptPubKey, err := encoding.HexDecode(u.ScriptPubKey)
		if err != nil {
			return "", fmt.Errorf("utxo %s:%d: invalid scriptPubKey hex: %w", u.Txid, u.Vout, err)
		}
		spendable = append(spendable, utxo{
			txid:         u.Txid,
			vout:         u.Vout,
			value:        v,
			scriptPubKey: scriptPubKey,
		})
	}
	if len(spendable) == 0 {
		return "", fmt.Errorf("insufficient funds: no spendable confirmed utxos for %s", w.Address)
	}

	// 2. Coin selection, largest first, with change above dust.
	selected, change, fee, err := selectUTXOs(spendable, amount)
	if err != nil {
		return "", err
	}

	// 3. Build the v5 transparent transaction (ZIP-225) targeting the
	// current consensus branch, expiring expiryDelta blocks ahead.
	tx := &transaction{
		version:      txVersionV5,
		versionGroup: versionGroupIDV5,
		branchID:     consensusBranchID,
		lockTime:     0,
		expiryHeight: uint32(height) + expiryDelta,
	}
	for _, u := range selected {
		op, err := outpointFromTxid(u.txid, u.vout)
		if err != nil {
			return "", fmt.Errorf("utxo %s:%d: %w", u.txid, u.vout, err)
		}
		tx.inputs = append(tx.inputs, txInput{outpoint: op, sequence: 0xFFFFFFFF})
	}
	tx.outputs = append(tx.outputs, txOutput{value: amount, scriptPubKey: p2pkhScript(destHash)})
	if change > 0 {
		tx.outputs = append(tx.outputs, txOutput{value: change, scriptPubKey: p2pkhScript(ourHash)})
	}

	// 4. Sign every input (ZIP-244, SIGHASH_ALL) with the spent coin's
	// value and scriptPubKey as committed by the digest.
	spent := make([]spentCoin, len(selected))
	for i, u := range selected {
		spent[i] = spentCoin{value: u.value, scriptPubKey: u.scriptPubKey}
	}
	for i := range tx.inputs {
		if err := signInput(tx, i, priv, pubKey, spent); err != nil {
			return "", fmt.Errorf("sign input %d: %w", i, err)
		}
	}

	// 5. Serialize and broadcast; verify the endpoint agrees with our
	// computed txid when it reports one. The fee actually paid is
	// inputs − outputs, which must equal the selected fee.
	raw := tx.serialize()
	txid := tx.txid()
	var inTotal, outTotal int64
	for _, u := range selected {
		inTotal += u.value
	}
	for _, o := range tx.outputs {
		outTotal += o.value
	}
	if inTotal-outTotal != fee {
		return "", fmt.Errorf("internal error: fee mismatch (%d paid, %d selected)", inTotal-outTotal, fee)
	}
	resp, err := c.client.broadcast(ctx, encoding.HexEncode(raw))
	if err != nil {
		return "", fmt.Errorf("broadcast: %w", err)
	}
	if resp != "" && !strings.EqualFold(resp, txid) {
		return "", fmt.Errorf("broadcast: endpoint returned txid %s but the signed transaction hashes to %s", resp, txid)
	}
	return txid, nil
}
