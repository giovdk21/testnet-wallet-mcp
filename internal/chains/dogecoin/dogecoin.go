// Package dogecoin implements the chains.Chain contract for Dogecoin
// testnet (ADR 0012): legacy P2PKH base58check addresses (testnet prefix
// 0x71, "n…"), the legacy pre-segwit sighash algorithm, secp256k1. Dogecoin
// never adopted segwit, so there is no bech32 and no BIP-143 here — the
// signing code in tx.go is the pre-segwit algorithm, pinned by the
// published Bitcoin Core legacy sighash test vectors.
//
// Consensus and policy constants were verified against primary sources on
// 2026-12-30 (see the worker report tmp/orchestrate/reports/doge.json):
//   - testnet P2PKH prefix 0x71, P2SH 0xc4, WIF 0xf1 (dogecoin/dogecoin
//     src/chainparams.cpp), cross-checked against live testnet addresses;
//   - fee rate 0.01 DOGE/kB and dust/discard threshold 0.01 DOGE
//     (src/policy/policy.h, src/validation.h, src/wallet/wallet.h);
//   - testnet genesis block bb0a7826…50559e (src/chainparams.cpp), used as
//     the lazy testnet-only network marker (ADR 0002).
//
// Chain data comes from an Esplora/electrs-style public API (ADR 0006);
// keys are generated and transactions signed locally (ADR 0004, ADR 0005) —
// only signed raw transactions ever leave the process, and private key
// material never appears in errors.
package dogecoin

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

// DefaultAPIURL is the Dogecoin testnet Esplora/electrs-style API base used
// when Config.DOGEAPIURL is empty (ADR 0006). It is the community
// electrs-doge testnet instance referenced by dogecoin/dogecoin discussion
// #3626, the Dogecoin Developer Forum and the DogecoinTestnetWallet
// project, and the API backend of the doge-testnet-explorer.qed.me
// explorer. Probed 2026-12-30: the instance was UNREACHABLE at
// implementation time (HTTP 522/000 on every path) — see the worker
// report's concerns; the base URL is configurable for when it (or another
// electrs-doge instance) is up.
const DefaultAPIURL = "https://doge-electrs-testnet-demo.qed.me"

// explorerTxBase is the human-facing testnet explorer transaction URL
// pattern (blockexplorer.one/dogecoin/testnet/tx/<txid>, verified HTTP 200
// on 2026-12-30 with a live testnet txid).
const explorerTxBase = "https://blockexplorer.one/dogecoin/testnet/tx/"

// testnetGenesisHash is the Dogecoin testnet genesis block hash
// (dogecoin/dogecoin src/chainparams.cpp CTestNetParams:
// bb0a78264637406b6360aad926284d544d7049f45189db5664f3c4d07350559e; the
// mainnet genesis is 1a91e3da…55691). It serves as the lazy testnet-only
// network marker (ADR 0002): an Esplora API answers GET /block/<hash> only
// for blocks of the chain it serves, so a successful fetch of this hash
// proves the endpoint is on Dogecoin testnet.
const testnetGenesisHash = "bb0a78264637406b6360aad926284d544d7049f45189db5664f3c4d07350559e"

// chain implements chains.Chain for Dogecoin testnet.
type chain struct {
	apiBase string
	client  *apiClient

	// configErr is set by New when the configured URL clearly targets
	// mainnet (ADR 0002); every network operation returns it.
	configErr error

	netOnce sync.Once
	netErr  error
}

// New returns a chains.Chain for Dogecoin testnet. An empty apiURL selects
// DefaultAPIURL. A URL that clearly targets mainnet is recorded and refused
// on first use (ADR 0002 testnet-only enforcement); the endpoint is
// additionally verified lazily on first use against the testnet genesis
// block hash, like the solana package's genesis-hash check.
func New(apiURL string) chains.Chain {
	base := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	c := &chain{}
	if base == "" {
		base = DefaultAPIURL
	}
	lower := strings.ToLower(base)
	switch {
	case strings.Contains(lower, "mainnet"),
		// QED's MAINNET electrs/explorer hosts (the testnet hosts contain
		// "testnet" and do not match these substrings).
		strings.Contains(lower, "doge-electrs-demo.qed.me"),
		strings.Contains(lower, "doge-explorer.qed.me"):
		c.configErr = fmt.Errorf("dogecoin: configured API URL %q appears to target mainnet; this wallet is testnet-only (ADR 0002)", base)
	}
	c.apiBase = base
	c.client = newAPIClient(base)
	return c
}

func init() {
	chains.RegisterFactory(chains.IDDOGE, func(cfg chains.Config) chains.Chain {
		return New(cfg.DOGEAPIURL)
	})
}

// ID returns the chain identifier ("doge-testnet").
func (c *chain) ID() chains.ID { return chains.IDDOGE }

// DisplayName is the human-readable network name.
func (c *chain) DisplayName() string { return "Dogecoin testnet" }

// Info returns the static chain metadata (ADR 0007/0012).
func (c *chain) Info() chains.ChainInfo {
	return chains.ChainInfo{
		Blockchain:   "Dogecoin",
		Network:      "testnet",
		Currency:     "TDOGE",
		CurrencyName: "Testnet Dogecoin",
	}
}

// Decimals is 8: the display unit is DOGE, the base unit is the koinu.
func (c *chain) Decimals() int { return 8 }

// ExplorerTxURL returns the human-facing testnet explorer URL for a tx hash.
func (c *chain) ExplorerTxURL(txHash string) string { return explorerTxBase + txHash }

// NewWallet generates a fresh random 32-byte secp256k1 private key and
// derives its testnet P2PKH address (ADR 0005): compressed pubkey, Hash160,
// base58check with the testnet prefix 0x71. Wallet.ID is left empty; the
// store assigns it.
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
		Chain:         chains.IDDOGE,
		Label:         label,
		Address:       address,
		PrivateKeyHex: encoding.HexEncode(keyBytes[:]),
		CreatedAt:     time.Now(),
	}, nil
}

// ValidateAddress returns an error if address is not a valid Dogecoin
// testnet P2PKH (n…) address. Mainnet prefixes are rejected with an error
// naming the testnet-only scope (ADR 0002); testnet P2SH is rejected as out
// of scope (ADR 0012).
func (c *chain) ValidateAddress(address string) error {
	_, err := decodeAddress(address)
	return err
}

// checkNetwork performs the lazy testnet-only verification (ADR 0002) on
// first use and caches the result: the configured-URL check, then the live
// endpoint's network marker — a successful GET /block/<testnet genesis
// hash>. An Esplora API only answers block queries for the chain it serves,
// so this proves the endpoint is on Dogecoin testnet; a mainnet or
// wrong-chain endpoint is refused with a loud error instead of being
// silently used.
func (c *chain) checkNetwork(ctx context.Context) error {
	c.netOnce.Do(func() {
		if c.configErr != nil {
			c.netErr = c.configErr
			return
		}
		info, err := c.client.block(ctx, testnetGenesisHash)
		if err != nil {
			c.netErr = fmt.Errorf("verify testnet endpoint %s (genesis block %s): %w", c.apiBase, testnetGenesisHash, err)
			return
		}
		if info.ID != "" && !strings.EqualFold(info.ID, testnetGenesisHash) {
			c.netErr = fmt.Errorf("dogecoin: endpoint %s returned block id %q for the testnet genesis query, want %s — wrong chain (ADR 0002)", c.apiBase, info.ID, testnetGenesisHash)
			return
		}
		if info.Hash != "" && !strings.EqualFold(info.Hash, testnetGenesisHash) {
			c.netErr = fmt.Errorf("dogecoin: endpoint %s returned block hash %q for the testnet genesis query, want %s — wrong chain (ADR 0002)", c.apiBase, info.Hash, testnetGenesisHash)
			return
		}
	})
	return c.netErr
}

// Balance returns the confirmed balance in koinu as a decimal string:
// chain_stats.funded_txo_sum − chain_stats.spent_txo_sum (mempool stats are
// deliberately ignored).
func (c *chain) Balance(ctx context.Context, address string) (string, error) {
	if err := c.ValidateAddress(address); err != nil {
		return "", err
	}
	if err := c.checkNetwork(ctx); err != nil {
		return "", err
	}
	info, err := c.client.address(ctx, address)
	if err != nil {
		return "", fmt.Errorf("balance of %s: %w", address, err)
	}
	confirmed := info.ChainStats.FundedTxoSum - info.ChainStats.SpentTxoSum
	return strconv.FormatInt(confirmed, 10), nil
}

// ListTransactions returns recent transactions involving address, newest
// first, capped at limit entries (limit <= 0 defaults to 10). Incoming means
// an output pays address; outgoing means an input spends from address (a
// self-transfer counts as outgoing, with amount = what did not come back).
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
	txs, err := c.client.addressTxs(ctx, address)
	if err != nil {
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
		t, err := c.client.tipHeight(ctx)
		if err != nil {
			return 0, fmt.Errorf("tip height: %w", err)
		}
		tip = t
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

// Send builds, signs (locally, legacy SIGHASH_ALL) and broadcasts a transfer
// of amountBase koinu from w to address `to`, returning the broadcast
// transaction hash. Only confirmed UTXOs are spent; change at or above the
// verified dust threshold goes back to the wallet's own address. The fee
// uses the verified Dogecoin Core wallet default rate of 0.01 DOGE/kB
// (1000 koinu/byte) — a constant, so sending does not depend on a fee
// estimate endpoint.
func (c *chain) Send(ctx context.Context, w *chains.Wallet, to string, amountBase string) (string, error) {
	destHash, err := decodeAddress(to)
	if err != nil {
		return "", fmt.Errorf("destination: %w", err)
	}
	amount, err := strconv.ParseInt(amountBase, 10, 64)
	if err != nil || amount <= 0 {
		return "", fmt.Errorf("invalid amount %q: must be a positive integer number of koinu", amountBase)
	}
	if amount < dustThreshold {
		return "", fmt.Errorf("invalid amount %d: below the dust threshold of %d koinu (0.01 TDOGE)", amount, dustThreshold)
	}
	keyBytes, err := encoding.HexDecode(w.PrivateKeyHex)
	if err != nil || len(keyBytes) != 32 {
		return "", fmt.Errorf("wallet %q: private key is not 32 bytes of hex", w.ID)
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	pubKey := priv.PubKey().SerializeCompressed()
	ourHash := encoding.Hash160(pubKey)
	ourAddress := encodeAddress(testnetP2PKHPrefix, ourHash)
	if ourAddress != w.Address {
		return "", fmt.Errorf("wallet %q: address does not match its private key", w.ID)
	}

	if err := c.checkNetwork(ctx); err != nil {
		return "", err
	}

	// 1. Confirmed UTXOs only.
	utxos, err := c.client.addressUTXOs(ctx, w.Address)
	if err != nil {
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

	// 2. Coin selection, largest first, with change above dust, at the
	// verified constant fee rate.
	selected, change, _, err := selectUTXOs(confirmed, amount)
	if err != nil {
		return "", err
	}

	// 3. Build the legacy transaction (version 1, locktime 0, sequence
	// 0xFFFFFFFF) — no segwit marker, flag, or witness anywhere.
	inputs := make([]txInput, 0, len(selected))
	for _, u := range selected {
		op, err := outpointFromTxid(u.Txid, u.Vout)
		if err != nil {
			return "", fmt.Errorf("utxo %s:%d: %w", u.Txid, u.Vout, err)
		}
		inputs = append(inputs, txInput{outpoint: op, sequence: 0xFFFFFFFF})
	}
	outputs := []txOutput{{value: amount, script: p2pkhScript(destHash)}}
	if change > 0 {
		outputs = append(outputs, txOutput{value: change, script: p2pkhScript(ourHash)})
	}
	tx := &transaction{
		version:  1,
		inputs:   inputs,
		outputs:  outputs,
		locktime: 0,
	}

	// 4. Sign every input (legacy SIGHASH_ALL); the scriptCode of a P2PKH
	// input is the P2PKH scriptPubKey of the spent output.
	scriptCode := p2pkhScript(ourHash)
	for i := range tx.inputs {
		if err := signInput(tx, i, priv, pubKey, scriptCode); err != nil {
			return "", fmt.Errorf("sign input %d: %w", i, err)
		}
	}

	// 5. Serialize (legacy serialization), hex-encode and broadcast; the
	// endpoint answers with the txid as plain text, which must match the
	// locally computed txid.
	raw := tx.serialize()
	txid, err := c.client.broadcast(ctx, encoding.HexEncode(raw))
	if err != nil {
		return "", fmt.Errorf("broadcast: %w", err)
	}
	if want := txidFromRaw(raw); !strings.EqualFold(txid, want) {
		return "", fmt.Errorf("broadcast: endpoint returned txid %s but the signed transaction hashes to %s", txid, want)
	}
	return txid, nil
}
