// Package litecoin implements the chains.Chain contract for Litecoin
// testnet (chain ID "ltc-testnet", ADR 0011): native P2WPKH bech32
// addresses (HRP "tltc" → tltc1…), BIP-143 sighash, secp256k1 — modeled on
// the bitcoin package with Litecoin network parameters. Legacy P2PKH/P2SH
// and MWEB (tmweb1…) addresses are out of scope.
//
// Chain data comes from a public Litecoin testnet API (ADR 0006). Litecoin
// testnet has no first-party API like mempool.space, so the client speaks
// two dialects, detected lazily on first use (see client.go): an
// Esplora/mempool.space-compatible REST API (which supports broadcast), and
// the SoChain v3 API (https://sochain.com/api/v3, network LTCTEST) — the
// only keyless endpoint verified working at implementation time, but
// read-only (no broadcast). The base URL is configurable via
// Config.LTCAPIURL; the default is the SoChain v3 base.
//
// Keys are generated and transactions signed locally (ADR 0004, ADR 0005) —
// only signed raw transactions ever leave the process, and private key
// material never appears in errors. Testnet-only enforcement (ADR 0002) is
// structural: only the testnet HRP "tltc" is accepted, mainnet addresses
// (ltc1…, L…, M…, 3…) are rejected with a loud error, and the SoChain
// network marker (data.network == LTCTEST) is verified lazily.
package litecoin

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
)

// hrp is the bech32 human-readable part of Litecoin testnet addresses
// (src/chainparams.cpp: bech32_hrp = "tltc"; mainnet is "ltc").
const hrp = "tltc"

// chain is the single litecoin implementation (testnet only).
type chain struct {
	api *apiClient
}

// New returns a chains.Chain for Litecoin testnet. An empty apiURL means
// the verified default (the SoChain v3 base, https://sochain.com/api/v3);
// any Esplora/mempool.space-compatible base can be configured instead,
// which additionally enables transaction broadcast in Send.
func New(apiURL string) chains.Chain {
	base := strings.TrimRight(apiURL, "/")
	if base == "" {
		base = defaultAPIURL
	}
	return &chain{api: newAPIClient(base)}
}

func init() {
	chains.RegisterFactory(chains.IDLTC, func(cfg chains.Config) chains.Chain {
		return New(cfg.LTCAPIURL)
	})
}

// ID returns the chain identifier ("ltc-testnet").
func (c *chain) ID() chains.ID { return chains.IDLTC }

// DisplayName is the human-readable network name.
func (c *chain) DisplayName() string { return "Litecoin testnet" }

// Info returns the static chain metadata (ADR 0007, ADR 0011).
func (c *chain) Info() chains.ChainInfo {
	return chains.ChainInfo{
		Blockchain:   "Litecoin",
		Network:      "testnet",
		Currency:     "TLTC",
		CurrencyName: "Testnet Litecoin",
	}
}

// Decimals is 8: the display unit is LTC, the base unit is the litoshi.
func (c *chain) Decimals() int { return 8 }

// ExplorerTxURL returns the human-facing testnet explorer URL for a tx hash
// (sochain.com/ltctest, verified working at implementation time).
func (c *chain) ExplorerTxURL(txHash string) string { return explorerTxBase + txHash }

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
		Chain:         chains.IDLTC,
		Label:         label,
		Address:       address,
		PrivateKeyHex: encoding.HexEncode(keyBytes[:]),
		CreatedAt:     time.Now(),
	}, nil
}

// Base58 version bytes (src/chainparams.cpp base58Prefixes), used only to
// give precise network errors in ValidateAddress.
const (
	base58MainP2PKH = 48  // 'L…' mainnet P2PKH
	base58MainP2SH  = 5   // '3…' mainnet legacy P2SH
	base58MainP2SH2 = 50  // 'M…' mainnet P2SH (MWEB-era)
	base58TestP2PKH = 111 // 'm…'/'n…' testnet P2PKH
	base58TestP2SH  = 196 // '2…' testnet legacy P2SH
	base58TestP2SH2 = 58  // 'Q…' testnet P2SH (MWEB-era)
	base58TestWIF   = 239 // testnet WIF
	base58MainWIF   = 176 // mainnet WIF
)

// validateP2WPKH decodes address and requires the testnet HRP "tltc",
// witness version 0, and a 20-byte program (P2WPKH only). It returns the
// witness program on success. Mainnet addresses are rejected with an error
// naming the testnet-only scope (ADR 0002); testnet legacy and MWEB
// addresses are rejected as out of scope (ADR 0011).
func validateP2WPKH(address string) ([20]byte, error) {
	var program [20]byte
	gotHRP, version, prog, err := encoding.DecodeSegWitAddress(address)
	if err == nil {
		switch gotHRP {
		case hrp:
			if version != 0 {
				return program, fmt.Errorf("invalid address %q: witness version %d (only v0 P2WPKH is supported)", address, version)
			}
			if len(prog) != 20 {
				return program, fmt.Errorf("invalid address %q: program is %d bytes (want 20 for P2WPKH)", address, len(prog))
			}
			copy(program[:], prog)
			return program, nil
		case "ltc":
			return program, fmt.Errorf("mainnet Litecoin address %q (HRP %q): this wallet is TESTNET-ONLY (chain ltc-testnet, ADR 0002) — use a tltc1… testnet address", address, gotHRP)
		case "tmweb":
			return program, fmt.Errorf("MWEB address %q (HRP %q) is out of scope (ADR 0011): only native P2WPKH tltc1… addresses are supported", address, gotHRP)
		default:
			return program, fmt.Errorf("invalid address %q: network prefix %q (want %q)", address, gotHRP, hrp)
		}
	}
	// Not bech32: try base58check to give a precise network error.
	if version, _, berr := encoding.Base58CheckDecode(address); berr == nil {
		switch version {
		case base58MainP2PKH, base58MainP2SH, base58MainP2SH2:
			return program, fmt.Errorf("mainnet Litecoin address %q (base58 version %d): this wallet is TESTNET-ONLY (chain ltc-testnet, ADR 0002) — use a tltc1… testnet address", address, version)
		case base58TestP2PKH, base58TestP2SH, base58TestP2SH2:
			return program, fmt.Errorf("testnet legacy address %q (base58 version %d) is out of scope (ADR 0011): only native P2WPKH tltc1… addresses are supported", address, version)
		case base58TestWIF, base58MainWIF:
			return program, fmt.Errorf("not an address: %q looks like a WIF private key — never share private key material", address)
		}
	}
	return program, fmt.Errorf("invalid address: %w", err)
}

// ValidateAddress returns an error if address is not a valid Litecoin
// testnet P2WPKH (tltc1…) address.
func (c *chain) ValidateAddress(address string) error {
	_, err := validateP2WPKH(address)
	return err
}

// Balance returns the confirmed balance in litoshis as a decimal string.
func (c *chain) Balance(ctx context.Context, address string) (string, error) {
	if _, err := validateP2WPKH(address); err != nil {
		return "", err
	}
	f, err := c.api.detect(ctx)
	if err != nil {
		return "", err
	}
	var confirmed int64
	switch f {
	case flavorEsplora:
		confirmed, err = c.api.esploraBalance(ctx, address)
	case flavorSoChain:
		confirmed, err = c.api.soChainBalance(ctx, address)
	default:
		err = fmt.Errorf("unknown API flavor")
	}
	if err != nil {
		return "", fmt.Errorf("balance of %s: %w", address, err)
	}
	return strconv.FormatInt(confirmed, 10), nil
}

// classifyTx converts one neutral transaction view into a chains.Tx. ok is
// false when the transaction does not involve address at all (defensive:
// the API should only return involving transactions). Incoming means an
// output pays address; outgoing means an input spends from address (a
// self-transfer counts as outgoing, with amount = what did not come back).
func classifyTx(address string, tv *txView) (tx chains.Tx, ok bool) {
	var inSum, outSum, toUs, notUs int64
	var fromAddr, toAddr string
	ourInput := false
	for _, vin := range tv.vin {
		if vin.prevout == nil {
			continue // coinbase or unavailable prevout data
		}
		inSum += vin.prevout.value
		if vin.prevout.address == address {
			ourInput = true
		} else if fromAddr == "" {
			fromAddr = vin.prevout.address
		}
	}
	for _, vout := range tv.vout {
		outSum += vout.value
		if vout.address == address {
			toUs += vout.value
		} else {
			notUs += vout.value
			if toAddr == "" {
				toAddr = vout.address
			}
		}
	}
	tx = chains.Tx{Hash: tv.txid}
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
		return chains.Tx{}, false
	}
	if tv.confirmed {
		tx.Status = "confirmed"
		tx.Confirmations = tv.confirmations
		if tx.Confirmations < 0 {
			tx.Confirmations = 0
		}
		tx.Time = time.Unix(tv.blockTime, 0).UTC()
	} else {
		tx.Status = "pending"
	}
	return tx, true
}

// ListTransactions returns recent transactions involving address, newest
// first, capped at limit entries (limit <= 0 defaults to 10).
func (c *chain) ListTransactions(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	if _, err := validateP2WPKH(address); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 10
	}
	f, err := c.api.detect(ctx)
	if err != nil {
		return nil, err
	}
	var views []*txView
	switch f {
	case flavorEsplora:
		txs, err := c.api.esploraTxs(ctx, address)
		if err != nil {
			return nil, fmt.Errorf("transactions of %s: %w", address, err)
		}
		if len(txs) > limit {
			txs = txs[:limit]
		}
		// The tip height is fetched at most once, and only when a confirmed
		// transaction actually needs it.
		tip := int64(-1)
		for i := range txs {
			var tipNow int64 = -1
			if txs[i].Status.Confirmed {
				if tip < 0 {
					t, terr := c.api.esploraTipHeight(ctx)
					if terr != nil {
						return nil, fmt.Errorf("tip height: %w", terr)
					}
					tip = t
				}
				tipNow = tip
			}
			views = append(views, esploraTxView(&txs[i], tipNow))
		}
	case flavorSoChain:
		ids, err := c.api.soChainHistoryTxids(ctx, address, limit)
		if err != nil {
			return nil, fmt.Errorf("transactions of %s: %w", address, err)
		}
		for i, id := range ids {
			if i == 0 {
				// Lazily verify the API-exposed network marker on the
				// first transaction (ADR 0002).
				if err := c.api.verifyNetwork(ctx, id); err != nil {
					return nil, err
				}
			}
			tv, err := c.api.soChainTxView(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("transaction %s: %w", id, err)
			}
			views = append(views, tv)
		}
	default:
		return nil, fmt.Errorf("unknown API flavor")
	}
	out := make([]chains.Tx, 0, len(views))
	for _, tv := range views {
		if tx, ok := classifyTx(address, tv); ok {
			out = append(out, tx)
		}
	}
	return out, nil
}

// esploraTxView maps an Esplora API transaction into the neutral txView,
// computing confirmations against tip (pass -1 when unknown/unconfirmed).
func esploraTxView(at *esploraTx, tip int64) *txView {
	tv := &txView{
		txid:        at.Txid,
		confirmed:   at.Status.Confirmed,
		blockHeight: at.Status.BlockHeight,
		blockTime:   at.Status.BlockTime,
	}
	if tv.confirmed && tip >= 0 {
		tv.confirmations = tip - tv.blockHeight + 1
		if tv.confirmations < 0 {
			tv.confirmations = 0
		}
	}
	for _, vin := range at.Vin {
		if vin.Prevout == nil {
			tv.vin = append(tv.vin, vinView{})
			continue
		}
		tv.vin = append(tv.vin, vinView{prevout: &prevoutView{
			address: vin.Prevout.ScriptpubkeyAddress,
			value:   vin.Prevout.Value,
		}})
	}
	for _, vout := range at.Vout {
		tv.vout = append(tv.vout, voutView{address: vout.ScriptpubkeyAddress, value: vout.Value})
	}
	return tv
}

// Send builds, signs (locally, BIP-143 SIGHASH_ALL) and broadcasts a
// transfer of amountBase litoshis from w to address `to`, returning the
// broadcast transaction hash. Only confirmed UTXOs are spent; change above
// the Litecoin dust threshold (2940 litoshis) goes back to the wallet's own
// address.
//
// Broadcast requires an Esplora-compatible API base. The default SoChain v3
// API is read-only (it has no broadcast endpoint): Send then returns the
// signed transaction's txid and raw hex in the error so it can be broadcast
// manually (e.g. litecoind sendrawtransaction), and names the configuration
// change that enables in-app withdrawals.
func (c *chain) Send(ctx context.Context, w *chains.Wallet, to string, amountBase string) (string, error) {
	destProgram, err := validateP2WPKH(to)
	if err != nil {
		return "", fmt.Errorf("destination: %w", err)
	}
	amount, err := strconv.ParseInt(amountBase, 10, 64)
	if err != nil || amount <= 0 {
		return "", fmt.Errorf("invalid amount %q: must be a positive integer number of litoshis", amountBase)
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

	f, err := c.api.detect(ctx)
	if err != nil {
		return "", err
	}

	// 1. Confirmed UTXOs only.
	var utxos []utxo
	switch f {
	case flavorEsplora:
		utxos, err = c.api.esploraUTXOs(ctx, w.Address)
	case flavorSoChain:
		utxos, err = c.api.soChainUTXOs(ctx, w.Address)
	default:
		err = fmt.Errorf("unknown API flavor")
	}
	if err != nil {
		return "", fmt.Errorf("fetch utxos of %s: %w", w.Address, err)
	}
	confirmed := make([]utxo, 0, len(utxos))
	for _, u := range utxos {
		if u.confirmed && u.value > 0 {
			confirmed = append(confirmed, u)
		}
	}
	if len(confirmed) == 0 {
		return "", fmt.Errorf("insufficient funds: no confirmed utxos for %s", w.Address)
	}

	// 2. Fee rate in sat/vB.
	var feeRate int64
	switch f {
	case flavorEsplora:
		feeRate, err = c.api.esploraFeeRate(ctx)
	case flavorSoChain:
		feeRate, err = c.api.soChainFeeRate(ctx)
	default:
		err = fmt.Errorf("unknown API flavor")
	}
	if err != nil {
		return "", fmt.Errorf("fetch fee estimate: %w", err)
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
		op, err := outpointFromTxid(u.txid, u.vout)
		if err != nil {
			return "", fmt.Errorf("utxo %s:%d: %w", u.txid, u.vout, err)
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
		if err := signInput(tx, i, priv, pubKey, scriptCode, selected[i].value); err != nil {
			return "", fmt.Errorf("sign input %d: %w", i, err)
		}
	}

	// 6. Serialize, hex-encode and broadcast.
	raw := tx.serialize()
	rawHex := encoding.HexEncode(raw)
	localTxid := txidFromRaw(raw)
	if f != flavorEsplora {
		// The SoChain v3 API is read-only: it has no broadcast endpoint
		// (v2 send_tx was retired; see sochain.com/docs/migrating). Hand
		// back the signed transaction for manual broadcast instead of
		// silently dropping it.
		return "", fmt.Errorf("broadcast unsupported: the configured API (%s) is the read-only SoChain v3 API, which has no broadcast endpoint — transaction %s was signed but NOT broadcast; raw hex for manual broadcast (e.g. litecoind sendrawtransaction): %s — or set LTCAPIURL to an Esplora-compatible Litecoin testnet API base (e.g. https://testnetscan.com/ltc-testnet/api) to enable in-app withdrawals", c.api.base, localTxid, rawHex)
	}
	txid, err := c.api.esploraBroadcast(ctx, rawHex)
	if err != nil {
		return "", fmt.Errorf("broadcast: %w", err)
	}
	if txid == "" {
		return "", fmt.Errorf("broadcast: empty response")
	}
	if !strings.EqualFold(txid, localTxid) {
		return "", fmt.Errorf("broadcast: endpoint returned txid %s but the signed transaction hashes to %s", txid, localTxid)
	}
	return txid, nil
}
