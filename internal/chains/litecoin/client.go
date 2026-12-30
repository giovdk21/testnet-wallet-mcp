package litecoin

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/rpc"
)

// API flavors. Litecoin testnet has no first-party public API (ADR 0011), so
// the client speaks the two dialects that actually exist for it:
//
//   - flavorEsplora: an Esplora / mempool.space-compatible REST API (the
//     shape the bitcoin package uses). Amounts are integer base units;
//     broadcast is POST /tx. Community instances exist (e.g.
//     https://testnetscan.com/ltc-testnet/api) but were ALL unreachable at
//     verification time (2026-12-30) — see the implementation report.
//   - flavorSoChain: the SoChain v3 API (https://sochain.com/api/v3, network
//     code LTCTEST) — the only keyless endpoint verified working on
//     2026-12-30. Amounts are 8-decimal coin strings; it is read-only (no
//     broadcast endpoint; v2 send_tx was retired).
//
// The flavor is detected lazily on first use: probe the Esplora tip-height
// endpoint first, then the SoChain network-info endpoint.
type flavor int

const (
	flavorUnknown flavor = iota
	flavorEsplora
	flavorSoChain
)

const (
	// defaultAPIURL is the SoChain v3 base — the only Litecoin testnet API
	// verified live (read-only) at implementation time. Override with
	// Config.LTCAPIURL / --ltc-api-url to point at an Esplora-compatible
	// instance, which additionally enables transaction broadcast.
	defaultAPIURL = "https://sochain.com/api/v3"

	// explorerTxBase is the human-facing testnet explorer transaction URL
	// prefix (verified HTTP 200 with a live txid on 2026-12-30). It is
	// independent of the data API base.
	explorerTxBase = "https://sochain.com/ltctest/tx/"

	// soChainNetwork is the SoChain network code for Litecoin testnet. It is
	// hard-coded into every SoChain path, which pins the network (ADR 0002).
	soChainNetwork = "LTCTEST"

	// maxFeeRate bounds the fee rate accepted from any API (sat/vB);
	// anything above is treated as a broken endpoint rather than signed over.
	maxFeeRate = 1000000

	// soChainPageSize is the fixed page size of SoChain list endpoints.
	soChainPageSize = 10
	// maxUTXOPages bounds UTXO pagination (10 pages = 100 UTXOs).
	maxUTXOPages = 10
	// maxHistoryPages bounds history pagination (5 pages = 50 transactions).
	maxHistoryPages = 5
)

// utxo is the neutral unspent-output representation both flavors map into.
type utxo struct {
	txid      string
	vout      uint32
	value     int64 // base units (litoshis)
	confirmed bool
}

// txView is the neutral transaction representation classifyTx works on.
type txView struct {
	txid          string
	confirmed     bool
	confirmations int64
	blockHeight   int64
	blockTime     int64
	vin           []vinView
	vout          []voutView
}

type vinView struct {
	prevout *prevoutView // nil for coinbase inputs or unavailable prevout data
}

type prevoutView struct {
	address string
	value   int64
}

type voutView struct {
	address string
	value   int64
}

// apiClient talks to one configurable API base URL in one of the two
// flavors. The zero value is not usable; construct via newAPIClient.
type apiClient struct {
	base string

	mu         sync.Mutex
	flavor     flavor
	netChecked bool
	netErr     error
}

func newAPIClient(base string) *apiClient {
	return &apiClient{base: base}
}

// detect returns the API flavor of the base URL, probing lazily on first
// use. A failed probe is NOT cached (transient outages must be retryable);
// a successful detection is.
func (c *apiClient) detect(ctx context.Context) (flavor, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.flavor != flavorUnknown {
		return c.flavor, nil
	}
	// Esplora probe: GET /blocks/tip/height answers a bare number, which is
	// valid JSON and decodes into an int64.
	var tip int64
	if err := rpc.GetJSON(ctx, c.base+"/blocks/tip/height", &tip); err == nil {
		c.flavor = flavorEsplora
		return c.flavor, nil
	}
	// SoChain v3 probe.
	var ni soChainNetworkInfo
	if err := c.soChainGet(ctx, "/network_info/"+soChainNetwork, &ni); err == nil && ni.BlockCount > 0 {
		c.flavor = flavorSoChain
		return c.flavor, nil
	}
	return flavorUnknown, fmt.Errorf("cannot determine the API flavor of %s: neither an Esplora-compatible endpoint (GET /blocks/tip/height) nor a SoChain v3 endpoint (GET /network_info/%s) answered", c.base, soChainNetwork)
}

// verifyNetwork lazily checks the network marker the SoChain API exposes
// (ADR 0002): transaction_status responses carry data.network, which must be
// LTCTEST. A definitive mismatch is cached and refused loudly; a transient
// fetch failure is returned without caching so a later call retries.
func (c *apiClient) verifyNetwork(ctx context.Context, txid string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.netChecked {
		return c.netErr
	}
	var st soChainTxStatus
	if err := c.soChainGet(ctx, "/transaction_status/"+soChainNetwork+"/"+txid, &st); err != nil {
		return fmt.Errorf("network check via transaction_status: %w", err)
	}
	if st.Network != soChainNetwork {
		c.netChecked = true
		c.netErr = fmt.Errorf("API reports network %q, want %q — refusing to use a non-testnet endpoint (testnet-only scope, ADR 0002)", st.Network, soChainNetwork)
		return c.netErr
	}
	c.netChecked = true
	return nil
}

// soChainEnvelope is the SoChain v3 response envelope:
// {"status":"success","data":{...}} or {"status":"fail","data":{"error_message":...}}.
type soChainEnvelope struct {
	Status string          `json:"status"`
	Data   json.RawMessage `json:"data"`
}

// soChainGet performs a GET against a SoChain v3 path (relative to the base
// URL), checks the envelope status and decodes data into out.
func (c *apiClient) soChainGet(ctx context.Context, path string, out any) error {
	var env soChainEnvelope
	if err := rpc.GetJSON(ctx, c.base+path, &env); err != nil {
		return err
	}
	if env.Status != "success" {
		var fail struct {
			ErrorMessage string `json:"error_message"`
		}
		if len(env.Data) > 0 {
			_ = json.Unmarshal(env.Data, &fail)
		}
		if fail.ErrorMessage != "" {
			return fmt.Errorf("sochain %s: %s", path, fail.ErrorMessage)
		}
		return fmt.Errorf("sochain %s: status %q", path, env.Status)
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return fmt.Errorf("decode sochain data from %s: %w", c.base+path, err)
		}
	}
	return nil
}

// coinToBase converts a SoChain 8-decimal coin string (e.g. "0.01000000")
// to base units (litoshis) exactly, never via floats.
func coinToBase(s string) (int64, error) {
	base, err := chains.ParseAmount(s, 8)
	if err != nil {
		return 0, fmt.Errorf("amount %q: %w", s, err)
	}
	n, err := strconv.ParseInt(base, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("amount %q out of int64 range", s)
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Esplora flavor (mirror of the bitcoin package's mempool.space client)
// ---------------------------------------------------------------------------

// esploraAddressInfo mirrors GET /address/:address; only the fields used are
// decoded.
type esploraAddressInfo struct {
	ChainStats struct {
		FundedTxoSum int64 `json:"funded_txo_sum"`
		SpentTxoSum  int64 `json:"spent_txo_sum"`
	} `json:"chain_stats"`
}

// esploraTx mirrors one transaction in GET /address/:address/txs
// (esplora-style, newest first).
type esploraTx struct {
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

// esploraUTXO mirrors one entry of GET /address/:address/utxo.
type esploraUTXO struct {
	Txid   string `json:"txid"`
	Vout   uint32 `json:"vout"`
	Value  int64  `json:"value"`
	Status struct {
		Confirmed bool `json:"confirmed"`
	} `json:"status"`
}

// esploraFees mirrors GET /v1/fees/recommended (values in sat/vB).
type esploraFees struct {
	FastestFee  int64 `json:"fastestFee"`
	HalfHourFee int64 `json:"halfHourFee"`
	HourFee     int64 `json:"hourFee"`
	EconomyFee  int64 `json:"economyFee"`
	MinimumFee  int64 `json:"minimumFee"`
}

// esploraBalance returns the confirmed balance in base units:
// chain_stats.funded_txo_sum − chain_stats.spent_txo_sum (mempool stats are
// deliberately ignored).
func (c *apiClient) esploraBalance(ctx context.Context, address string) (int64, error) {
	var info esploraAddressInfo
	if err := rpc.GetJSON(ctx, c.base+"/address/"+address, &info); err != nil {
		return 0, err
	}
	return info.ChainStats.FundedTxoSum - info.ChainStats.SpentTxoSum, nil
}

func (c *apiClient) esploraTxs(ctx context.Context, address string) ([]esploraTx, error) {
	var txs []esploraTx
	if err := rpc.GetJSON(ctx, c.base+"/address/"+address+"/txs", &txs); err != nil {
		return nil, err
	}
	return txs, nil
}

func (c *apiClient) esploraTipHeight(ctx context.Context) (int64, error) {
	var tip int64
	if err := rpc.GetJSON(ctx, c.base+"/blocks/tip/height", &tip); err != nil {
		return 0, err
	}
	return tip, nil
}

func (c *apiClient) esploraUTXOs(ctx context.Context, address string) ([]utxo, error) {
	var raw []esploraUTXO
	if err := rpc.GetJSON(ctx, c.base+"/address/"+address+"/utxo", &raw); err != nil {
		return nil, err
	}
	out := make([]utxo, 0, len(raw))
	for _, u := range raw {
		out = append(out, utxo{txid: u.Txid, vout: u.Vout, value: u.Value, confirmed: u.Status.Confirmed})
	}
	return out, nil
}

// esploraFeeRate returns the fee rate in sat/vB (halfHourFee, with defensive
// fallbacks, floored at 1).
func (c *apiClient) esploraFeeRate(ctx context.Context) (int64, error) {
	var fees esploraFees
	if err := rpc.GetJSON(ctx, c.base+"/v1/fees/recommended", &fees); err != nil {
		return 0, err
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
	return feeRate, nil
}

// esploraBroadcast POSTs the raw transaction hex to /tx and returns the
// txid the endpoint answers with (plain text).
func (c *apiClient) esploraBroadcast(ctx context.Context, rawHex string) (string, error) {
	return rpc.PostText(ctx, c.base+"/tx", "text/plain", []byte(rawHex))
}

// ---------------------------------------------------------------------------
// SoChain v3 flavor (network code LTCTEST; amounts are coin strings)
// ---------------------------------------------------------------------------

type soChainBalance struct {
	Confirmed   string `json:"confirmed"`
	Unconfirmed string `json:"unconfirmed"`
}

type soChainHistoryPage struct {
	Transactions []struct {
		Hash  string `json:"hash"`
		Time  int64  `json:"time"`
		Block *int64 `json:"block"`
	} `json:"transactions"`
}

type soChainTxDetail struct {
	Hash          string `json:"hash"`
	Confirmations int64  `json:"confirmations"`
	BlockHeight   int64  `json:"block_height"`
	Time          int64  `json:"time"`
	Fee           string `json:"fee"`
	Inputs        []struct {
		Value          string `json:"value"`
		Address        string `json:"address"`
		PreviousOutput *struct {
			Hash  string `json:"hash"`
			Index uint32 `json:"index"`
		} `json:"previous_output"`
	} `json:"inputs"`
	Outputs []struct {
		Value   string `json:"value"`
		Address string `json:"address"`
		Type    string `json:"type"`
	} `json:"outputs"`
}

type soChainTxStatus struct {
	Network       string `json:"network"`
	Status        string `json:"status"`
	BlockHeight   int64  `json:"block_height"`
	Confirmations int64  `json:"confirmations"`
}

type soChainUTXOPage struct {
	Outputs []struct {
		Hash    string `json:"hash"`
		Index   uint32 `json:"index"`
		Script  string `json:"script"`
		Address string `json:"address"`
		Value   string `json:"value"`
		Block   *int64 `json:"block"`
		TxHex   string `json:"tx_hex"`
	} `json:"outputs"`
}

type soChainNetworkInfo struct {
	BlockCount int64 `json:"block_count"`
	Mempool    struct {
		Blocks []struct {
			BlockNum           int64 `json:"block_num"`
			MedianFeeRate      int64 `json:"median_fee_rate"`
			MinFeeRatePossible int64 `json:"min_fee_rate_possible"`
		} `json:"blocks"`
	} `json:"mempool"`
}

// soChainBalance returns the confirmed balance in base units (the
// unconfirmed field is deliberately ignored).
func (c *apiClient) soChainBalance(ctx context.Context, address string) (int64, error) {
	var b soChainBalance
	if err := c.soChainGet(ctx, "/balance/"+soChainNetwork+"/"+address, &b); err != nil {
		return 0, err
	}
	return coinToBase(b.Confirmed)
}

// soChainHistoryTxids returns up to limit transaction hashes involving
// address, newest first, paginating (10 per page) as needed.
func (c *apiClient) soChainHistoryTxids(ctx context.Context, address string, limit int) ([]string, error) {
	var ids []string
	for page := 1; page <= maxHistoryPages && len(ids) < limit; page++ {
		var p soChainHistoryPage
		path := fmt.Sprintf("/transactions/%s/%s/%d", soChainNetwork, address, page)
		if err := c.soChainGet(ctx, path, &p); err != nil {
			return nil, err
		}
		for _, t := range p.Transactions {
			ids = append(ids, t.Hash)
			if len(ids) >= limit {
				break
			}
		}
		if len(p.Transactions) < soChainPageSize {
			break // short page: last one
		}
	}
	return ids, nil
}

// soChainTxView fetches one transaction's detail and maps it into the
// neutral txView (amounts converted from coin strings to base units).
func (c *apiClient) soChainTxView(ctx context.Context, txid string) (*txView, error) {
	var d soChainTxDetail
	if err := c.soChainGet(ctx, "/transaction/"+soChainNetwork+"/"+txid, &d); err != nil {
		return nil, err
	}
	tv := &txView{
		txid:          d.Hash,
		confirmed:     d.Confirmations > 0,
		confirmations: d.Confirmations,
		blockHeight:   d.BlockHeight,
		blockTime:     d.Time,
	}
	for _, in := range d.Inputs {
		if in.PreviousOutput == nil || in.Address == "" {
			tv.vin = append(tv.vin, vinView{}) // coinbase or unavailable prevout
			continue
		}
		v, err := coinToBase(in.Value)
		if err != nil {
			return nil, fmt.Errorf("tx %s input value: %w", txid, err)
		}
		tv.vin = append(tv.vin, vinView{prevout: &prevoutView{address: in.Address, value: v}})
	}
	for _, out := range d.Outputs {
		v, err := coinToBase(out.Value)
		if err != nil {
			return nil, fmt.Errorf("tx %s output value: %w", txid, err)
		}
		tv.vout = append(tv.vout, voutView{address: out.Address, value: v})
	}
	return tv, nil
}

// soChainUTXOs returns the address's unspent outputs (oldest first),
// paginating up to maxUTXOPages pages. Confirmed means the output's
// block field is set (null while unconfirmed).
func (c *apiClient) soChainUTXOs(ctx context.Context, address string) ([]utxo, error) {
	var out []utxo
	for page := 1; page <= maxUTXOPages; page++ {
		var p soChainUTXOPage
		path := fmt.Sprintf("/unspent_outputs/%s/%s/%d", soChainNetwork, address, page)
		if err := c.soChainGet(ctx, path, &p); err != nil {
			return nil, err
		}
		for _, o := range p.Outputs {
			v, err := coinToBase(o.Value)
			if err != nil {
				return nil, fmt.Errorf("utxo %s:%d value: %w", o.Hash, o.Index, err)
			}
			out = append(out, utxo{txid: o.Hash, vout: o.Index, value: v, confirmed: o.Block != nil})
		}
		if len(p.Outputs) < soChainPageSize {
			break // short page: last one
		}
	}
	return out, nil
}

// soChainFeeRate returns the fee rate in sat/vB from the mempool projection
// of network_info: the next block's median fee rate, falling back to the
// minimum possible rate, then to 1 sat/vB (the Litecoin minimum relay fee
// rate, DEFAULT_MIN_RELAY_TX_FEE = 1000 sat/kvB) when the mempool is empty.
func (c *apiClient) soChainFeeRate(ctx context.Context) (int64, error) {
	var ni soChainNetworkInfo
	if err := c.soChainGet(ctx, "/network_info/"+soChainNetwork, &ni); err != nil {
		return 0, err
	}
	for _, b := range ni.Mempool.Blocks {
		if b.BlockNum != 1 {
			continue
		}
		if b.MedianFeeRate > 0 {
			return b.MedianFeeRate, nil
		}
		if b.MinFeeRatePossible > 0 {
			return b.MinFeeRatePossible, nil
		}
	}
	return 1, nil
}
