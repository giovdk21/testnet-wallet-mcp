package dogecoin

import (
	"context"
	"fmt"
	"strings"

	"github.com/giovdk21/testnet-wallet-mcp/internal/rpc"
)

// apiClient is the HTTPS client for a Dogecoin testnet Esplora/electrs-style
// API (ADR 0006: public APIs, no nodes) — the same REST shape the bitcoin
// package uses against mempool.space. The default backend is the community
// electrs-doge testnet instance https://doge-electrs-testnet-demo.qed.me
// (referenced by dogecoin/dogecoin discussion #3626, the Dogecoin Developer
// Forum, and the DogecoinTestnetWallet project); the base URL is
// configurable via Config.DOGEAPIURL.
//
// Endpoints used (Esplora HTTP API shape):
//
//	GET  /block/:hash              block header JSON (id, height, ...)
//	GET  /blocks/tip/height        bare number
//	GET  /address/:address         chain_stats/mempool_stats sums
//	GET  /address/:address/utxo    UTXO list
//	GET  /address/:address/txs     transaction list, newest first
//	POST /tx                       broadcast raw tx hex, answers the txid as
//	                               plain text
type apiClient struct {
	base string
}

func newAPIClient(base string) *apiClient {
	return &apiClient{base: strings.TrimRight(base, "/")}
}

// blockInfo mirrors GET /block/:hash (only the fields this package uses).
// Esplora implementations name the block hash field "id"; "hash" is accepted
// defensively.
type blockInfo struct {
	ID     string `json:"id"`
	Hash   string `json:"hash"`
	Height int64  `json:"height"`
}

// block fetches one block by hash. A non-200 answer (unknown hash) surfaces
// as an error via the rpc helper.
func (c *apiClient) block(ctx context.Context, hash string) (*blockInfo, error) {
	var info blockInfo
	if err := rpc.GetJSON(ctx, c.base+"/block/"+hash, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// tipHeight fetches GET /blocks/tip/height, which answers with a bare
// number (valid JSON, decodes into an int64).
func (c *apiClient) tipHeight(ctx context.Context) (int64, error) {
	var tip int64
	if err := rpc.GetJSON(ctx, c.base+"/blocks/tip/height", &tip); err != nil {
		return 0, err
	}
	return tip, nil
}

// addressInfo mirrors GET /address/:address; only the fields this package
// uses are decoded.
type addressInfo struct {
	ChainStats struct {
		FundedTxoSum int64 `json:"funded_txo_sum"`
		SpentTxoSum  int64 `json:"spent_txo_sum"`
	} `json:"chain_stats"`
}

// address fetches the address summary used for Balance.
func (c *apiClient) address(ctx context.Context, address string) (*addressInfo, error) {
	var info addressInfo
	if err := rpc.GetJSON(ctx, c.base+"/address/"+address, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// apiUTXO mirrors one entry of GET /address/:address/utxo.
type apiUTXO struct {
	Txid   string `json:"txid"`
	Vout   uint32 `json:"vout"`
	Value  int64  `json:"value"`
	Status struct {
		Confirmed   bool  `json:"confirmed"`
		BlockHeight int64 `json:"block_height"`
		BlockTime   int64 `json:"block_time"`
	} `json:"status"`
}

// addressUTXOs fetches the UTXO list of an address.
func (c *apiClient) addressUTXOs(ctx context.Context, address string) ([]apiUTXO, error) {
	var utxos []apiUTXO
	if err := rpc.GetJSON(ctx, c.base+"/address/"+address+"/utxo", &utxos); err != nil {
		return nil, err
	}
	return utxos, nil
}

// apiTx mirrors one transaction in the GET /address/:address/txs response
// (Esplora-style, newest first); only the fields this package uses are
// decoded. Prevout is nil for coinbase inputs or when the API omits
// prevout data.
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

// addressTxs fetches recent transactions involving an address, newest first.
func (c *apiClient) addressTxs(ctx context.Context, address string) ([]apiTx, error) {
	var txs []apiTx
	if err := rpc.GetJSON(ctx, c.base+"/address/"+address+"/txs", &txs); err != nil {
		return nil, err
	}
	return txs, nil
}

// broadcast submits a signed raw transaction (hex) via POST /tx and returns
// the txid the endpoint answers as plain text. HTTP error statuses (e.g. a
// rejected transaction) surface as errors via the rpc helper.
func (c *apiClient) broadcast(ctx context.Context, rawTxHex string) (string, error) {
	txid, err := rpc.PostText(ctx, c.base+"/tx", "text/plain", []byte(rawTxHex))
	if err != nil {
		return "", err
	}
	if txid == "" {
		return "", fmt.Errorf("broadcast: empty response")
	}
	return txid, nil
}
