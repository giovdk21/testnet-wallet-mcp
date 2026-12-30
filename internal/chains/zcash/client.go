package zcash

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/giovdk21/testnet-wallet-mcp/internal/rpc"
)

// apiClient is the HTTPS client for the Zcash testnet explorer API
// (ADR 0006: public APIs, no nodes). The default backend is
// https://api.testnet.zecblock.com/v1 (verified 2026-12-30); the base URL
// is configurable via Config.ZECAPIURL. Response field types follow the
// live API: exact zatoshi amounts are decimal strings, while some heights
// and counts arrive as JSON numbers and others as strings, so numeric
// fields that vary are decoded with flexInt.
type apiClient struct {
	base string
}

func newAPIClient(base string) *apiClient {
	return &apiClient{base: strings.TrimRight(base, "/")}
}

// flexInt decodes a JSON number or a quoted decimal string into an int64.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("flexInt: cannot parse %q", s)
	}
	*f = flexInt(n)
	return nil
}

// envelope is the {data, meta} response envelope every endpoint uses.
type envelope struct {
	Meta struct {
		Network string `json:"network"`
	} `json:"meta"`
}

// blockchainInfoResponse mirrors GET /v1/network/blockchain-info (only the
// fields this package uses).
type blockchainInfoResponse struct {
	envelope
	Data struct {
		Chain     string `json:"chain"`
		Blocks    int64  `json:"blocks"`
		Consensus struct {
			Chaintip  string `json:"chaintip"`
			Nextblock string `json:"nextblock"`
		} `json:"consensus"`
	} `json:"data"`
}

// blockchainInfo fetches the chain tip height, network markers and
// consensus branch ID. Used for the lazy ADR-0002 testnet verification.
func (c *apiClient) blockchainInfo(ctx context.Context) (*blockchainInfoResponse, error) {
	var resp blockchainInfoResponse
	if err := rpc.GetJSON(ctx, c.base+"/network/blockchain-info", &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// utxoEntry mirrors one entry of GET /v1/addresses/{addr}/utxos.
type utxoEntry struct {
	Txid          string `json:"txid"`
	Vout          uint32 `json:"vout"`
	ValueZat      string `json:"valueZat"`
	Height        int64  `json:"height"`
	Confirmations int64  `json:"confirmations"`
	Coinbase      bool   `json:"coinbase"`
	ScriptPubKey  string `json:"scriptPubKey"`
}

// utxoSetResponse mirrors GET /v1/addresses/{addr}/utxos. The endpoint
// returns confirmed outputs only (basis="confirmed"); totalValueZat covers
// the whole set.
type utxoSetResponse struct {
	envelope
	Data struct {
		Basis         string      `json:"basis"`
		TotalValueZat string      `json:"totalValueZat"`
		UTXOs         []utxoEntry `json:"utxos"`
	} `json:"data"`
}

// utxoSet is the decoded confirmed UTXO set of an address.
type utxoSet struct {
	TotalValueZat string
	UTXOs         []utxoEntry
}

func (c *apiClient) addressUTXOs(ctx context.Context, address string) (*utxoSet, error) {
	var resp utxoSetResponse
	if err := rpc.GetJSON(ctx, c.base+"/addresses/"+address+"/utxos", &resp); err != nil {
		return nil, err
	}
	return &utxoSet{TotalValueZat: resp.Data.TotalValueZat, UTXOs: resp.Data.UTXOs}, nil
}

// historyEntry mirrors one entry of the transaction history in
// GET /v1/addresses/{addr}. Only the txid is used; each transaction is
// expanded via transaction() for classification.
type historyEntry struct {
	Txid string `json:"txid"`
}

// addressHistoryResponse mirrors GET /v1/addresses/{addr}?limit=N.
type addressHistoryResponse struct {
	envelope
	Data struct {
		Transactions []historyEntry `json:"transactions"`
	} `json:"data"`
}

// addressHistory returns the txids of recent transactions involving
// address, newest first, capped at limit.
func (c *apiClient) addressHistory(ctx context.Context, address string, limit int) ([]historyEntry, error) {
	var resp addressHistoryResponse
	url := fmt.Sprintf("%s/addresses/%s?limit=%d", c.base, address, limit)
	if err := rpc.GetJSON(ctx, url, &resp); err != nil {
		return nil, err
	}
	return resp.Data.Transactions, nil
}

// txDetailInput mirrors one input of GET /v1/transactions/{txid}.
type txDetailInput struct {
	PrevTxid string `json:"prev_txid"`
	PrevVout uint32 `json:"prev_vout"`
	Address  string `json:"address"`
	Value    string `json:"value"`
}

// txDetailOutput mirrors one output of GET /v1/transactions/{txid}.
type txDetailOutput struct {
	Address    string `json:"address"`
	Value      string `json:"value"`
	ScriptType string `json:"script_type"`
}

// txDetail mirrors GET /v1/transactions/{txid} (only the fields this
// package uses). BlockHeight arrives as a quoted string; Confirmations
// as a number.
type txDetail struct {
	Txid          string           `json:"txid"`
	BlockHeight   flexInt          `json:"blockHeight"`
	BlockTime     string           `json:"blockTime"`
	Confirmations int64            `json:"confirmations"`
	Status        string           `json:"status"`
	FeeZat        string           `json:"feeZat"`
	Inputs        []txDetailInput  `json:"inputs"`
	Outputs       []txDetailOutput `json:"outputs"`
}

// transaction fetches the detail of one transaction.
func (c *apiClient) transaction(ctx context.Context, txid string) (*txDetail, error) {
	var resp struct {
		envelope
		Data txDetail `json:"data"`
	}
	if err := rpc.GetJSON(ctx, c.base+"/transactions/"+txid, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// broadcastResponse mirrors POST /v1/transactions/broadcast. The success
// data shape is not fully specified by the API docs, so the txid is
// extracted defensively from common field names.
type broadcastResponse struct {
	envelope
	Data json.RawMessage `json:"data"`
}

// broadcast submits a signed raw transaction (hex) and returns the txid
// reported by the endpoint, or "" when the response does not carry one.
// HTTP 400 (refused: malformed, expired, wrong-consensus-branch-id,
// inputs-spent, inputs-not-found, fee-too-low, rejected), 409 (already
// sent) and 5xx surface as errors via the rpc helper.
func (c *apiClient) broadcast(ctx context.Context, rawTxHex string) (string, error) {
	var resp broadcastResponse
	body := map[string]string{"rawTx": rawTxHex}
	if err := rpc.PostJSON(ctx, c.base+"/transactions/broadcast", body, &resp); err != nil {
		return "", err
	}
	return extractTxid(resp.Data), nil
}

// extractTxid looks for a txid in the broadcast response data, accepting
// an object with a txid/hash/txId field or a bare string.
func extractTxid(data json.RawMessage) string {
	if len(data) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		return s
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return ""
	}
	for _, key := range []string{"txid", "txId", "hash", "transaction_id"} {
		if raw, ok := obj[key]; ok {
			var v string
			if err := json.Unmarshal(raw, &v); err == nil {
				return v
			}
		}
	}
	return ""
}
