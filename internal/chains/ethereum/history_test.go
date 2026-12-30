package ethereum

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestListTransactions runs ListTransactions against a fake Blockscout v2
// explorer and a fake JSON-RPC endpoint (fully offline). The explorer
// response mirrors the live Hoodi instance's item shape
// (https://eth-hoodi.blockscout.com/api/v2/addresses/{addr}/transactions),
// including unknown fields, which must be ignored.
func TestListTransactions(t *testing.T) {
	const (
		addr      = eip155Address
		addrLower = "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
		other     = "0x1111111111111111111111111111111111111111"
	)

	explorer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("explorer request method = %s, want GET", r.Method)
		}
		wantPath := "/addresses/" + addr + "/transactions"
		if r.URL.Path != wantPath {
			t.Errorf("explorer path = %q, want %q", r.URL.Path, wantPath)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"items": [
				{
					"hash": "0xaaa0000000000000000000000000000000000000000000000000000000000001",
					"from": {"hash": "`+addrLower+`"},
					"to": {"hash": "`+other+`"},
					"value": "1000000000000000000",
					"fee": {"type": "actual", "value": "21000000000000"},
					"gas_price": "1000000000",
					"gas_used": "21000",
					"timestamp": "2026-12-29T23:32:24.000000Z",
					"block_number": 90,
					"status": "ok",
					"nonce": 109477,
					"method": "0x",
					"unknown_field": {"nested": [1, 2, 3]}
				},
				{
					"hash": "0xbbb0000000000000000000000000000000000000000000000000000000000002",
					"from": {"hash": "0x2222222222222222222222222222222222222222"},
					"to": {"hash": "`+addrLower+`"},
					"value": "5000000000000000000",
					"gas_price": "1000000000",
					"gas_used": "21000",
					"timestamp": "2026-12-28T10:00:00Z",
					"block_number": 95,
					"status": "ok"
				},
				{
					"hash": "0xccc0000000000000000000000000000000000000000000000000000000000003",
					"from": {"hash": "`+addrLower+`"},
					"to": {"hash": "`+other+`"},
					"value": "7",
					"timestamp": null,
					"block_number": null,
					"status": "pending"
				}
			],
			"next_page_params": null
		}`)
	}))
	t.Cleanup(explorer.Close)

	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil
		case "eth_blockNumber":
			return "0x64", nil // 100
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})

	c := newChain(Hoodi, fake.URL(), explorer.URL)
	txs, err := c.ListTransactions(context.Background(), addr, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("got %d txs, want 2 (pending skipped)", len(txs))
	}

	// Outgoing transfer: fee.value present, not incoming.
	out := txs[0]
	if out.Hash != "0xaaa0000000000000000000000000000000000000000000000000000000000001" {
		t.Errorf("tx[0] hash = %q", out.Hash)
	}
	if out.From != addrLower {
		t.Errorf("tx[0] from = %q, want %q", out.From, addrLower)
	}
	if out.To != other {
		t.Errorf("tx[0] to = %q, want %q", out.To, other)
	}
	if out.AmountBase != "1000000000000000000" {
		t.Errorf("tx[0] amount = %q, want 1000000000000000000", out.AmountBase)
	}
	if out.FeeBase != "21000000000000" {
		t.Errorf("tx[0] fee = %q, want 21000000000000 (fee.value)", out.FeeBase)
	}
	if out.Incoming {
		t.Errorf("tx[0] marked incoming, want outgoing")
	}
	if out.Confirmations != 11 { // 100 - 90 + 1
		t.Errorf("tx[0] confirmations = %d, want 11", out.Confirmations)
	}
	if out.Status != "confirmed" {
		t.Errorf("tx[0] status = %q, want confirmed", out.Status)
	}
	wantTime := time.Date(2026, 12, 29, 23, 32, 24, 0, time.UTC)
	if !out.Time.Equal(wantTime) {
		t.Errorf("tx[0] time = %v, want %v", out.Time, wantTime)
	}

	// Incoming transfer (to == our address, case-insensitive): no fee.value,
	// so the fee falls back to gas_price * gas_used.
	in := txs[1]
	if !in.Incoming {
		t.Errorf("tx[1] not marked incoming")
	}
	if in.From != "0x2222222222222222222222222222222222222222" {
		t.Errorf("tx[1] from = %q", in.From)
	}
	if in.AmountBase != "5000000000000000000" {
		t.Errorf("tx[1] amount = %q, want 5000000000000000000", in.AmountBase)
	}
	if in.FeeBase != "21000000000000" { // 1000000000 * 21000
		t.Errorf("tx[1] fee = %q, want 21000000000000 (gas_price*gas_used)", in.FeeBase)
	}
	if in.Confirmations != 6 { // 100 - 95 + 1
		t.Errorf("tx[1] confirmations = %d, want 6", in.Confirmations)
	}

	// eth_blockNumber is fetched once per ListTransactions call, and the
	// chain-ID check is cached across calls.
	if n := fake.countCalls("eth_blockNumber"); n != 1 {
		t.Errorf("eth_blockNumber called %d times, want 1", n)
	}

	// The limit caps the number of returned transactions.
	txs1, err := c.ListTransactions(context.Background(), addr, 1)
	if err != nil {
		t.Fatalf("ListTransactions(limit=1): %v", err)
	}
	if len(txs1) != 1 || txs1[0].Hash != out.Hash {
		t.Errorf("limit=1 returned %v, want just the newest tx", txs1)
	}
	if n := fake.countCalls("eth_chainId"); n != 1 {
		t.Errorf("eth_chainId called %d times across calls, want 1 (cached)", n)
	}
}

func TestListTransactionsEmpty(t *testing.T) {
	explorer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items": [], "next_page_params": null}`)
	}))
	t.Cleanup(explorer.Close)

	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), explorer.URL)
	txs, err := c.ListTransactions(context.Background(), eip155Address, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 0 {
		t.Errorf("got %d txs, want 0", len(txs))
	}
	// No confirmed tx means no eth_blockNumber call is needed.
	if n := fake.countCalls("eth_blockNumber"); n != 0 {
		t.Errorf("eth_blockNumber called %d times, want 0", n)
	}
}

// TestListTransactionsEtherscan runs ListTransactions for a network whose
// history API is Etherscan-compatible (Routescan shape, ADR 0009) against
// fakes (fully offline). The response mirrors the live Routescan Sepolia
// item shape, including unknown fields, which must be ignored.
func TestListTransactionsEtherscan(t *testing.T) {
	const (
		addr      = eip155Address
		addrLower = "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
		other     = "0x1111111111111111111111111111111111111111"
	)

	var gotQuery string
	explorer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("explorer request method = %s, want GET", r.Method)
		}
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"status": "1", "message": "OK",
			"result": [
				{
					"hash": "0xaaa0000000000000000000000000000000000000000000000000000000000001",
					"from": "`+addrLower+`",
					"to": "`+other+`",
					"value": "1000000000000000000",
					"timeStamp": "1798640664",
					"blockNumber": "90",
					"gasUsed": "21000",
					"gasPrice": "1000000000",
					"txreceipt_status": "1",
					"isError": "0",
					"unknown_field": {"nested": [1, 2, 3]}
				},
				{
					"hash": "0xbbb0000000000000000000000000000000000000000000000000000000000002",
					"from": "0x2222222222222222222222222222222222222222",
					"to": "`+addrLower+`",
					"value": "5000000000000000000",
					"timeStamp": "1798554000",
					"blockNumber": "95",
					"gasUsed": "21000",
					"gasPrice": "2000000000",
					"txreceipt_status": "0",
					"isError": "1"
				}
			]
		}`)
	}))
	t.Cleanup(explorer.Close)

	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0xaa36a7", nil // Sepolia, 11155111
		case "eth_blockNumber":
			return "0x64", nil // 100
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})

	c := newChain(Sepolia, fake.URL(), explorer.URL)
	txs, err := c.ListTransactions(context.Background(), addr, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("got %d txs, want 2", len(txs))
	}

	// Request shape: Etherscan-compatible account/txlist query.
	for _, want := range []string{"module=account", "action=txlist", "address=" + addr, "sort=desc"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}

	out := txs[0]
	if out.Hash != "0xaaa0000000000000000000000000000000000000000000000000000000000001" {
		t.Errorf("txs[0].Hash = %q", out.Hash)
	}
	if out.From != addrLower || out.To != other {
		t.Errorf("txs[0] from/to = %q/%q", out.From, out.To)
	}
	if out.AmountBase != "1000000000000000000" {
		t.Errorf("txs[0].AmountBase = %q", out.AmountBase)
	}
	if out.FeeBase != "21000000000000" { // 21000 gas x 1 gwei
		t.Errorf("txs[0].FeeBase = %q, want 21000000000000", out.FeeBase)
	}
	if out.Incoming {
		t.Errorf("txs[0].Incoming = true, want false (outgoing)")
	}
	if out.Confirmations != 11 { // 100 - 90 + 1
		t.Errorf("txs[0].Confirmations = %d, want 11", out.Confirmations)
	}
	if out.Status != "confirmed" {
		t.Errorf("txs[0].Status = %q, want confirmed", out.Status)
	}
	if !out.Time.Equal(time.Unix(1798640664, 0).UTC()) {
		t.Errorf("txs[0].Time = %v, want %v", out.Time, time.Unix(1798640664, 0).UTC())
	}

	in := txs[1]
	if !in.Incoming {
		t.Errorf("txs[1].Incoming = false, want true")
	}
	if in.Status != "failed" { // txreceipt_status "0" / isError "1"
		t.Errorf("txs[1].Status = %q, want failed", in.Status)
	}
	if in.FeeBase != "42000000000000" { // 21000 gas x 2 gwei
		t.Errorf("txs[1].FeeBase = %q, want 42000000000000", in.FeeBase)
	}
	if in.Confirmations != 6 { // 100 - 95 + 1
		t.Errorf("txs[1].Confirmations = %d, want 6", in.Confirmations)
	}
}

// TestListTransactionsEtherscanNone checks that an Etherscan-compatible
// "No transactions found" response is an empty result, not an error, and
// that no eth_blockNumber call is needed.
func TestListTransactionsEtherscanNone(t *testing.T) {
	explorer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status": "0", "message": "No transactions found", "result": []}`)
	}))
	t.Cleanup(explorer.Close)

	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0xaa36a7", nil
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Sepolia, fake.URL(), explorer.URL)
	txs, err := c.ListTransactions(context.Background(), eip155Address, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 0 {
		t.Errorf("got %d txs, want 0", len(txs))
	}
	if n := fake.countCalls("eth_blockNumber"); n != 0 {
		t.Errorf("eth_blockNumber called %d times, want 0", n)
	}
}

// TestListTransactionsEtherscanError checks that a genuine Etherscan-compatible
// API error (status "0" with a non-empty-result message) surfaces as an error.
func TestListTransactionsEtherscanError(t *testing.T) {
	explorer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status": "0", "message": "NOTOK", "result": "Max rate limit reached"}`)
	}))
	t.Cleanup(explorer.Close)

	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0xaa36a7", nil
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Sepolia, fake.URL(), explorer.URL)
	if _, err := c.ListTransactions(context.Background(), eip155Address, 10); err == nil {
		t.Fatal("ListTransactions succeeded against an erroring history API")
	}
}
