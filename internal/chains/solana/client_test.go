package solana

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// All tests in this file run against a local httptest JSON-RPC fake; no
// test ever hits a real Solana endpoint. Response shapes mirror the Solana
// RPC docs (https://solana.com/docs/rpc/http/).

const (
	// testAddr is the wallet address under test (a real pubkey from the
	// Solana RPC docs getTransaction example).
	testAddr        = docsFromB58
	testCounterpart = docsToB58

	testSigOut  = "5h6xBEauJ3PK6SWCZ1PGjBvj8vDdWG3KpwATGy1ARAXFSDwt8GFXM7W5Ncn16wmqokgpiKRLuS83KUxyZyv2sUYv"
	testSigFail = "4ReKprwf3WdLHRrzp4ctPWNBsQDPL3VZz3zMmoZfcGJMJCHh5Vq937mPdyxhCbw54wNnA6hZ7KfNpQdpt13yY7A9"
	testSigIn   = "2id3YC2jK9G5Wo2phDx4gJVAew8DcY5NAojnVuao8rkxwPYPe8cSwE5GzhEgJA2y8fVjDEo6iR6ykBvDxrTQrtpb"
)

// rpcErrorObj is a JSON-RPC error object.
type rpcErrorObj struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// recordedCall is one JSON-RPC request received by the fake server.
type recordedCall struct {
	method string
	params json.RawMessage
}

// fakeRPC is a minimal JSON-RPC 2.0 server for tests. It records every
// call and delegates the response to handler. Handler functions run on
// server goroutines and must not call t.Fatalf; they capture raw request
// data for the test goroutine to assert on.
type fakeRPC struct {
	mu      sync.Mutex
	calls   []recordedCall
	handler func(method string, params json.RawMessage) (result any, errObj *rpcErrorObj)
}

func newFakeRPC(t *testing.T, handler func(method string, params json.RawMessage) (any, *rpcErrorObj)) (*fakeRPC, *httptest.Server) {
	t.Helper()
	f := &fakeRPC{handler: handler}
	srv := httptest.NewServer(http.HandlerFunc(f.serveHTTP))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeRPC) serveHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int             `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.calls = append(f.calls, recordedCall{method: req.Method, params: req.Params})
	f.mu.Unlock()
	result, errObj := f.handler(req.Method, req.Params)
	resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if errObj != nil {
		resp["error"] = errObj
	} else {
		resp["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// count returns how many calls to method were recorded.
func (f *fakeRPC) count(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.method == method {
			n++
		}
	}
	return n
}

// callsOf returns the recorded calls to method.
func (f *fakeRPC) callsOf(method string) []recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []recordedCall
	for _, c := range f.calls {
		if c.method == method {
			out = append(out, c)
		}
	}
	return out
}

// genesisHandler answers getGenesisHash with hash and delegates all other
// methods to next (nil → method-not-found error).
func genesisHandler(hash string, next func(method string, params json.RawMessage) (any, *rpcErrorObj)) func(string, json.RawMessage) (any, *rpcErrorObj) {
	return func(method string, params json.RawMessage) (any, *rpcErrorObj) {
		if method == "getGenesisHash" {
			return hash, nil
		}
		if next == nil {
			return nil, &rpcErrorObj{Code: -32601, Message: "method not found: " + method}
		}
		return next(method, params)
	}
}

// decodeParams splits a JSON-RPC params array (test goroutine only).
func decodeParams(t *testing.T, raw json.RawMessage) []json.RawMessage {
	t.Helper()
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		t.Fatalf("decode params %s: %v", string(raw), err)
	}
	return arr
}

// paramsString decodes params[i] as a string (test goroutine only).
func paramsString(t *testing.T, arr []json.RawMessage, i int) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(arr[i], &s); err != nil {
		t.Fatalf("params[%d] is not a string: %v", i, err)
	}
	return s
}

// paramsMap decodes params[i] as an object (test goroutine only).
func paramsMap(t *testing.T, arr []json.RawMessage, i int) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(arr[i], &m); err != nil {
		t.Fatalf("params[%d] is not an object: %v", i, err)
	}
	return m
}

func TestGenesisEnforcementAccepted(t *testing.T) {
	for _, hash := range []string{genesisHashTestnet, genesisHashDevnet} {
		f, srv := newFakeRPC(t, genesisHandler(hash, func(method string, params json.RawMessage) (any, *rpcErrorObj) {
			if method == "getBalance" {
				return map[string]any{
					"context": map[string]any{"slot": 1},
					"value":   123456789,
				}, nil
			}
			return nil, &rpcErrorObj{Code: -32601, Message: "method not found: " + method}
		}))
		c := New(srv.URL)
		ctx := context.Background()
		bal, err := c.Balance(ctx, testAddr)
		if err != nil {
			t.Fatalf("hash %s: Balance: %v", hash, err)
		}
		if bal != "123456789" {
			t.Errorf("hash %s: Balance = %q, want %q", hash, bal, "123456789")
		}
		// The genesis check is lazy and cached (sync.Once): a second
		// network call must not re-verify.
		if _, err := c.Balance(ctx, testAddr); err != nil {
			t.Fatalf("hash %s: second Balance: %v", hash, err)
		}
		if n := f.count("getGenesisHash"); n != 1 {
			t.Errorf("hash %s: getGenesisHash called %d times, want 1 (cached)", hash, n)
		}
	}
}

func TestGenesisEnforcementRejectsMainnet(t *testing.T) {
	f, srv := newFakeRPC(t, genesisHandler(genesisHashMainnetBeta, nil))
	c := New(srv.URL)
	ctx := context.Background()

	if _, err := c.Balance(ctx, testAddr); err == nil {
		t.Errorf("Balance against mainnet genesis hash succeeded, want error")
	} else if !strings.Contains(err.Error(), "ADR 0002") || !strings.Contains(err.Error(), "mainnet-beta") {
		t.Errorf("Balance error = %q, want mention of ADR 0002 and mainnet-beta", err.Error())
	}
	if _, err := c.ListTransactions(ctx, testAddr, 10); err == nil {
		t.Errorf("ListTransactions against mainnet genesis hash succeeded, want error")
	} else if !strings.Contains(err.Error(), "ADR 0002") {
		t.Errorf("ListTransactions error = %q, want mention of ADR 0002", err.Error())
	}
	w, err := c.NewWallet("w")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	if _, err := c.Send(ctx, w, testCounterpart, "1000"); err == nil {
		t.Errorf("Send against mainnet genesis hash succeeded, want error")
	} else if !strings.Contains(err.Error(), "ADR 0002") {
		t.Errorf("Send error = %q, want mention of ADR 0002", err.Error())
	}
	if n := f.count("getBalance"); n != 0 {
		t.Errorf("getBalance called %d times against a refused cluster, want 0", n)
	}
}

func TestGenesisEnforcementRejectsUnknown(t *testing.T) {
	// A well-formed base58 hash that belongs to no known cluster must be
	// refused, not silently accepted.
	_, srv := newFakeRPC(t, genesisHandler("4uhcVJyU9pJkvQyS88uRDiswHxSCkY3zQawwpjkGw8J3", nil))
	c := New(srv.URL)
	_, err := c.Balance(context.Background(), testAddr)
	if err == nil {
		t.Fatalf("Balance against unknown genesis hash succeeded, want error")
	}
	if !strings.Contains(err.Error(), "ADR 0002") || !strings.Contains(err.Error(), "unknown cluster") {
		t.Errorf("error = %q, want mention of ADR 0002 and unknown cluster", err.Error())
	}
}

func TestGenesisRPCErrorCached(t *testing.T) {
	// An RPC failure during the genesis check is cached like any other
	// outcome (sync.Once): the error surfaces on every network method.
	f, srv := newFakeRPC(t, func(method string, params json.RawMessage) (any, *rpcErrorObj) {
		return nil, &rpcErrorObj{Code: -32000, Message: "node unhealthy"}
	})
	c := New(srv.URL)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := c.Balance(ctx, testAddr); err == nil {
			t.Fatalf("call %d: Balance succeeded, want error", i)
		}
	}
	if n := f.count("getGenesisHash"); n != 1 {
		t.Errorf("getGenesisHash called %d times, want 1 (error cached)", n)
	}
}

func TestBalance(t *testing.T) {
	f, srv := newFakeRPC(t, genesisHandler(genesisHashTestnet, func(method string, params json.RawMessage) (any, *rpcErrorObj) {
		if method == "getBalance" {
			return map[string]any{
				"context": map[string]any{"slot": 42},
				"value":   987654321,
			}, nil
		}
		return nil, &rpcErrorObj{Code: -32601, Message: "method not found: " + method}
	}))
	c := New(srv.URL)
	bal, err := c.Balance(context.Background(), testAddr)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if bal != "987654321" {
		t.Errorf("Balance = %q, want %q", bal, "987654321")
	}
	// Request shape: getBalance params are [address].
	calls := f.callsOf("getBalance")
	if len(calls) != 1 {
		t.Fatalf("getBalance calls = %d, want 1", len(calls))
	}
	arr := decodeParams(t, calls[0].params)
	if len(arr) != 1 {
		t.Fatalf("getBalance params = %d elements, want 1", len(arr))
	}
	if got := paramsString(t, arr, 0); got != testAddr {
		t.Errorf("getBalance params[0] = %q, want %q", got, testAddr)
	}

	// An invalid address is rejected before any balance RPC.
	if _, err := c.Balance(context.Background(), "not-an-address"); err == nil {
		t.Errorf("Balance with invalid address succeeded, want error")
	}
	if n := f.count("getBalance"); n != 1 {
		t.Errorf("getBalance called %d times, want 1 (invalid address rejected locally)", n)
	}
}

func TestListTransactions(t *testing.T) {
	// Signature list, newest first: an outgoing transfer, a failed tx
	// (skipped), and an incoming transfer.
	sigsResult := []any{
		map[string]any{
			"signature":          testSigOut,
			"slot":               300,
			"blockTime":          1700000200,
			"confirmationStatus": "finalized",
			"err":                nil,
		},
		map[string]any{
			"signature":          testSigFail,
			"slot":               200,
			"blockTime":          1700000100,
			"confirmationStatus": "confirmed",
			"err":                map[string]any{"InstructionError": []any{0, "Custom"}},
		},
		map[string]any{
			"signature":          testSigIn,
			"slot":               100,
			"blockTime":          1700000000,
			"confirmationStatus": "confirmed",
			"err":                nil,
		},
	}

	// Outgoing: our address is the fee payer (accountKeys[0], plain
	// string form). Delta = 1000000-990000 = 10000 lamports includes the
	// 5000-lamport fee, so the reported amount is 10000-5000 = 5000 (the
	// transferred amount, fee reported separately in FeeBase).
	txOut := map[string]any{
		"blockTime": 1700000200,
		"transaction": map[string]any{
			"message": map[string]any{
				"accountKeys": []any{testAddr, testCounterpart, systemProgramAddress},
				"instructions": []any{
					map[string]any{
						"program":   "system",
						"programId": systemProgramAddress,
						"parsed": map[string]any{
							"type": "transfer",
							"info": map[string]any{
								"source":      testAddr,
								"destination": testCounterpart,
								"lamports":    5000,
							},
						},
					},
				},
			},
			"signatures": []any{testSigOut},
		},
		"meta": map[string]any{
			"fee":          5000,
			"preBalances":  []any{1000000, 0, 1},
			"postBalances": []any{990000, 5000, 1},
		},
	}
	// Incoming: our address is accountKeys[1] in the jsonParsed object
	// form. Delta = 5000-0 = 5000 lamports.
	txIn := map[string]any{
		"blockTime": 1700000000,
		"transaction": map[string]any{
			"message": map[string]any{
				"accountKeys": []any{
					map[string]any{"pubkey": testCounterpart, "signer": true, "writable": true, "source": "transaction"},
					map[string]any{"pubkey": testAddr, "signer": false, "writable": true, "source": "transaction"},
					map[string]any{"pubkey": systemProgramAddress, "signer": false, "writable": false, "source": "transaction"},
				},
				"instructions": []any{
					map[string]any{
						"program":   "system",
						"programId": systemProgramAddress,
						"parsed": map[string]any{
							"type": "transfer",
							"info": map[string]any{
								"source":      testCounterpart,
								"destination": testAddr,
								"lamports":    5000,
							},
						},
					},
				},
			},
			"signatures": []any{testSigIn},
		},
		"meta": map[string]any{
			"fee":          5000,
			"preBalances":  []any{1000000, 0, 1},
			"postBalances": []any{990000, 5000, 1},
		},
	}

	f, srv := newFakeRPC(t, genesisHandler(genesisHashTestnet, func(method string, params json.RawMessage) (any, *rpcErrorObj) {
		switch method {
		case "getSignaturesForAddress":
			return sigsResult, nil
		case "getTransaction":
			var arr []json.RawMessage
			if err := json.Unmarshal(params, &arr); err != nil || len(arr) < 1 {
				return nil, &rpcErrorObj{Code: -32602, Message: "bad params"}
			}
			var sig string
			if err := json.Unmarshal(arr[0], &sig); err != nil {
				return nil, &rpcErrorObj{Code: -32602, Message: "bad params"}
			}
			switch sig {
			case testSigOut:
				return txOut, nil
			case testSigIn:
				return txIn, nil
			}
			return nil, &rpcErrorObj{Code: -32602, Message: "unknown signature"}
		}
		return nil, &rpcErrorObj{Code: -32601, Message: "method not found: " + method}
	}))
	c := New(srv.URL)
	txs, err := c.ListTransactions(context.Background(), testAddr, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}

	want := []chains.Tx{
		{
			Hash:          testSigOut,
			From:          testAddr,
			To:            testCounterpart,
			AmountBase:    "5000", // delta 10000 minus the 5000 fee (fee payer)
			FeeBase:       "5000",
			Time:          time.Unix(1700000200, 0).UTC(),
			Incoming:      false,
			Confirmations: 0,
			Status:        "finalized",
		},
		{
			Hash:          testSigIn,
			From:          testCounterpart,
			To:            testAddr,
			AmountBase:    "5000",
			FeeBase:       "5000",
			Time:          time.Unix(1700000000, 0).UTC(),
			Incoming:      true,
			Confirmations: 0,
			Status:        "confirmed",
		},
	}
	if !reflect.DeepEqual(txs, want) {
		t.Errorf("ListTransactions =\n%+v\nwant\n%+v", txs, want)
	}

	// The failed transaction must be skipped without a getTransaction
	// call for it.
	if n := f.count("getTransaction"); n != 2 {
		t.Errorf("getTransaction called %d times, want 2 (failed tx skipped)", n)
	}

	// Request shapes.
	sigCalls := f.callsOf("getSignaturesForAddress")
	if len(sigCalls) != 1 {
		t.Fatalf("getSignaturesForAddress calls = %d, want 1", len(sigCalls))
	}
	arr := decodeParams(t, sigCalls[0].params)
	if len(arr) != 2 {
		t.Fatalf("getSignaturesForAddress params = %d elements, want 2", len(arr))
	}
	if got := paramsString(t, arr, 0); got != testAddr {
		t.Errorf("getSignaturesForAddress params[0] = %q, want %q", got, testAddr)
	}
	if m := paramsMap(t, arr, 1); m["limit"] != float64(10) {
		t.Errorf("getSignaturesForAddress params[1].limit = %v, want 10", m["limit"])
	}
	for _, call := range f.callsOf("getTransaction") {
		arr := decodeParams(t, call.params)
		if len(arr) != 2 {
			t.Fatalf("getTransaction params = %d elements, want 2", len(arr))
		}
		m := paramsMap(t, arr, 1)
		if m["encoding"] != "jsonParsed" {
			t.Errorf("getTransaction encoding = %v, want jsonParsed", m["encoding"])
		}
		if m["maxSupportedTransactionVersion"] != float64(0) {
			t.Errorf("getTransaction maxSupportedTransactionVersion = %v, want 0", m["maxSupportedTransactionVersion"])
		}
	}
}

func TestListTransactionsEmpty(t *testing.T) {
	_, srv := newFakeRPC(t, genesisHandler(genesisHashTestnet, func(method string, params json.RawMessage) (any, *rpcErrorObj) {
		if method == "getSignaturesForAddress" {
			return []any{}, nil
		}
		return nil, &rpcErrorObj{Code: -32601, Message: "method not found: " + method}
	}))
	c := New(srv.URL)
	txs, err := c.ListTransactions(context.Background(), testAddr, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 0 {
		t.Errorf("ListTransactions = %d txs, want 0", len(txs))
	}
}

func TestSend(t *testing.T) {
	// The fake sendTransaction captures the posted params for the test
	// goroutine to inspect (channel gives the happens-before edge).
	sentParams := make(chan json.RawMessage, 1)
	f, srv := newFakeRPC(t, genesisHandler(genesisHashTestnet, func(method string, params json.RawMessage) (any, *rpcErrorObj) {
		switch method {
		case "getLatestBlockhash":
			return map[string]any{
				"context": map[string]any{"slot": 1},
				"value": map[string]any{
					"blockhash":            docsBHB58,
					"lastValidBlockHeight": 1000,
				},
			}, nil
		case "sendTransaction":
			sentParams <- params
			return "fake" + strings.Repeat("1", 60), nil
		}
		return nil, &rpcErrorObj{Code: -32601, Message: "method not found: " + method}
	}))
	c := New(srv.URL)
	ctx := context.Background()

	w, err := c.NewWallet("sender")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	const amount = "1000000000" // 1 SOL in lamports
	hash, err := c.Send(ctx, w, testCounterpart, amount)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if want := "fake" + strings.Repeat("1", 60); hash != want {
		t.Errorf("Send hash = %q, want %q", hash, want)
	}

	// getLatestBlockhash request shape: [{"commitment":"confirmed"}].
	bhCalls := f.callsOf("getLatestBlockhash")
	if len(bhCalls) != 1 {
		t.Fatalf("getLatestBlockhash calls = %d, want 1", len(bhCalls))
	}
	bhArr := decodeParams(t, bhCalls[0].params)
	if len(bhArr) != 1 {
		t.Fatalf("getLatestBlockhash params = %d elements, want 1", len(bhArr))
	}
	if m := paramsMap(t, bhArr, 0); m["commitment"] != "confirmed" {
		t.Errorf("getLatestBlockhash commitment = %v, want confirmed", m["commitment"])
	}

	// sendTransaction request shape: [base64Tx, {"encoding":"base64"}].
	var rawParams json.RawMessage
	select {
	case rawParams = <-sentParams:
	default:
		t.Fatalf("sendTransaction was not called")
	}
	stArr := decodeParams(t, rawParams)
	if len(stArr) != 2 {
		t.Fatalf("sendTransaction params = %d elements, want 2", len(stArr))
	}
	if m := paramsMap(t, stArr, 1); m["encoding"] != "base64" {
		t.Errorf("sendTransaction encoding = %v, want base64", m["encoding"])
	}
	wire, err := base64.StdEncoding.DecodeString(paramsString(t, stArr, 0))
	if err != nil {
		t.Fatalf("decode posted transaction: %v", err)
	}

	// Wire format: shortvec(sigCount=1) + 64-byte signature + message.
	cur := &testCursor{t: t, b: wire}
	if n := cur.shortvec(); n != 1 {
		t.Fatalf("signature count = %d, want 1", n)
	}
	sig := cur.nextBytes(ed25519.SignatureSize)
	msg := wire[cur.off:]
	if len(msg) == 0 {
		t.Fatalf("empty message in posted transaction")
	}

	// The signature must verify against the message with the wallet's
	// public key.
	seed, err := encoding.HexDecode(w.PrivateKeyHex)
	if err != nil {
		t.Fatalf("HexDecode(PrivateKeyHex): %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatalf("unexpected public key type %T", priv.Public())
	}
	if !ed25519.Verify(pub, msg, sig) {
		t.Errorf("posted signature does not verify against the posted message")
	}

	// Message structure: header [1,0,1], 3 account keys (from, to,
	// system program), the fake blockhash, one transfer instruction.
	pm := parseTestMessage(t, msg)
	if pm.header != [3]byte{1, 0, 1} {
		t.Errorf("header = %v, want [1 0 1]", pm.header)
	}
	if len(pm.accountKeys) != 3 {
		t.Fatalf("account keys = %d, want 3", len(pm.accountKeys))
	}
	if got := encoding.Base58Encode(pm.accountKeys[0][:]); got != w.Address {
		t.Errorf("accountKeys[0] = %s, want sender %s", got, w.Address)
	}
	if got := encoding.Base58Encode(pm.accountKeys[1][:]); got != testCounterpart {
		t.Errorf("accountKeys[1] = %s, want recipient %s", got, testCounterpart)
	}
	if pm.accountKeys[2] != systemProgramID {
		t.Errorf("accountKeys[2] = %x, want system program (32 zero bytes)", pm.accountKeys[2])
	}
	if got := encoding.Base58Encode(pm.recentBlockhash[:]); got != docsBHB58 {
		t.Errorf("recentBlockhash = %s, want %s", got, docsBHB58)
	}
	if len(pm.instructions) != 1 {
		t.Fatalf("instructions = %d, want 1", len(pm.instructions))
	}
	ix := pm.instructions[0]
	if ix.programIDIndex != 2 {
		t.Errorf("programIDIndex = %d, want 2 (system program)", ix.programIDIndex)
	}
	if len(ix.accounts) != 2 || ix.accounts[0] != 0 || ix.accounts[1] != 1 {
		t.Errorf("instruction accounts = %v, want [0 1]", ix.accounts)
	}
	if got := hex.EncodeToString(ix.data); got != "0200000000ca9a3b00000000" {
		t.Errorf("instruction data = %s, want 0200000000ca9a3b00000000 (transfer of 1000000000 lamports)", got)
	}
}

func TestSendErrors(t *testing.T) {
	f, srv := newFakeRPC(t, genesisHandler(genesisHashTestnet, nil))
	c := New(srv.URL)
	ctx := context.Background()

	w, err := c.NewWallet("sender")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}

	wrongChain := *w
	wrongChain.Chain = chains.IDTBTC

	mismatchedAddr := *w
	mismatchedAddr.Address = testCounterpart

	badKeyHex := *w
	badKeyHex.PrivateKeyHex = "zz"

	shortKey := *w
	shortKey.PrivateKeyHex = encoding.HexEncode(make([]byte, ed25519.SeedSize-1))

	cases := []struct {
		name      string
		w         *chains.Wallet
		to        string
		amount    string
		wantErrIn string
	}{
		{"nil wallet", nil, testCounterpart, "1000", "nil wallet"},
		{"wrong chain", &wrongChain, testCounterpart, "1000", "wallet chain"},
		{"invalid destination", w, "not-an-address", "1000", "invalid address"},
		{"non-numeric amount", w, testCounterpart, "abc", "invalid amount"},
		{"negative amount", w, testCounterpart, "-5", "invalid amount"},
		{"zero amount", w, testCounterpart, "0", "positive"},
		{"address/key mismatch", &mismatchedAddr, testCounterpart, "1000", "does not match"},
		{"bad key hex", &badKeyHex, testCounterpart, "1000", "decode private key"},
		{"short key", &shortKey, testCounterpart, "1000", "bytes, want"},
	}
	for _, tc := range cases {
		_, err := c.Send(ctx, tc.w, tc.to, tc.amount)
		if err == nil {
			t.Errorf("%s: Send succeeded, want error containing %q", tc.name, tc.wantErrIn)
		} else if !strings.Contains(err.Error(), tc.wantErrIn) {
			t.Errorf("%s: Send error = %q, want it to contain %q", tc.name, err.Error(), tc.wantErrIn)
		}
	}
	// No transaction may be broadcast for any of the failing inputs.
	if n := f.count("sendTransaction"); n != 0 {
		t.Errorf("sendTransaction called %d times for failing inputs, want 0", n)
	}
	if n := f.count("getLatestBlockhash"); n != 0 {
		t.Errorf("getLatestBlockhash called %d times for failing inputs, want 0", n)
	}
}
