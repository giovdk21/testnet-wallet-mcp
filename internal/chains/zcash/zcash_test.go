package zcash

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// fakeAPI is an httptest-backed fake of the explorer API. Every response
// is configurable; request counts are tracked to verify lazy caching.
type fakeAPI struct {
	t *testing.T

	mu sync.Mutex
	// blockchainInfo fields.
	infoNetwork string
	infoChain   string
	infoTip     string
	infoBlocks  int64
	infoStatus  int
	// utxos.
	utxosBody   string
	utxosStatus int
	// history.
	historyBody string
	// tx details by txid.
	details map[string]string
	// broadcast.
	broadcastStatus int
	broadcastBody   string
	lastRawTx       string

	counts map[string]int
}

func newFakeAPI(t *testing.T) *fakeAPI {
	return &fakeAPI{
		t:               t,
		infoNetwork:     "testnet",
		infoChain:       "test",
		infoTip:         "42e13092",
		infoBlocks:      4804100,
		infoStatus:      200,
		utxosStatus:     200,
		details:         map[string]string{},
		broadcastStatus: 200,
		counts:          map[string]int{},
	}
}

func (f *fakeAPI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		path := r.URL.Path
		f.counts[path]++
		w.Header().Set("Content-Type", "application/json")
		switch {
		case path == "/network/blockchain-info":
			if f.infoStatus != 200 {
				w.WriteHeader(f.infoStatus)
				fmt.Fprint(w, `{"title":"Error"}`)
				return
			}
			fmt.Fprintf(w, `{"data":{"chain":%q,"blocks":%d,"consensus":{"chaintip":%q,"nextblock":%q}},"meta":{"network":%q}}`,
				f.infoChain, f.infoBlocks, f.infoTip, f.infoTip, f.infoNetwork)
		case strings.HasPrefix(path, "/addresses/") && strings.HasSuffix(path, "/utxos"):
			if f.utxosStatus != 200 {
				w.WriteHeader(f.utxosStatus)
				fmt.Fprint(w, `{"title":"Error"}`)
				return
			}
			fmt.Fprint(w, f.utxosBody)
		case strings.HasPrefix(path, "/addresses/"):
			fmt.Fprint(w, f.historyBody)
		case strings.HasPrefix(path, "/transactions/") && r.Method == http.MethodGet:
			txid := strings.TrimPrefix(path, "/transactions/")
			body, ok := f.details[txid]
			if !ok {
				w.WriteHeader(404)
				fmt.Fprint(w, `{"title":"Not Found"}`)
				return
			}
			fmt.Fprint(w, body)
		case path == "/transactions/broadcast" && r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			var req map[string]string
			if err := json.Unmarshal(body, &req); err != nil {
				f.t.Errorf("broadcast body is not JSON: %v", err)
			}
			f.lastRawTx = req["rawTx"]
			if f.broadcastStatus != 200 {
				w.WriteHeader(f.broadcastStatus)
				fmt.Fprint(w, f.broadcastBody)
				return
			}
			// Like a real node, echo the txid computed from the raw
			// transaction when the body asks for it.
			respBody := f.broadcastBody
			if strings.Contains(respBody, "PLACEHOLDER") {
				raw, err := hex.DecodeString(f.lastRawTx)
				if err != nil {
					f.t.Errorf("broadcast rawTx is not hex: %v", err)
				} else if tx, err := parseTransaction(raw); err != nil {
					f.t.Errorf("broadcast rawTx does not parse: %v", err)
				} else {
					respBody = strings.Replace(respBody, "PLACEHOLDER", tx.txid(), 1)
				}
			}
			fmt.Fprint(w, respBody)
		default:
			w.WriteHeader(404)
			fmt.Fprint(w, `{"title":"Not Found"}`)
		}
	})
	return mux
}

func (f *fakeAPI) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.counts[path]
}

// testWallet returns a wallet whose key and address come from the primary-
// source testnet vectors, plus its P2PKH scriptPubKey hex.
func testWallet(t *testing.T) (*chains.Wallet, string) {
	t.Helper()
	v := testnetVectors[0]
	privBytes := mustUnhex(t, v.privKeyHex)
	priv := secp256k1.PrivKeyFromBytes(privBytes)
	h := encoding.Hash160(priv.PubKey().SerializeCompressed())
	return &chains.Wallet{
		Chain:         chains.IDZEC,
		Address:       v.tmAddress,
		PrivateKeyHex: v.privKeyHex,
	}, hex.EncodeToString(p2pkhScript(h))
}

// utxoJSON builds one utxos-endpoint entry.
func utxoJSON(txid string, vout int, valueZat string, height, confs int64, coinbase bool, scriptHex string) string {
	return fmt.Sprintf(`{"txid":%q,"vout":%d,"valueZat":%q,"height":%d,"confirmations":%d,"coinbase":%t,"scriptPubKey":%q,"scriptPubKeySource":"stored"}`,
		txid, vout, valueZat, height, confs, coinbase, scriptHex)
}

func utxosResponse(entries ...string) string {
	total := int64(0)
	for _, e := range entries {
		var m map[string]any
		if err := json.Unmarshal([]byte(e), &m); err == nil {
			if v, err := strconv.ParseInt(m["valueZat"].(string), 10, 64); err == nil {
				total += v
			}
		}
	}
	return fmt.Sprintf(`{"data":{"address":"tmX","basis":"confirmed","snapshotHeight":4804100,"snapshotHash":"00","totalCount":%d,"totalValueZat":%q,"utxos":[%s]},"meta":{"network":"testnet"}}`,
		len(entries), strconv.FormatInt(total, 10), strings.Join(entries, ","))
}

// TestNetworkCheckAcceptsTestnet verifies the lazy ADR-0002 check accepts a
// genuine testnet endpoint and caches the result.
func TestNetworkCheckAcceptsTestnet(t *testing.T) {
	f := newFakeAPI(t)
	f.utxosBody = utxosResponse()
	srv := httptest.NewServer(f.handler())
	defer srv.Close()

	c := New(srv.URL)
	ctx := context.Background()
	addr := testnetVectors[0].tmAddress
	if _, err := c.Balance(ctx, addr); err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if _, err := c.Balance(ctx, addr); err != nil {
		t.Fatalf("Balance second call: %v", err)
	}
	if n := f.count("/network/blockchain-info"); n != 1 {
		t.Errorf("blockchain-info called %d times, want 1 (lazy check is cached)", n)
	}
}

// TestNetworkCheckRejectsWrongNetwork verifies the endpoint markers are
// enforced (ADR 0002).
func TestNetworkCheckRejectsWrongNetwork(t *testing.T) {
	cases := []struct {
		name    string
		network string
		chain   string
		tip     string
		wantErr string
	}{
		{"mainnet marker", "mainnet", "test", "42e13092", "testnet"},
		{"wrong chain id", "testnet", "main", "42e13092", `"main"`},
		{"stale branch id (NU6.2)", "testnet", "test", "5437f330", "branch ID"},
		{"future branch id", "testnet", "test", "deadbeef", "branch ID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.infoNetwork = tc.network
			f.infoChain = tc.chain
			f.infoTip = tc.tip
			f.utxosBody = utxosResponse()
			srv := httptest.NewServer(f.handler())
			defer srv.Close()
			c := New(srv.URL)
			_, err := c.Balance(context.Background(), testnetVectors[0].tmAddress)
			if err == nil {
				t.Fatalf("Balance succeeded against %s, want error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
			// The UTXO endpoint must not have been reached.
			if n := f.count("/addresses/" + testnetVectors[0].tmAddress + "/utxos"); n != 0 {
				t.Errorf("utxos endpoint called %d times despite failed network check", n)
			}
		})
	}
}

// TestNetworkCheckEndpointError verifies HTTP failures of the info endpoint
// surface as errors.
func TestNetworkCheckEndpointError(t *testing.T) {
	f := newFakeAPI(t)
	f.infoStatus = 500
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	c := New(srv.URL)
	if _, err := c.Balance(context.Background(), testnetVectors[0].tmAddress); err == nil {
		t.Fatal("Balance succeeded against a failing info endpoint, want error")
	}
}

// TestMainnetURLRejected verifies that a configuration clearly targeting
// mainnet is refused on first use without any network call (ADR 0002).
func TestMainnetURLRejected(t *testing.T) {
	for _, url := range []string{
		"https://api.zecblock.com/v1",
		"https://mainnet.example.com/api",
		"https://api.cipherscan.app/v1",
	} {
		c := New(url)
		_, err := c.Balance(context.Background(), testnetVectors[0].tmAddress)
		if err == nil {
			t.Errorf("Balance with mainnet URL %q succeeded, want error", url)
		} else if !strings.Contains(err.Error(), "testnet-only") && !strings.Contains(err.Error(), "mainnet") {
			t.Errorf("error for %q = %q, want it to name the mainnet/testnet-only scope", url, err)
		}
	}
	// A testnet URL must not be rejected by the config check.
	c := New("https://api.testnet.zecblock.com/v1")
	if c.(*chain).configErr != nil {
		t.Errorf("testnet URL rejected by config check: %v", c.(*chain).configErr)
	}
}

// TestBalance checks the confirmed-balance mapping and input validation.
func TestBalance(t *testing.T) {
	f := newFakeAPI(t)
	w, scriptHex := testWallet(t)
	f.utxosBody = utxosResponse(
		utxoJSON(strings.Repeat("aa", 32), 0, "100000", 4804000, 100, false, scriptHex),
		utxoJSON(strings.Repeat("bb", 32), 1, "23456789", 4804001, 99, false, scriptHex),
	)
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	c := New(srv.URL)

	got, err := c.Balance(context.Background(), w.Address)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if got != "23556789" {
		t.Errorf("Balance = %s, want 23556789", got)
	}
	// Invalid address is rejected before any HTTP call.
	f2 := newFakeAPI(t)
	srv2 := httptest.NewServer(f2.handler())
	defer srv2.Close()
	c2 := New(srv2.URL)
	if _, err := c2.Balance(context.Background(), "not-an-address"); err == nil {
		t.Error("Balance with invalid address succeeded, want error")
	}
	if n := f2.count("/network/blockchain-info"); n != 0 {
		t.Errorf("network check ran %d times for an invalid address", n)
	}
	// API failure surfaces.
	f.utxosStatus = 500
	if _, err := c.Balance(context.Background(), w.Address); err == nil {
		t.Error("Balance succeeded against a failing utxos endpoint, want error")
	}
}

// TestListTransactions checks the history + detail mapping into chains.Tx.
func TestListTransactions(t *testing.T) {
	f := newFakeAPI(t)
	w, _ := testWallet(t)
	other := testnetVectors[1].tmAddress

	txIn := strings.Repeat("11", 32)
	txOut := strings.Repeat("22", 32)
	f.historyBody = fmt.Sprintf(`{"data":{"address":%q,"transactions":[{"txid":%q},{"txid":%q}]},"meta":{"network":"testnet"}}`,
		w.Address, txOut, txIn)
	// Incoming: coinbase-like credit of 50000 from another address.
	f.details[txIn] = fmt.Sprintf(`{"data":{"txid":%q,"blockHeight":"4804090","blockTime":"1798641673","confirmations":11,"status":"confirmed","feeZat":"0","inputs":[{"prev_txid":"","prev_vout":0,"address":%q,"value":"50000"}],"outputs":[{"address":%q,"value":"50000","script_type":"pubkeyhash"}]},"meta":{"network":"testnet"}}`,
		txIn, other, w.Address)
	// Outgoing: we spend 100000, pay 30000 to other, 68000 change back, fee 2000.
	f.details[txOut] = fmt.Sprintf(`{"data":{"txid":%q,"blockHeight":"4804095","blockTime":"1798641700","confirmations":6,"status":"confirmed","feeZat":"2000","inputs":[{"prev_txid":"%s","prev_vout":0,"address":%q,"value":"100000"}],"outputs":[{"address":%q,"value":"30000","script_type":"pubkeyhash"},{"address":%q,"value":"68000","script_type":"pubkeyhash"}]},"meta":{"network":"testnet"}}`,
		txOut, strings.Repeat("33", 32), w.Address, other, w.Address)

	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	c := New(srv.URL)

	txs, err := c.ListTransactions(context.Background(), w.Address, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("got %d txs, want 2", len(txs))
	}
	// Newest first: the outgoing tx (history order preserved).
	out := txs[0]
	if out.Hash != txOut || out.Incoming || out.From != w.Address || out.To != other {
		t.Errorf("outgoing tx mapped wrong: %+v", out)
	}
	if out.AmountBase != "30000" {
		t.Errorf("outgoing amount = %s, want 30000 (outputs not paying us)", out.AmountBase)
	}
	if out.FeeBase != "2000" {
		t.Errorf("outgoing fee = %s, want 2000", out.FeeBase)
	}
	if out.Confirmations != 6 || out.Status != "confirmed" {
		t.Errorf("outgoing confirmations/status = %d/%s", out.Confirmations, out.Status)
	}
	if out.Time.Unix() != 1798641700 {
		t.Errorf("outgoing time = %d", out.Time.Unix())
	}
	in := txs[1]
	if in.Hash != txIn || !in.Incoming || in.To != w.Address || in.From != other {
		t.Errorf("incoming tx mapped wrong: %+v", in)
	}
	if in.AmountBase != "50000" || in.FeeBase != "0" {
		t.Errorf("incoming amount/fee = %s/%s, want 50000/0", in.AmountBase, in.FeeBase)
	}
	if in.Confirmations != 11 {
		t.Errorf("incoming confirmations = %d, want 11", in.Confirmations)
	}
	// Limit is passed through to the history endpoint.
	if _, err := c.ListTransactions(context.Background(), w.Address, 0); err != nil {
		t.Fatalf("ListTransactions limit 0: %v", err)
	}
}

// TestSendEndToEnd drives a full Send against the fake API and verifies the
// broadcast transaction: v5 format, current branch ID, expiry height, fee,
// change, and valid ZIP-244 signatures.
func TestSendEndToEnd(t *testing.T) {
	f := newFakeAPI(t)
	w, scriptHex := testWallet(t)
	dest := testnetVectors[1].tmAddress
	destHash, err := decodeTransparentAddress(dest)
	if err != nil {
		t.Fatal(err)
	}

	utxo1 := strings.Repeat("aa", 32)
	utxo2 := strings.Repeat("bb", 32)
	f.utxosBody = utxosResponse(
		utxoJSON(utxo1, 0, "100000", 4804000, 200, false, scriptHex),
		utxoJSON(utxo2, 1, "50000", 4804001, 199, false, scriptHex),
	)
	// The broadcast response echoes the txid we compute; fill it in the
	// handler via a wrapper since we do not know it upfront.
	f.broadcastBody = `{"data":{"txid":"PLACEHOLDER"},"meta":{"network":"testnet"}}`

	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	c := New(srv.URL)

	amount := "60000"
	txid, err := c.Send(context.Background(), w, dest, amount)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if f.lastRawTx == "" {
		t.Fatal("no transaction was broadcast")
	}
	raw, err := hex.DecodeString(f.lastRawTx)
	if err != nil {
		t.Fatalf("broadcast rawTx is not hex: %v", err)
	}
	tx, err := parseTransaction(raw)
	if err != nil {
		t.Fatalf("parse broadcast tx: %v", err)
	}
	// Header: v5, ZIP-225 group, current branch, expiry = tip + 120.
	if tx.version != 5 || tx.versionGroup != versionGroupIDV5 {
		t.Errorf("version/group = %d/%#x", tx.version, tx.versionGroup)
	}
	if tx.branchID != consensusBranchID {
		t.Errorf("branchID = %#x, want %#x", tx.branchID, consensusBranchID)
	}
	if tx.expiryHeight != uint32(f.infoBlocks)+expiryDelta {
		t.Errorf("expiryHeight = %d, want %d", tx.expiryHeight, uint32(f.infoBlocks)+expiryDelta)
	}
	if tx.lockTime != 0 {
		t.Errorf("lockTime = %d, want 0", tx.lockTime)
	}
	// Outputs: 60000 to dest, change back to us; fee = inputs - outputs.
	if len(tx.outputs) != 2 {
		t.Fatalf("outputs = %d, want 2 (payment + change)", len(tx.outputs))
	}
	if tx.outputs[0].value != 60000 || !bytes.Equal(tx.outputs[0].scriptPubKey, p2pkhScript(destHash)) {
		t.Errorf("payment output wrong: %+v", tx.outputs[0])
	}
	privBytes := mustUnhex(t, w.PrivateKeyHex)
	priv := secp256k1.PrivKeyFromBytes(privBytes)
	ourHash := encoding.Hash160(priv.PubKey().SerializeCompressed())
	if tx.outputs[1].scriptPubKey == nil || !bytes.Equal(tx.outputs[1].scriptPubKey, p2pkhScript(ourHash)) {
		t.Errorf("change output does not pay the wallet")
	}
	outTotal := tx.outputs[0].value + tx.outputs[1].value
	// Both UTXOs were available; largest-first selection must pick the
	// 100000 UTXO alone (60000 + 2000 fee fits), so exactly one input.
	if len(tx.inputs) != 1 {
		t.Errorf("inputs = %d, want 1 (largest-first selection)", len(tx.inputs))
	}
	var selectedTotal int64
	spent := make([]spentCoin, len(tx.inputs))
	for i, in := range tx.inputs {
		// Map the outpoint back to the fake UTXOs.
		var found *struct {
			txid  string
			value int64
		}
		for _, u := range []struct {
			txid  string
			value int64
		}{{utxo1, 100000}, {utxo2, 50000}} {
			op, _ := outpointFromTxid(u.txid, map[string]uint32{utxo1: 0, utxo2: 1}[u.txid])
			if op == in.outpoint {
				found = &u
			}
		}
		if found == nil {
			t.Fatalf("input %d spends an unknown outpoint", i)
		}
		selectedTotal += found.value
		spent[i] = spentCoin{value: found.value, scriptPubKey: mustUnhex(t, scriptHex)}
	}
	fee := selectedTotal - outTotal
	if fee < zip317Fee(len(tx.inputs), len(tx.outputs)) {
		t.Errorf("fee %d below conventional minimum %d", fee, zip317Fee(len(tx.inputs), len(tx.outputs)))
	}
	// The change output is what remains after the payment and the fee.
	if want := selectedTotal - 60000 - fee; tx.outputs[1].value != want {
		t.Errorf("change = %d, want %d", tx.outputs[1].value, want)
	}
	// Signatures verify against the ZIP-244 digests.
	pubKey := priv.PubKey().SerializeCompressed()
	for i := range tx.inputs {
		scriptSig := tx.inputs[i].scriptSig
		sigLen := int(scriptSig[0])
		sigWithType := scriptSig[1 : 1+sigLen]
		sig, err := ecdsa.ParseDERSignature(sigWithType[:len(sigWithType)-1])
		if err != nil {
			t.Fatalf("input %d: parse DER: %v", i, err)
		}
		digest := signatureDigest(tx, sighashAll, i, spent, emptySaplingDigest(), emptyOrchardDigest())
		if !sig.Verify(digest[:], priv.PubKey()) {
			t.Errorf("input %d: signature does not verify", i)
		}
		if !bytes.Equal(scriptSig[1+sigLen+1:], pubKey) {
			t.Errorf("input %d: pubkey push mismatch", i)
		}
	}
	// The returned txid matches the broadcast transaction.
	if txid != tx.txid() {
		t.Errorf("returned txid %s != computed %s", txid, tx.txid())
	}
}

// TestSendCoinbaseMaturity verifies immature coinbase UTXOs are not spent.
func TestSendCoinbaseMaturity(t *testing.T) {
	f := newFakeAPI(t)
	w, scriptHex := testWallet(t)
	dest := testnetVectors[1].tmAddress
	// Only an immature coinbase UTXO: Send must fail with insufficient funds.
	f.utxosBody = utxosResponse(
		utxoJSON(strings.Repeat("cc", 32), 0, "100000", 4804060, 40, true, scriptHex),
	)
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	c := New(srv.URL)
	if _, err := c.Send(context.Background(), w, dest, "50000"); err == nil {
		t.Fatal("Send with only an immature coinbase UTXO succeeded, want error")
	} else if !strings.Contains(err.Error(), "insufficient funds") {
		t.Errorf("error = %q, want insufficient funds", err)
	}
	// Mature coinbase (100 confirmations) is spendable.
	f.utxosBody = utxosResponse(
		utxoJSON(strings.Repeat("cc", 32), 0, "100000", 4804000, 100, true, scriptHex),
	)
	f.broadcastBody = `{"data":{},"meta":{"network":"testnet"}}`
	if _, err := c.Send(context.Background(), w, dest, "50000"); err != nil {
		t.Errorf("Send with a mature coinbase UTXO failed: %v", err)
	}
}

// TestSendErrors checks input validation and broadcast failure mapping.
func TestSendErrors(t *testing.T) {
	f := newFakeAPI(t)
	w, scriptHex := testWallet(t)
	dest := testnetVectors[1].tmAddress
	f.utxosBody = utxosResponse(
		utxoJSON(strings.Repeat("aa", 32), 0, "100000", 4804000, 200, false, scriptHex),
	)
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	ctx := context.Background()

	newChain := func() chains.Chain { return New(srv.URL) }

	// Bad destination address.
	if _, err := newChain().Send(ctx, w, "bogus", "50000"); err == nil {
		t.Error("Send to bogus address succeeded")
	}
	// Mainnet destination.
	if _, err := newChain().Send(ctx, w, mainnetVectors[0].t1Address, "50000"); err == nil {
		t.Error("Send to mainnet address succeeded")
	}
	// Bad amounts.
	for _, amt := range []string{"0", "-5", "abc", "1.5", ""} {
		if _, err := newChain().Send(ctx, w, dest, amt); err == nil {
			t.Errorf("Send with amount %q succeeded", amt)
		}
	}
	// Dust amount.
	if _, err := newChain().Send(ctx, w, dest, "10"); err == nil {
		t.Error("Send with dust amount succeeded")
	}
	// Wallet address/key mismatch.
	badWallet := *w
	badWallet.Address = testnetVectors[2].tmAddress
	if _, err := newChain().Send(ctx, &badWallet, dest, "50000"); err == nil {
		t.Error("Send with mismatched wallet succeeded")
	}
	// Broadcast refused (400 fee-too-low problem response).
	f.broadcastStatus = 400
	f.broadcastBody = `{"type":"about:blank","title":"Refused","status":400,"detail":"fee-too-low"}`
	if _, err := newChain().Send(ctx, w, dest, "50000"); err == nil {
		t.Error("Send succeeded despite broadcast 400")
	} else if !strings.Contains(err.Error(), "broadcast") {
		t.Errorf("broadcast error = %q, want it to mention broadcast", err)
	}
	// Broadcast conflict (409 already sent).
	f.broadcastStatus = 409
	f.broadcastBody = `{"title":"Already sent","status":409}`
	if _, err := newChain().Send(ctx, w, dest, "50000"); err == nil {
		t.Error("Send succeeded despite broadcast 409")
	}
	// Broadcast returns a mismatched txid.
	f.broadcastStatus = 200
	f.broadcastBody = `{"data":{"txid":"` + strings.Repeat("00", 32) + `"},"meta":{"network":"testnet"}}`
	if _, err := newChain().Send(ctx, w, dest, "50000"); err == nil {
		t.Error("Send succeeded despite mismatched broadcast txid")
	} else if !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("mismatch error = %q", err)
	}
	// Insufficient funds.
	f.broadcastStatus = 200
	f.broadcastBody = `{"data":{},"meta":{"network":"testnet"}}`
	f.utxosBody = utxosResponse(
		utxoJSON(strings.Repeat("aa", 32), 0, "1000", 4804000, 200, false, scriptHex),
	)
	if _, err := newChain().Send(ctx, w, dest, "50000"); err == nil {
		t.Error("Send with insufficient funds succeeded")
	}
}

// TestExtractTxid checks the defensive broadcast-response parsing.
func TestExtractTxid(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{`{"txid":"abc"}`, "abc"},
		{`{"txId":"def"}`, "def"},
		{`{"hash":"123"}`, "123"},
		{`"bare"`, "bare"},
		{`{"other":1}`, ""},
		{`[]`, ""},
		{``, ""},
	}
	for _, c := range cases {
		if got := extractTxid(json.RawMessage(c.body)); got != c.want {
			t.Errorf("extractTxid(%s) = %q, want %q", c.body, got, c.want)
		}
	}
}
