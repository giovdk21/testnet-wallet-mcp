package litecoin

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// Fixed test keys (private key 1 and 2) so tests are deterministic. Key 1 is
// the secp256k1 generator point, which ties into the BIP-173 vector.
const (
	testPrivKey1 = "0000000000000000000000000000000000000000000000000000000000000001"
	testPrivKey2 = "0000000000000000000000000000000000000000000000000000000000000002"
)

// requestLog records the requests a fake API server received.
type requestLog struct {
	mu   sync.Mutex
	reqs []string
}

func (l *requestLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, r.Method+" "+r.URL.Path)
}

func (l *requestLog) contains(want string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.reqs {
		if r == want {
			return true
		}
	}
	return false
}

func (l *requestLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.reqs)
}

// testWallet builds a wallet for a fixed private key (hex) so tests are
// deterministic; the address is derived through the production pipeline.
func testWallet(t *testing.T, c *chain, privHex string) *chains.Wallet {
	t.Helper()
	keyBytes, err := encoding.HexDecode(privHex)
	if err != nil || len(keyBytes) != 32 {
		t.Fatalf("bad test key: %v (len %d)", err, len(keyBytes))
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	program, _ := witnessProgram(priv)
	address, err := encoding.EncodeSegWitAddress(hrp, 0, program[:])
	if err != nil {
		t.Fatalf("encode address: %v", err)
	}
	return &chains.Wallet{
		Chain:         chains.IDLTC,
		Address:       address,
		PrivateKeyHex: privHex,
		CreatedAt:     time.Now(),
	}
}

// echoTxidHandler fakes POST /tx (Esplora broadcast): it records the raw
// request body and answers with the correct txid computed from it (plain
// text, like mempool.space).
func echoTxidHandler(log *requestLog, bodyOut *[]byte, contentTypeOut *string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		if contentTypeOut != nil {
			*contentTypeOut = r.Header.Get("Content-Type")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusInternalServerError)
			return
		}
		if bodyOut != nil {
			*bodyOut = body
		}
		raw, err := encoding.HexDecode(strings.TrimSpace(string(body)))
		if err != nil {
			http.Error(w, "bad hex", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, txidFromRaw(raw))
	}
}

// parsedTx is the test-side view of a raw transaction.
type parsedTx struct {
	version  int32
	inputs   []parsedInput
	outputs  []parsedOutput
	locktime uint32
}

type parsedInput struct {
	txidDisplay string // display order (reversed back from serialization order)
	vout        uint32
	scriptSig   []byte
	sequence    uint32
	witness     [][]byte
}

type parsedOutput struct {
	value  int64
	script []byte
}

type txReader struct {
	t *testing.T
	r *bytes.Reader
}

func (tr *txReader) read(n int) []byte {
	tr.t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(tr.r, b); err != nil {
		tr.t.Fatalf("read %d bytes: %v", n, err)
	}
	return b
}

func (tr *txReader) u32() uint32 { return binary.LittleEndian.Uint32(tr.read(4)) }
func (tr *txReader) u64() uint64 { return binary.LittleEndian.Uint64(tr.read(8)) }

func (tr *txReader) varint() uint64 {
	first := tr.read(1)[0]
	switch first {
	case 0xFD:
		return uint64(binary.LittleEndian.Uint16(tr.read(2)))
	case 0xFE:
		return uint64(tr.u32())
	case 0xFF:
		return tr.u64()
	default:
		return uint64(first)
	}
}

// parseRawTx parses a serialized (optionally segwit) transaction for test
// assertions; it fails the test on any malformed input.
func parseRawTx(t *testing.T, raw []byte) parsedTx {
	t.Helper()
	tr := &txReader{t: t, r: bytes.NewReader(raw)}
	var pt parsedTx
	pt.version = int32(tr.u32())
	segwit := false
	if marker := tr.read(1)[0]; marker == 0x00 {
		if flag := tr.read(1)[0]; flag != 0x01 {
			t.Fatalf("unsupported segwit flag %02x", flag)
		}
		segwit = true
	}
	nIn := tr.varint()
	for i := uint64(0); i < nIn; i++ {
		var in parsedInput
		h := tr.read(32)
		rev := make([]byte, 32)
		for j := 0; j < 32; j++ {
			rev[j] = h[31-j]
		}
		in.txidDisplay = encoding.HexEncode(rev)
		in.vout = tr.u32()
		in.scriptSig = tr.read(int(tr.varint()))
		in.sequence = tr.u32()
		pt.inputs = append(pt.inputs, in)
	}
	nOut := tr.varint()
	for i := uint64(0); i < nOut; i++ {
		var out parsedOutput
		out.value = int64(tr.u64())
		out.script = tr.read(int(tr.varint()))
		pt.outputs = append(pt.outputs, out)
	}
	if segwit {
		for i := range pt.inputs {
			nItems := tr.varint()
			for j := uint64(0); j < nItems; j++ {
				pt.inputs[i].witness = append(pt.inputs[i].witness, tr.read(int(tr.varint())))
			}
		}
	}
	pt.locktime = tr.u32()
	if tr.r.Len() != 0 {
		t.Fatalf("%d trailing bytes after locktime", tr.r.Len())
	}
	return pt
}

func TestNewWalletRoundTrip(t *testing.T) {
	c := New("")
	w, err := c.NewWallet("savings")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	if w.ID != "" {
		t.Errorf("Wallet.ID = %q, want empty (the store assigns it)", w.ID)
	}
	if w.Chain != chains.IDLTC {
		t.Errorf("Wallet.Chain = %q, want %q", w.Chain, chains.IDLTC)
	}
	if w.Label != "savings" {
		t.Errorf("Wallet.Label = %q, want %q", w.Label, "savings")
	}
	if !strings.HasPrefix(w.Address, "tltc1") {
		t.Errorf("address %q does not start with tltc1", w.Address)
	}
	if len(w.PrivateKeyHex) != 64 {
		t.Errorf("PrivateKeyHex length = %d, want 64", len(w.PrivateKeyHex))
	}
	if w.CreatedAt.IsZero() {
		t.Errorf("CreatedAt not set")
	}
	if err := c.ValidateAddress(w.Address); err != nil {
		t.Errorf("ValidateAddress(NewWallet().Address): %v", err)
	}
	w2, err := c.NewWallet("")
	if err != nil {
		t.Fatalf("NewWallet (second): %v", err)
	}
	if w2.Address == w.Address || w2.PrivateKeyHex == w.PrivateKeyHex {
		t.Errorf("two NewWallet calls returned identical wallets")
	}
}

func TestMetadata(t *testing.T) {
	c := New("")
	if c.ID() != chains.IDLTC {
		t.Errorf("ID() = %q, want %q", c.ID(), chains.IDLTC)
	}
	if c.DisplayName() != "Litecoin testnet" {
		t.Errorf("DisplayName() = %q", c.DisplayName())
	}
	want := chains.ChainInfo{Blockchain: "Litecoin", Network: "testnet", Currency: "TLTC", CurrencyName: "Testnet Litecoin"}
	if got := c.Info(); got != want {
		t.Errorf("Info() = %+v, want %+v", got, want)
	}
	if c.Decimals() != 8 {
		t.Errorf("Decimals() = %d, want 8", c.Decimals())
	}
	if got := c.ExplorerTxURL("abc"); got != "https://sochain.com/ltctest/tx/abc" {
		t.Errorf("ExplorerTxURL = %q", got)
	}
	// Empty apiURL must fall back to the verified default base.
	if got := New("").(*chain).api.base; got != defaultAPIURL {
		t.Errorf("default api base = %q, want %q", got, defaultAPIURL)
	}
	// Trailing slashes are trimmed.
	if got := New("https://example.com/api/").(*chain).api.base; got != "https://example.com/api" {
		t.Errorf("trimmed api base = %q", got)
	}
}

func TestValidateAddress(t *testing.T) {
	c := New("")
	valid := testWallet(t, c.(*chain), testPrivKey1).Address

	prog32 := make([]byte, 32)
	v1Addr, err := encoding.EncodeSegWitAddress(hrp, 1, prog32)
	if err != nil {
		t.Fatalf("encode v1 address: %v", err)
	}
	p2wshAddr, err := encoding.EncodeSegWitAddress(hrp, 0, prog32)
	if err != nil {
		t.Fatalf("encode p2wsh address: %v", err)
	}
	mwebAddr, err := encoding.EncodeSegWitAddress("tmweb", 0, prog32[:20])
	if err != nil {
		t.Fatalf("encode mweb address: %v", err)
	}
	mainLegacyP2SH := encoding.Base58CheckEncode(5, prog32[:20]) // '3…' mainnet

	cases := []struct {
		address   string
		wantErr   bool
		wantInErr string
	}{
		{valid, false, ""},
		{"tltc1qw508d6qejxtdg4y5r3zarvary0c5xw7klfsuq0", false, ""},                                   // privkey-1 reference vector
		{"tltc1qcrh3yqn4nlleplcez2yndq2ry8h9ncg3eludyu", false, ""},                                   // litecoin repo vector
		{strings.ToUpper(valid), false, ""},                                                           // all-uppercase bech32 is valid
		{"ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0u", true, "TESTNET-ONLY"},                         // mainnet HRP
		{"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", true, "network prefix"},                        // bitcoin mainnet HRP
		{"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", true, "network prefix"},                        // bitcoin testnet HRP
		{"La6PynTgzichVkcTCQuq8YB7CAv9wZrz5W", true, "TESTNET-ONLY"},                                  // mainnet P2PKH
		{"MCwCgYjt3HcMNerfqPqg5jcJm7aCy89KeQ", true, "TESTNET-ONLY"},                                  // mainnet P2SH
		{mainLegacyP2SH, true, "TESTNET-ONLY"},                                                        // mainnet legacy P2SH
		{"mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ", true, "out of scope"},                                  // testnet legacy P2PKH
		{"QfPTMiWG9aPQJVWYhTma8SKtVh5kRQ1Ca9", true, "out of scope"},                                  // testnet legacy P2SH
		{mwebAddr, true, "MWEB"},                                                                      // MWEB out of scope
		{v1Addr, true, "witness version 1"},                                                           // taproot
		{p2wshAddr, true, "20 for P2WPKH"},                                                            // P2WSH
		{"tltc1qh8tp3qqmtz474xju0rajr3uz8vw00j2r", true, "invalid address"},                           // v0 16-byte program
		{"tltc1qywr4l8fyce9u6lwsykq4uez3g8kjfwterfxtjs784m526tavu84qeslpvf", true, "invalid address"}, // bad checksum
		{"92ZdE5HoLafywnTBbzPxbvRmp75pSfzvdU3XaZGh1cToipgdHVh", true, "WIF"},                          // testnet WIF, not an address
		{"", true, "invalid address"},
		{"not-an-address", true, "invalid address"},
	}
	for _, tc := range cases {
		err := c.ValidateAddress(tc.address)
		if tc.wantErr && err == nil {
			t.Errorf("ValidateAddress(%q): expected error, got nil", tc.address)
			continue
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateAddress(%q): unexpected error %v", tc.address, err)
			continue
		}
		if tc.wantInErr != "" && err != nil && !strings.Contains(err.Error(), tc.wantInErr) {
			t.Errorf("ValidateAddress(%q) error = %q, want it to contain %q", tc.address, err.Error(), tc.wantInErr)
		}
	}
}

// TestDetectFlavor checks the lazy API-flavor detection against fake
// servers of each dialect, and the failure mode when neither answers.
func TestDetectFlavor(t *testing.T) {
	t.Run("esplora", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/blocks/tip/height" {
				fmt.Fprint(w, "5206234")
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		c := New(srv.URL).(*chain)
		f, err := c.api.detect(context.Background())
		if err != nil {
			t.Fatalf("detect: %v", err)
		}
		if f != flavorEsplora {
			t.Errorf("flavor = %d, want flavorEsplora", f)
		}
	})
	t.Run("sochain", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/network_info/LTCTEST" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, `{"status":"success","data":{"block_count":5206234}}`)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		c := New(srv.URL).(*chain)
		f, err := c.api.detect(context.Background())
		if err != nil {
			t.Fatalf("detect: %v", err)
		}
		if f != flavorSoChain {
			t.Errorf("flavor = %d, want flavorSoChain", f)
		}
	})
	t.Run("neither", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		defer srv.Close()
		c := New(srv.URL).(*chain)
		if _, err := c.api.detect(context.Background()); err == nil {
			t.Errorf("expected detection error, got nil")
		}
		if _, err := c.Balance(context.Background(), testWallet(t, c, testPrivKey1).Address); err == nil {
			t.Errorf("Balance with undetectable API: expected error, got nil")
		}
	})
}

func TestBalanceEsplora(t *testing.T) {
	var log requestLog
	mux := http.NewServeMux()
	mux.HandleFunc("/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, "5206234")
	})
	mux.HandleFunc("/address/", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"chain_stats":{"funded_txo_count":3,"funded_txo_sum":150000,"spent_txo_count":1,"spent_txo_sum":100000,"tx_count":4},"mempool_stats":{"funded_txo_sum":7000,"spent_txo_sum":0}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	addr := testWallet(t, c.(*chain), testPrivKey1).Address
	got, err := c.Balance(context.Background(), addr)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	// Confirmed only: 150000 - 100000; the 7000 mempool funds are ignored.
	if got != "50000" {
		t.Errorf("Balance = %q, want %q", got, "50000")
	}
	if !log.contains("GET /address/" + addr) {
		t.Errorf("missing request GET /address/%s; got %v", addr, log.reqs)
	}
	// A mainnet address must be rejected before any HTTP call happens.
	before := log.count()
	if _, err := c.Balance(context.Background(), "ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0u"); err == nil {
		t.Errorf("Balance with mainnet address: expected error, got nil")
	}
	if log.count() != before {
		t.Errorf("Balance with invalid address hit the network")
	}
}

func TestBalanceSoChain(t *testing.T) {
	var log requestLog
	mux := http.NewServeMux()
	mux.HandleFunc("/network_info/LTCTEST", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"success","data":{"block_count":5206234}}`)
	})
	mux.HandleFunc("/balance/LTCTEST/", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"success","data":{"confirmed":"0.00150000","unconfirmed":"0.00007000"}}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	addr := testWallet(t, c.(*chain), testPrivKey1).Address
	got, err := c.Balance(context.Background(), addr)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	// Confirmed only: 0.00150000 LTC = 150000 litoshis; unconfirmed ignored.
	if got != "150000" {
		t.Errorf("Balance = %q, want %q", got, "150000")
	}
	if !log.contains("GET /balance/LTCTEST/" + addr) {
		t.Errorf("missing request GET /balance/LTCTEST/%s; got %v", addr, log.reqs)
	}
}

func TestBalanceErrors(t *testing.T) {
	addr := testWallet(t, New("").(*chain), testPrivKey1).Address
	t.Run("http 500", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/blocks/tip/height" {
				fmt.Fprint(w, "5206234")
				return
			}
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()
		c := New(srv.URL)
		if _, err := c.Balance(context.Background(), addr); err == nil {
			t.Errorf("expected error, got nil")
		}
	})
	t.Run("sochain fail envelope", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/network_info/LTCTEST", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"status":"success","data":{"block_count":5206234}}`)
		})
		mux.HandleFunc("/balance/LTCTEST/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"status":"fail","data":{"error_message":"Invalid address"}}`)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		c := New(srv.URL)
		_, err := c.Balance(context.Background(), addr)
		if err == nil || !strings.Contains(err.Error(), "Invalid address") {
			t.Errorf("expected the API error message, got %v", err)
		}
	})
}

func TestListTransactionsEsplora(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	other := testWallet(t, base, testPrivKey2).Address
	addr := wallet.Address

	txidA := strings.Repeat("a1", 32) // confirmed incoming (newest)
	txidB := strings.Repeat("b2", 32) // pending outgoing
	prevA := strings.Repeat("c3", 32)
	prevB := strings.Repeat("d4", 32)

	var log requestLog
	mux := http.NewServeMux()
	mux.HandleFunc("/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, "5206334")
	})
	mux.HandleFunc("/address/"+addr+"/txs", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[
			{
				"txid": %q,
				"status": {"confirmed": true, "block_height": 5206234, "block_time": 1798591651},
				"vin": [{"txid": %q, "vout": 0, "prevout": {"scriptpubkey_address": %q, "value": 70000}}],
				"vout": [
					{"scriptpubkey_address": %q, "value": 60000},
					{"scriptpubkey_address": %q, "value": 9000}
				]
			},
			{
				"txid": %q,
				"status": {"confirmed": false},
				"vin": [{"txid": %q, "vout": 1, "prevout": {"scriptpubkey_address": %q, "value": 100000}}],
				"vout": [{"scriptpubkey_address": %q, "value": 95000}]
			}
		]`, txidA, prevA, other, addr, other, txidB, prevB, addr, other)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	txs, err := c.ListTransactions(context.Background(), addr, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("got %d txs, want 2", len(txs))
	}

	in := txs[0]
	if in.Hash != txidA {
		t.Errorf("txs[0].Hash = %s, want %s (newest first)", in.Hash, txidA)
	}
	if !in.Incoming {
		t.Errorf("txs[0] should be incoming")
	}
	if in.From != other || in.To != addr {
		t.Errorf("txs[0] from/to = %s/%s, want %s/%s", in.From, in.To, other, addr)
	}
	if in.AmountBase != "60000" {
		t.Errorf("txs[0].AmountBase = %q, want 60000 (only the output paying us)", in.AmountBase)
	}
	if in.FeeBase != "0" {
		t.Errorf("txs[0].FeeBase = %q, want 0 (sender paid the fee)", in.FeeBase)
	}
	if in.Status != "confirmed" {
		t.Errorf("txs[0].Status = %q, want confirmed", in.Status)
	}
	if in.Confirmations != 101 { // 5206334 - 5206234 + 1
		t.Errorf("txs[0].Confirmations = %d, want 101", in.Confirmations)
	}
	if !in.Time.Equal(time.Unix(1798591651, 0).UTC()) {
		t.Errorf("txs[0].Time = %v, want %v", in.Time, time.Unix(1798591651, 0).UTC())
	}

	out := txs[1]
	if out.Hash != txidB {
		t.Errorf("txs[1].Hash = %s, want %s", out.Hash, txidB)
	}
	if out.Incoming {
		t.Errorf("txs[1] should be outgoing (our input)")
	}
	if out.From != addr || out.To != other {
		t.Errorf("txs[1] from/to = %s/%s, want %s/%s", out.From, out.To, addr, other)
	}
	if out.AmountBase != "95000" {
		t.Errorf("txs[1].AmountBase = %q, want 95000 (outputs not paying us)", out.AmountBase)
	}
	if out.FeeBase != "5000" { // 100000 in - 95000 out
		t.Errorf("txs[1].FeeBase = %q, want 5000", out.FeeBase)
	}
	if out.Status != "pending" || out.Confirmations != 0 {
		t.Errorf("txs[1] status/confirmations = %q/%d, want pending/0", out.Status, out.Confirmations)
	}

	for _, want := range []string{
		"GET /address/" + addr + "/txs",
		"GET /blocks/tip/height",
	} {
		if !log.contains(want) {
			t.Errorf("missing request %q; got %v", want, log.reqs)
		}
	}

	// The limit caps the number of returned transactions.
	limited, err := c.ListTransactions(context.Background(), addr, 1)
	if err != nil {
		t.Fatalf("ListTransactions(limit=1): %v", err)
	}
	if len(limited) != 1 || limited[0].Hash != txidA {
		t.Errorf("limit=1 returned %v, want only %s", limited, txidA)
	}
}

// soChainTestServer builds a fake SoChain v3 API for ListTransactions tests.
func soChainTestServer(t *testing.T, log *requestLog, addr, other, txidA, txidB string, networkMarker string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/network_info/LTCTEST", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"success","data":{"block_count":5206234}}`)
	})
	mux.HandleFunc("/transactions/LTCTEST/"+addr+"/1", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":{"transactions":[
			{"hash":%q,"value_sent":"0.00000000","value_received":"0.00060000","balance_change":"0.00060000","time":1798591651,"block":5206234},
			{"hash":%q,"value_sent":"0.00100000","value_received":"0.00000000","balance_change":"-0.00100000","time":1798591700,"block":null}
		]}}`, txidA, txidB)
	})
	mux.HandleFunc("/transaction_status/LTCTEST/"+txidA, func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":{"network":%q,"hash":%q,"status":"mined","block_height":5206234,"confirmations":229}}`, networkMarker, txidA)
	})
	mux.HandleFunc("/transaction/LTCTEST/"+txidA, func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":{
			"hash":%q,"confirmations":229,"block_height":5206234,"time":1798591651,"fee":"0.00001000",
			"inputs":[{"index":0,"value":"0.00070000","address":%q,"previous_output":{"hash":%q,"index":0},"sequence":4294967294}],
			"outputs":[
				{"index":0,"value":"0.00060000","address":%q,"type":"witness_v0_keyhash"},
				{"index":1,"value":"0.00009000","address":%q,"type":"witness_v0_keyhash"}
			]}}`, txidA, other, strings.Repeat("c3", 32), addr, other)
	})
	mux.HandleFunc("/transaction/LTCTEST/"+txidB, func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":{
			"hash":%q,"confirmations":0,"block_height":0,"time":1798591700,"fee":"0.00005000",
			"inputs":[{"index":0,"value":"0.00100000","address":%q,"previous_output":{"hash":%q,"index":1},"sequence":4294967294}],
			"outputs":[{"index":0,"value":"0.00095000","address":%q,"type":"witness_v0_keyhash"}]
		}}`, txidB, addr, strings.Repeat("d4", 32), other)
	})
	return httptest.NewServer(mux)
}

func TestListTransactionsSoChain(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	other := testWallet(t, base, testPrivKey2).Address
	addr := wallet.Address
	txidA := strings.Repeat("a1", 32)
	txidB := strings.Repeat("b2", 32)

	var log requestLog
	srv := soChainTestServer(t, &log, addr, other, txidA, txidB, "LTCTEST")
	defer srv.Close()

	c := New(srv.URL)
	txs, err := c.ListTransactions(context.Background(), addr, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	if len(txs) != 2 {
		t.Fatalf("got %d txs, want 2", len(txs))
	}

	in := txs[0]
	if in.Hash != txidA || !in.Incoming {
		t.Errorf("txs[0] = %+v, want incoming %s", in, txidA)
	}
	if in.From != other || in.To != addr {
		t.Errorf("txs[0] from/to = %s/%s, want %s/%s", in.From, in.To, other, addr)
	}
	if in.AmountBase != "60000" {
		t.Errorf("txs[0].AmountBase = %q, want 60000", in.AmountBase)
	}
	if in.FeeBase != "0" {
		t.Errorf("txs[0].FeeBase = %q, want 0", in.FeeBase)
	}
	if in.Status != "confirmed" || in.Confirmations != 229 {
		t.Errorf("txs[0] status/confirmations = %q/%d, want confirmed/229", in.Status, in.Confirmations)
	}
	if !in.Time.Equal(time.Unix(1798591651, 0).UTC()) {
		t.Errorf("txs[0].Time = %v", in.Time)
	}

	out := txs[1]
	if out.Hash != txidB || out.Incoming {
		t.Errorf("txs[1] = %+v, want outgoing %s", out, txidB)
	}
	if out.From != addr || out.To != other {
		t.Errorf("txs[1] from/to = %s/%s, want %s/%s", out.From, out.To, addr, other)
	}
	if out.AmountBase != "95000" {
		t.Errorf("txs[1].AmountBase = %q, want 95000", out.AmountBase)
	}
	if out.FeeBase != "5000" { // 100000 in - 95000 out
		t.Errorf("txs[1].FeeBase = %q, want 5000", out.FeeBase)
	}
	if out.Status != "pending" || out.Confirmations != 0 {
		t.Errorf("txs[1] status/confirmations = %q/%d, want pending/0", out.Status, out.Confirmations)
	}

	for _, want := range []string{
		"GET /transactions/LTCTEST/" + addr + "/1",
		"GET /transaction_status/LTCTEST/" + txidA,
		"GET /transaction/LTCTEST/" + txidA,
		"GET /transaction/LTCTEST/" + txidB,
	} {
		if !log.contains(want) {
			t.Errorf("missing request %q; got %v", want, log.reqs)
		}
	}

	// The limit caps the number of returned transactions (and detail fetches).
	limited, err := c.ListTransactions(context.Background(), addr, 1)
	if err != nil {
		t.Fatalf("ListTransactions(limit=1): %v", err)
	}
	if len(limited) != 1 || limited[0].Hash != txidA {
		t.Errorf("limit=1 returned %v, want only %s", limited, txidA)
	}
}

// TestListTransactionsSoChainNetworkMismatch checks the ADR 0002 network
// marker verification: a SoChain-shaped endpoint that reports a different
// network must be refused loudly.
func TestListTransactionsSoChainNetworkMismatch(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	other := testWallet(t, base, testPrivKey2).Address
	addr := wallet.Address
	txidA := strings.Repeat("a1", 32)
	txidB := strings.Repeat("b2", 32)

	var log requestLog
	srv := soChainTestServer(t, &log, addr, other, txidA, txidB, "LTC") // mainnet marker!
	defer srv.Close()

	c := New(srv.URL)
	_, err := c.ListTransactions(context.Background(), addr, 10)
	if err == nil {
		t.Fatalf("expected network mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "LTC") || !strings.Contains(err.Error(), "LTCTEST") {
		t.Errorf("error = %q, want it to name both networks", err.Error())
	}
}

func TestSendEsplora(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	destWallet := testWallet(t, base, testPrivKey2)

	key1, _ := encoding.HexDecode(testPrivKey1)
	priv1 := secp256k1.PrivKeyFromBytes(key1)
	ourProgram, ourPubKey := witnessProgram(priv1)
	key2, _ := encoding.HexDecode(testPrivKey2)
	destProgram, _ := witnessProgram(secp256k1.PrivKeyFromBytes(key2))

	utxoTxid := strings.Repeat("ab", 32)
	var log requestLog
	var broadcastBody []byte
	var broadcastContentType string
	mux := http.NewServeMux()
	mux.HandleFunc("/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, "5206234")
	})
	mux.HandleFunc("/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"txid":%q,"vout":0,"status":{"confirmed":true,"block_height":5206234},"value":100000}]`, utxoTxid)
	})
	mux.HandleFunc("/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"fastestFee":10,"halfHourFee":5,"hourFee":3,"economyFee":2,"minimumFee":1}`)
	})
	mux.HandleFunc("/tx", echoTxidHandler(&log, &broadcastBody, &broadcastContentType))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	txid, err := c.Send(context.Background(), wallet, destWallet.Address, "50000")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(txid) != 64 {
		t.Errorf("txid = %q, want 64 hex chars", txid)
	}

	for _, want := range []string{
		"GET /address/" + wallet.Address + "/utxo",
		"GET /v1/fees/recommended",
		"POST /tx",
	} {
		if !log.contains(want) {
			t.Errorf("missing request %q; got %v", want, log.reqs)
		}
	}
	if broadcastContentType != "text/plain" {
		t.Errorf("broadcast Content-Type = %q, want text/plain", broadcastContentType)
	}

	// The posted raw transaction must be a plausible segwit transaction.
	raw, err := encoding.HexDecode(strings.TrimSpace(string(broadcastBody)))
	if err != nil {
		t.Fatalf("broadcast body is not hex: %v", err)
	}
	// The returned txid must be the double-SHA256 of the raw transaction
	// (computed independently here, not via txidFromRaw).
	h := encoding.Hash256(raw)
	rev := make([]byte, 32)
	for i := 0; i < 32; i++ {
		rev[i] = h[31-i]
	}
	if want := encoding.HexEncode(rev); txid != want {
		t.Errorf("returned txid %s != hash of raw tx %s", txid, want)
	}

	pt := parseRawTx(t, raw)
	if pt.version != 2 {
		t.Errorf("version = %d, want 2", pt.version)
	}
	if len(pt.inputs) != 1 {
		t.Fatalf("inputs = %d, want 1", len(pt.inputs))
	}
	in := pt.inputs[0]
	if in.txidDisplay != utxoTxid {
		t.Errorf("input txid = %s, want %s", in.txidDisplay, utxoTxid)
	}
	if in.vout != 0 {
		t.Errorf("input vout = %d, want 0", in.vout)
	}
	if len(in.scriptSig) != 0 {
		t.Errorf("scriptSig = %x, want empty (native segwit)", in.scriptSig)
	}
	if in.sequence != 0xFFFFFFFF {
		t.Errorf("sequence = %08x, want ffffffff", in.sequence)
	}
	if len(pt.outputs) != 2 {
		t.Fatalf("outputs = %d, want 2 (payment + change)", len(pt.outputs))
	}
	if pt.outputs[0].value != 50000 {
		t.Errorf("payment output = %d, want 50000", pt.outputs[0].value)
	}
	if !bytes.Equal(pt.outputs[0].script, p2wpkhScript(destProgram)) {
		t.Errorf("payment script = %s, want P2WPKH of the destination", encoding.HexEncode(pt.outputs[0].script))
	}
	// Change: 100000 - 50000 - fee(1 in, 2 out, 5 sat/vB = 703) = 49297,
	// which is above the Litecoin dust threshold (2940).
	if pt.outputs[1].value != 49297 {
		t.Errorf("change output = %d, want 49297", pt.outputs[1].value)
	}
	if !bytes.Equal(pt.outputs[1].script, p2wpkhScript(ourProgram)) {
		t.Errorf("change script is not our own P2WPKH")
	}
	if pt.locktime != 0 {
		t.Errorf("locktime = %d, want 0", pt.locktime)
	}
	if fee := 100000 - pt.outputs[0].value - pt.outputs[1].value; fee != estimateFee(1, 2, 5) {
		t.Errorf("implicit fee = %d, want %d", fee, estimateFee(1, 2, 5))
	}

	// The witness must carry a valid BIP-143 signature by our key.
	if len(in.witness) != 2 {
		t.Fatalf("witness items = %d, want 2", len(in.witness))
	}
	if !bytes.Equal(in.witness[1], ourPubKey) {
		t.Errorf("witness pubkey does not match our compressed pubkey")
	}
	sigWithType := in.witness[0]
	if len(sigWithType) == 0 {
		t.Fatal("empty witness signature")
	}
	if sigWithType[len(sigWithType)-1] != 0x01 {
		t.Errorf("sighash type byte = %02x, want 01 (SIGHASH_ALL)", sigWithType[len(sigWithType)-1])
	}
	sig, err := ecdsa.ParseDERSignature(sigWithType[:len(sigWithType)-1])
	if err != nil {
		t.Fatalf("parse witness signature: %v", err)
	}
	// Rebuild the unsigned transaction from the parsed raw tx and recompute
	// the BIP-143 digest; the signature must verify against it.
	op, err := outpointFromTxid(in.txidDisplay, in.vout)
	if err != nil {
		t.Fatalf("outpoint: %v", err)
	}
	rebuilt := &transaction{
		version: pt.version,
		inputs:  []txInput{{outpoint: op, sequence: in.sequence}},
		outputs: []txOutput{
			{value: pt.outputs[0].value, script: pt.outputs[0].script},
			{value: pt.outputs[1].value, script: pt.outputs[1].script},
		},
		locktime: pt.locktime,
	}
	digest := sighashBIP143(rebuilt, 0, p2pkhScript(ourProgram), 100000, sighashAll)
	if !sig.Verify(digest[:], priv1.PubKey()) {
		t.Errorf("witness signature does not verify against the BIP-143 digest")
	}
}

// TestSendSoChainBroadcastUnsupported checks Send against the read-only
// SoChain flavor: the transaction must be built and signed correctly, and
// the error must hand back the txid and raw hex for manual broadcast
// instead of silently dropping the signed transaction.
func TestSendSoChainBroadcastUnsupported(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	destWallet := testWallet(t, base, testPrivKey2)

	key1, _ := encoding.HexDecode(testPrivKey1)
	priv1 := secp256k1.PrivKeyFromBytes(key1)
	ourProgram, ourPubKey := witnessProgram(priv1)
	key2, _ := encoding.HexDecode(testPrivKey2)
	destProgram, _ := witnessProgram(secp256k1.PrivKeyFromBytes(key2))

	utxoTxid := strings.Repeat("ab", 32)
	var log requestLog
	mux := http.NewServeMux()
	mux.HandleFunc("/network_info/LTCTEST", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"success","data":{"block_count":5206234,"mempool":{"blocks":[{"block_num":1,"median_fee_rate":5,"min_fee_rate_possible":1}]}}}`)
	})
	mux.HandleFunc("/unspent_outputs/LTCTEST/"+wallet.Address+"/1", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"success","data":{"outputs":[
			{"hash":%q,"index":0,"script":"0014%s","address":%q,"value":"0.00100000","block":5206100,"tx_hex":"00"},
			{"hash":%q,"index":1,"script":"0014%s","address":%q,"value":"0.00050000","block":null,"tx_hex":"00"}
		]}}`, utxoTxid, encoding.HexEncode(ourProgram[:]), wallet.Address,
			strings.Repeat("cd", 32), encoding.HexEncode(ourProgram[:]), wallet.Address)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	_, err := c.Send(context.Background(), wallet, destWallet.Address, "50000")
	if err == nil {
		t.Fatalf("expected broadcast-unsupported error, got nil")
	}
	msg := err.Error()
	if !strings.Contains(msg, "NOT broadcast") {
		t.Errorf("error should say the tx was NOT broadcast: %q", msg)
	}
	// The unconfirmed UTXO (block null) must not be spent: exactly one input.
	// Extract the raw hex from the error and validate the signed transaction.
	hexStart := strings.Index(msg, "raw hex for manual broadcast")
	if hexStart < 0 {
		t.Fatalf("error does not carry the raw hex: %q", msg)
	}
	hexPart := msg[hexStart:]
	fields := strings.Fields(hexPart)
	var rawHex string
	for _, f := range fields {
		if len(f) > 64 && isHex(f) {
			rawHex = f
			break
		}
	}
	if rawHex == "" {
		t.Fatalf("no raw hex found in error: %q", msg)
	}
	raw, err := encoding.HexDecode(strings.Trim(rawHex, " .,"))
	if err != nil {
		t.Fatalf("raw hex in error does not decode: %v", err)
	}
	pt := parseRawTx(t, raw)
	if len(pt.inputs) != 1 {
		t.Fatalf("inputs = %d, want 1 (only the confirmed UTXO)", len(pt.inputs))
	}
	if pt.inputs[0].txidDisplay != utxoTxid {
		t.Errorf("input txid = %s, want the confirmed UTXO %s", pt.inputs[0].txidDisplay, utxoTxid)
	}
	if len(pt.outputs) != 2 {
		t.Fatalf("outputs = %d, want 2 (payment + change)", len(pt.outputs))
	}
	if pt.outputs[0].value != 50000 {
		t.Errorf("payment = %d, want 50000", pt.outputs[0].value)
	}
	if !bytes.Equal(pt.outputs[0].script, p2wpkhScript(destProgram)) {
		t.Errorf("payment script is not the destination P2WPKH")
	}
	// fee rate 5 sat/vB from the fake network_info: change = 100000-50000-703.
	if pt.outputs[1].value != 49297 {
		t.Errorf("change = %d, want 49297", pt.outputs[1].value)
	}
	// The signature must verify against the BIP-143 digest.
	in := pt.inputs[0]
	if len(in.witness) != 2 || !bytes.Equal(in.witness[1], ourPubKey) {
		t.Fatalf("witness = %d items, want [sig, our pubkey]", len(in.witness))
	}
	sig, err := ecdsa.ParseDERSignature(in.witness[0][:len(in.witness[0])-1])
	if err != nil {
		t.Fatalf("parse signature: %v", err)
	}
	op, err := outpointFromTxid(in.txidDisplay, in.vout)
	if err != nil {
		t.Fatalf("outpoint: %v", err)
	}
	rebuilt := &transaction{
		version: pt.version,
		inputs:  []txInput{{outpoint: op, sequence: in.sequence}},
		outputs: []txOutput{
			{value: pt.outputs[0].value, script: pt.outputs[0].script},
			{value: pt.outputs[1].value, script: pt.outputs[1].script},
		},
		locktime: pt.locktime,
	}
	digest := sighashBIP143(rebuilt, 0, p2pkhScript(ourProgram), 100000, sighashAll)
	if !sig.Verify(digest[:], priv1.PubKey()) {
		t.Errorf("signature does not verify against the BIP-143 digest")
	}
	// The error must also carry the locally computed txid.
	if !strings.Contains(msg, txidFromRaw(raw)) {
		t.Errorf("error does not carry the txid %s", txidFromRaw(raw))
	}
	for _, want := range []string{
		"GET /unspent_outputs/LTCTEST/" + wallet.Address + "/1",
		"GET /network_info/LTCTEST",
	} {
		if !log.contains(want) {
			t.Errorf("missing request %q; got %v", want, log.reqs)
		}
	}
}

func isHex(s string) bool {
	for _, r := range s {
		if !('0' <= r && r <= '9') && !('a' <= r && r <= 'f') && !('A' <= r && r <= 'F') {
			return false
		}
	}
	return len(s) > 0
}

func TestSendDustChangeFoldedIntoFee(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	// UTXO 53000, amount 50000, 5 sat/vB: after the no-change fee (548) the
	// remainder is 2452 litoshis — below the Litecoin dust threshold (2940)
	// — so no change output is created and the remainder goes to the fee
	// (total fee 3000).
	var log requestLog
	var broadcastBody []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, "5206234")
	})
	mux.HandleFunc("/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"txid":%q,"vout":0,"status":{"confirmed":true},"value":53000}]`, strings.Repeat("ab", 32))
	})
	mux.HandleFunc("/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"halfHourFee":5}`)
	})
	mux.HandleFunc("/tx", echoTxidHandler(&log, &broadcastBody, nil))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	if _, err := c.Send(context.Background(), wallet, dest.Address, "50000"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	raw, err := encoding.HexDecode(strings.TrimSpace(string(broadcastBody)))
	if err != nil {
		t.Fatalf("broadcast body is not hex: %v", err)
	}
	pt := parseRawTx(t, raw)
	if len(pt.outputs) != 1 {
		t.Fatalf("outputs = %d, want 1 (dust change folded into the fee)", len(pt.outputs))
	}
	if pt.outputs[0].value != 50000 {
		t.Errorf("output = %d, want 50000", pt.outputs[0].value)
	}
	if fee := 53000 - pt.outputs[0].value; fee != 3000 {
		t.Errorf("implicit fee = %d, want 3000", fee)
	}
}

func TestSendInsufficientFunds(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	newServer := func(utxoJSON string) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "5206234")
		})
		mux.HandleFunc("/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, utxoJSON)
		})
		mux.HandleFunc("/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"halfHourFee":5}`)
		})
		return httptest.NewServer(mux)
	}

	t.Run("balance too low", func(t *testing.T) {
		srv := newServer(`[{"txid":"` + strings.Repeat("ab", 32) + `","vout":0,"status":{"confirmed":true},"value":1000}]`)
		defer srv.Close()
		c := New(srv.URL)
		_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
		if err == nil || !strings.Contains(err.Error(), "insufficient") {
			t.Errorf("expected insufficient funds error, got %v", err)
		}
	})
	t.Run("unconfirmed utxos are not spendable", func(t *testing.T) {
		srv := newServer(`[{"txid":"` + strings.Repeat("ab", 32) + `","vout":0,"status":{"confirmed":false},"value":100000}]`)
		defer srv.Close()
		c := New(srv.URL)
		_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
		if err == nil || !strings.Contains(err.Error(), "insufficient") {
			t.Errorf("expected insufficient funds error, got %v", err)
		}
	})
	t.Run("no utxos at all", func(t *testing.T) {
		srv := newServer(`[]`)
		defer srv.Close()
		c := New(srv.URL)
		_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
		if err == nil || !strings.Contains(err.Error(), "no confirmed utxos") {
			t.Errorf("expected no-utxos error, got %v", err)
		}
	})
}

func TestSendInputValidation(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	// Any request hitting this server is a failure: every case must be
	// rejected locally before any HTTP call.
	var log requestLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := New(srv.URL)
	ctx := context.Background()

	cases := []struct {
		name   string
		w      *chains.Wallet
		to     string
		amount string
	}{
		{"mainnet destination", wallet, "ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0u", "50000"},
		{"garbage destination", wallet, "not-an-address", "50000"},
		{"zero amount", wallet, dest.Address, "0"},
		{"negative amount", wallet, dest.Address, "-5"},
		{"non-numeric amount", wallet, dest.Address, "abc"},
		{"key/address mismatch", &chains.Wallet{Chain: chains.IDLTC, Address: dest.Address, PrivateKeyHex: testPrivKey1}, dest.Address, "50000"},
		{"bad key hex", &chains.Wallet{Chain: chains.IDLTC, Address: wallet.Address, PrivateKeyHex: "zz"}, dest.Address, "50000"},
		{"short key", &chains.Wallet{Chain: chains.IDLTC, Address: wallet.Address, PrivateKeyHex: "abcd"}, dest.Address, "50000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.Send(ctx, tc.w, tc.to, tc.amount); err == nil {
				t.Errorf("expected error, got nil")
			}
		})
	}
	if log.count() != 0 {
		t.Errorf("validation failures hit the network: %v", log.reqs)
	}
}

func TestSendBroadcastTxidMismatch(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	var log requestLog
	mux := http.NewServeMux()
	mux.HandleFunc("/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, "5206234")
	})
	mux.HandleFunc("/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"txid":%q,"vout":0,"status":{"confirmed":true},"value":100000}]`, strings.Repeat("ab", 32))
	})
	mux.HandleFunc("/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"halfHourFee":5}`)
	})
	mux.HandleFunc("/tx", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, strings.Repeat("0", 64)) // wrong txid on purpose
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
	if err == nil || !strings.Contains(err.Error(), "txid") {
		t.Errorf("expected txid mismatch error, got %v", err)
	}
}

func TestSendFeeRateTooHigh(t *testing.T) {
	base := New("").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	mux := http.NewServeMux()
	mux.HandleFunc("/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "5206234")
	})
	mux.HandleFunc("/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"txid":%q,"vout":0,"status":{"confirmed":true},"value":100000}]`, strings.Repeat("ab", 32))
	})
	mux.HandleFunc("/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"halfHourFee":99999999}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL)
	_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
	if err == nil || !strings.Contains(err.Error(), "unreasonably high") {
		t.Errorf("expected fee-rate error, got %v", err)
	}
}

func TestRegistry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	c, err := chains.Get(chains.IDLTC, chains.Config{LTCAPIURL: srv.URL})
	if err != nil {
		t.Fatalf("chains.Get(ltc-testnet): %v", err)
	}
	lc, ok := c.(*chain)
	if !ok {
		t.Fatalf("chains.Get(ltc-testnet) returned %T, want *chain", c)
	}
	if lc.api.base != srv.URL {
		t.Errorf("api base = %q, want %q", lc.api.base, srv.URL)
	}
	if got := c.ExplorerTxURL("deadbeef"); got != "https://sochain.com/ltctest/tx/deadbeef" {
		t.Errorf("ExplorerTxURL = %q", got)
	}

	// Empty config must fall back to the verified default base.
	c2, err := chains.Get(chains.IDLTC, chains.Config{})
	if err != nil {
		t.Fatalf("chains.Get(ltc-testnet, {}): %v", err)
	}
	if got := c2.(*chain).api.base; got != defaultAPIURL {
		t.Errorf("default api base = %q, want %q", got, defaultAPIURL)
	}

	// The factory must be registered under the ADR 0011 chain ID.
	found := false
	for _, id := range chains.IDStrings() {
		if id == string(chains.IDLTC) {
			found = true
		}
	}
	if !found {
		t.Errorf("ltc-testnet not in registered chain IDs: %v", chains.IDStrings())
	}
}
