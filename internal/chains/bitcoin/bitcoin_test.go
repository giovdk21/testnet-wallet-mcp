package bitcoin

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
// the secp256k1 generator point, which ties into the BIP-173 vector below.
const (
	testPrivKey1 = "0000000000000000000000000000000000000000000000000000000000000001"
	testPrivKey2 = "0000000000000000000000000000000000000000000000000000000000000002"
)

// requestLog records the requests a fake mempool server received.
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
		Chain:         c.id,
		Address:       address,
		PrivateKeyHex: privHex,
		CreatedAt:     time.Now(),
	}
}

// echoTxidHandler fakes POST /tx: it records the raw request body and
// answers with the correct txid computed from it (plain text, like
// mempool.space).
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
	for _, tc := range []struct {
		network Network
		wantID  chains.ID
	}{
		{Testnet3, chains.IDTBTC},
		{Testnet4, chains.IDTBTC4},
	} {
		c := New(tc.network, "")
		w, err := c.NewWallet("savings")
		if err != nil {
			t.Fatalf("NewWallet: %v", err)
		}
		if w.ID != "" {
			t.Errorf("Wallet.ID = %q, want empty (the store assigns it)", w.ID)
		}
		if w.Chain != tc.wantID {
			t.Errorf("Wallet.Chain = %q, want %q", w.Chain, tc.wantID)
		}
		if w.Label != "savings" {
			t.Errorf("Wallet.Label = %q, want %q", w.Label, "savings")
		}
		if !strings.HasPrefix(w.Address, "tb1") {
			t.Errorf("address %q does not start with tb1", w.Address)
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
		if c.Decimals() != 8 {
			t.Errorf("Decimals = %d, want 8", c.Decimals())
		}
		if c.ID() != tc.wantID {
			t.Errorf("ID = %q, want %q", c.ID(), tc.wantID)
		}
		if c.DisplayName() == "" {
			t.Errorf("DisplayName is empty")
		}
		w2, err := c.NewWallet("")
		if err != nil {
			t.Fatalf("NewWallet (second): %v", err)
		}
		if w2.Address == w.Address || w2.PrivateKeyHex == w.PrivateKeyHex {
			t.Errorf("two NewWallet calls returned identical wallets")
		}
	}
}

// TestAddressDerivationBIP173 reproduces the "Examples" section of BIP-173:
// https://raw.githubusercontent.com/bitcoin/bips/master/bip-0173.mediawiki
//
// All BIP-173 examples use public key
// 0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798 (the
// secp256k1 generator point, i.e. private key 1):
//
//	Mainnet P2WPKH: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
//	Testnet P2WPKH: tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx
//
// Both encode the witness program 751e76e8199196d454941c45d1b3a323f1433bd6
// (hash160 of the compressed pubkey); only the HRP and checksum differ.
func TestAddressDerivationBIP173(t *testing.T) {
	const (
		wantPubKey  = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
		wantProgram = "751e76e8199196d454941c45d1b3a323f1433bd6"
		wantMainnet = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
		wantTestnet = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
	)
	keyBytes := make([]byte, 32)
	keyBytes[31] = 1 // private key 1 -> generator point
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	pubKey := priv.PubKey().SerializeCompressed()
	if got := encoding.HexEncode(pubKey); got != wantPubKey {
		t.Fatalf("compressed pubkey = %s, want %s", got, wantPubKey)
	}
	program, _ := witnessProgram(priv)
	if got := encoding.HexEncode(program[:]); got != wantProgram {
		t.Fatalf("witness program = %s, want %s", got, wantProgram)
	}
	mainnet, err := encoding.EncodeSegWitAddress("bc", 0, program[:])
	if err != nil {
		t.Fatalf("encode mainnet address: %v", err)
	}
	if mainnet != wantMainnet {
		t.Errorf("mainnet address = %s, want %s", mainnet, wantMainnet)
	}
	testnet, err := encoding.EncodeSegWitAddress(hrp, 0, program[:])
	if err != nil {
		t.Fatalf("encode testnet address: %v", err)
	}
	if testnet != wantTestnet {
		t.Errorf("testnet address = %s, want %s", testnet, wantTestnet)
	}
	// The data part (everything between the "hrp1" prefix and the 6
	// checksum characters) must be identical for both HRPs.
	dataPart := func(addr string) string { return addr[3 : len(addr)-6] }
	if dataPart(testnet) != dataPart(mainnet) {
		t.Errorf("data parts differ: %q vs %q", dataPart(testnet), dataPart(mainnet))
	}
	// The full wallet pipeline (key -> pubkey -> hash160 -> bech32) must
	// reproduce the BIP's testnet example for private key 1.
	c := New(Testnet3, "").(*chain)
	if w := testWallet(t, c, testPrivKey1); w.Address != wantTestnet {
		t.Errorf("pipeline address = %s, want %s", w.Address, wantTestnet)
	}
}

func TestValidateAddress(t *testing.T) {
	c := New(Testnet3, "")
	prog32 := make([]byte, 32)
	v1Addr, err := encoding.EncodeSegWitAddress(hrp, 1, prog32)
	if err != nil {
		t.Fatalf("encode v1 address: %v", err)
	}
	p2wshAddr, err := encoding.EncodeSegWitAddress(hrp, 0, prog32)
	if err != nil {
		t.Fatalf("encode p2wsh address: %v", err)
	}
	valid := testWallet(t, c.(*chain), testPrivKey1).Address
	cases := []struct {
		address string
		wantErr bool
	}{
		{valid, false},
		{"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", false}, // BIP-173 testnet example
		{"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", true},  // mainnet HRP
		{"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", true},  // mainnet checksum under tb HRP
		{v1Addr, true},    // witness v1 (bech32m)
		{p2wshAddr, true}, // v0 but 32-byte program (P2WSH)
		{"", true},
		{"not-an-address", true},
	}
	for _, tc := range cases {
		err := c.ValidateAddress(tc.address)
		if tc.wantErr && err == nil {
			t.Errorf("ValidateAddress(%q): expected error, got nil", tc.address)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("ValidateAddress(%q): unexpected error %v", tc.address, err)
		}
	}
}

func TestBalance(t *testing.T) {
	var log requestLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"address":"tb1qtest","chain_stats":{"funded_txo_count":3,"funded_txo_sum":150000,"spent_txo_count":1,"spent_txo_sum":100000,"tx_count":4},"mempool_stats":{"funded_txo_count":1,"funded_txo_sum":7000,"spent_txo_count":0,"spent_txo_sum":0,"tx_count":1}}`)
	}))
	defer srv.Close()

	c := New(Testnet3, srv.URL)
	addr := testWallet(t, c.(*chain), testPrivKey1).Address
	got, err := c.Balance(context.Background(), addr)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	// Confirmed only: 150000 - 100000; the 7000 mempool funds are ignored.
	if got != "50000" {
		t.Errorf("Balance = %q, want %q", got, "50000")
	}
	if !log.contains("GET /testnet/api/address/" + addr) {
		t.Errorf("missing request GET /testnet/api/address/%s; got %v", addr, log.reqs)
	}
	// A mainnet address must be rejected before any HTTP call happens.
	before := log.count()
	if _, err := c.Balance(context.Background(), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"); err == nil {
		t.Errorf("Balance with mainnet address: expected error, got nil")
	}
	if log.count() != before {
		t.Errorf("Balance with invalid address hit the network")
	}
}

func TestBalanceTestnet4Path(t *testing.T) {
	var log requestLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"chain_stats":{"funded_txo_sum":1000,"spent_txo_sum":250}}`)
	}))
	defer srv.Close()

	c := New(Testnet4, srv.URL)
	addr := testWallet(t, c.(*chain), testPrivKey1).Address
	got, err := c.Balance(context.Background(), addr)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if got != "750" {
		t.Errorf("Balance = %q, want %q", got, "750")
	}
	if !log.contains("GET /testnet4/api/address/" + addr) {
		t.Errorf("testnet4 must use /testnet4/api; got %v", log.reqs)
	}
}

func TestListTransactions(t *testing.T) {
	base := New(Testnet3, "").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	other := testWallet(t, base, testPrivKey2).Address
	addr := wallet.Address

	txidA := strings.Repeat("a1", 32) // confirmed incoming (newest)
	txidB := strings.Repeat("b2", 32) // pending outgoing
	prevA := strings.Repeat("c3", 32)
	prevB := strings.Repeat("d4", 32)

	var log requestLog
	mux := http.NewServeMux()
	mux.HandleFunc("/testnet/api/address/"+addr+"/txs", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[
			{
				"txid": %q,
				"status": {"confirmed": true, "block_height": 800000, "block_hash": "00", "block_time": 1700000000},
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
	mux.HandleFunc("/testnet/api/blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, "800100")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(Testnet3, srv.URL)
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
	if in.Confirmations != 101 { // 800100 - 800000 + 1
		t.Errorf("txs[0].Confirmations = %d, want 101", in.Confirmations)
	}
	if !in.Time.Equal(time.Unix(1700000000, 0).UTC()) {
		t.Errorf("txs[0].Time = %v, want %v", in.Time, time.Unix(1700000000, 0).UTC())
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
		"GET /testnet/api/address/" + addr + "/txs",
		"GET /testnet/api/blocks/tip/height",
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

func TestSend(t *testing.T) {
	base := New(Testnet3, "").(*chain)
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
	mux.HandleFunc("/testnet/api/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"txid":%q,"vout":0,"status":{"confirmed":true,"block_height":800000,"block_time":1700000000},"value":100000}]`, utxoTxid)
	})
	mux.HandleFunc("/testnet/api/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"fastestFee":10,"halfHourFee":5,"hourFee":3,"economyFee":2,"minimumFee":1}`)
	})
	mux.HandleFunc("/testnet/api/tx", echoTxidHandler(&log, &broadcastBody, &broadcastContentType))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(Testnet3, srv.URL)
	txid, err := c.Send(context.Background(), wallet, destWallet.Address, "50000")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(txid) != 64 {
		t.Errorf("txid = %q, want 64 hex chars", txid)
	}

	for _, want := range []string{
		"GET /testnet/api/address/" + wallet.Address + "/utxo",
		"GET /testnet/api/v1/fees/recommended",
		"POST /testnet/api/tx",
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
		t.Errorf("payment output = %d sat, want 50000", pt.outputs[0].value)
	}
	if !bytes.Equal(pt.outputs[0].script, p2wpkhScript(destProgram)) {
		t.Errorf("payment script = %s, want P2WPKH of the destination", encoding.HexEncode(pt.outputs[0].script))
	}
	// Change: 100000 - 50000 - fee(1 in, 2 out, 5 sat/vB = 703) = 49297.
	if pt.outputs[1].value != 49297 {
		t.Errorf("change output = %d sat, want 49297", pt.outputs[1].value)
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

func TestSendInsufficientFunds(t *testing.T) {
	base := New(Testnet3, "").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	newServer := func(utxoJSON string) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/testnet/api/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, utxoJSON)
		})
		mux.HandleFunc("/testnet/api/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"halfHourFee":5}`)
		})
		return httptest.NewServer(mux)
	}

	t.Run("balance too low", func(t *testing.T) {
		srv := newServer(`[{"txid":"` + strings.Repeat("ab", 32) + `","vout":0,"status":{"confirmed":true},"value":1000}]`)
		defer srv.Close()
		c := New(Testnet3, srv.URL)
		_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
		if err == nil || !strings.Contains(err.Error(), "insufficient") {
			t.Errorf("expected insufficient funds error, got %v", err)
		}
	})
	t.Run("unconfirmed utxos are not spendable", func(t *testing.T) {
		srv := newServer(`[{"txid":"` + strings.Repeat("ab", 32) + `","vout":0,"status":{"confirmed":false},"value":100000}]`)
		defer srv.Close()
		c := New(Testnet3, srv.URL)
		_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
		if err == nil || !strings.Contains(err.Error(), "insufficient") {
			t.Errorf("expected insufficient funds error, got %v", err)
		}
	})
}

func TestSendDustChangeFoldedIntoFee(t *testing.T) {
	base := New(Testnet3, "").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	// UTXO 50700, amount 50000, 5 sat/vB: after the no-change fee (548) the
	// remainder is 152 sat — below dust — so no change output is created
	// and the remainder goes to the fee (total fee 700).
	var log requestLog
	var broadcastBody []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/testnet/api/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"txid":%q,"vout":0,"status":{"confirmed":true},"value":50700}]`, strings.Repeat("ab", 32))
	})
	mux.HandleFunc("/testnet/api/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"halfHourFee":5}`)
	})
	mux.HandleFunc("/testnet/api/tx", echoTxidHandler(&log, &broadcastBody, nil))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(Testnet3, srv.URL)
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
		t.Errorf("output = %d sat, want 50000", pt.outputs[0].value)
	}
	if fee := 50700 - pt.outputs[0].value; fee != 700 {
		t.Errorf("implicit fee = %d, want 700", fee)
	}
}

func TestSendInputValidation(t *testing.T) {
	base := New(Testnet3, "").(*chain)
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
	c := New(Testnet3, srv.URL)
	ctx := context.Background()

	cases := []struct {
		name   string
		w      *chains.Wallet
		to     string
		amount string
	}{
		{"mainnet destination", wallet, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "50000"},
		{"garbage destination", wallet, "not-an-address", "50000"},
		{"zero amount", wallet, dest.Address, "0"},
		{"negative amount", wallet, dest.Address, "-5"},
		{"non-numeric amount", wallet, dest.Address, "abc"},
		{"key/address mismatch", &chains.Wallet{Chain: chains.IDTBTC, Address: dest.Address, PrivateKeyHex: testPrivKey1}, dest.Address, "50000"},
		{"bad key hex", &chains.Wallet{Chain: chains.IDTBTC, Address: wallet.Address, PrivateKeyHex: "zz"}, dest.Address, "50000"},
		{"short key", &chains.Wallet{Chain: chains.IDTBTC, Address: wallet.Address, PrivateKeyHex: "abcd"}, dest.Address, "50000"},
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
	base := New(Testnet3, "").(*chain)
	wallet := testWallet(t, base, testPrivKey1)
	dest := testWallet(t, base, testPrivKey2)

	var log requestLog
	mux := http.NewServeMux()
	mux.HandleFunc("/testnet/api/address/"+wallet.Address+"/utxo", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[{"txid":%q,"vout":0,"status":{"confirmed":true},"value":100000}]`, strings.Repeat("ab", 32))
	})
	mux.HandleFunc("/testnet/api/v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"halfHourFee":5}`)
	})
	mux.HandleFunc("/testnet/api/tx", func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		fmt.Fprint(w, strings.Repeat("0", 64)) // wrong txid on purpose
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(Testnet3, srv.URL)
	_, err := c.Send(context.Background(), wallet, dest.Address, "50000")
	if err == nil || !strings.Contains(err.Error(), "txid") {
		t.Errorf("expected txid mismatch error, got %v", err)
	}
}

func TestRegistry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	for _, tc := range []struct {
		id           chains.ID
		wantAPIBase  string
		wantExplorer string
	}{
		{chains.IDTBTC, srv.URL + "/testnet/api", srv.URL + "/testnet/tx/"},
		{chains.IDTBTC4, srv.URL + "/testnet4/api", srv.URL + "/testnet4/tx/"},
		{chains.IDBTCSIGNET, srv.URL + "/signet/api", srv.URL + "/signet/tx/"},
	} {
		c, err := chains.Get(tc.id, chains.Config{MempoolBaseURL: srv.URL})
		if err != nil {
			t.Fatalf("chains.Get(%s): %v", tc.id, err)
		}
		bc, ok := c.(*chain)
		if !ok {
			t.Fatalf("chains.Get(%s) returned %T, want *chain", tc.id, c)
		}
		if bc.apiBase != tc.wantAPIBase {
			t.Errorf("Get(%s).apiBase = %q, want %q", tc.id, bc.apiBase, tc.wantAPIBase)
		}
		if got := c.ExplorerTxURL("deadbeef"); got != tc.wantExplorer+"deadbeef" {
			t.Errorf("Get(%s).ExplorerTxURL = %q, want %q", tc.id, got, tc.wantExplorer+"deadbeef")
		}
	}

	// Empty config must fall back to the mempool.space defaults (ADR 0006).
	c3, err := chains.Get(chains.IDTBTC, chains.Config{})
	if err != nil {
		t.Fatalf("chains.Get(tbtc, {}): %v", err)
	}
	if got := c3.(*chain).apiBase; got != "https://mempool.space/testnet/api" {
		t.Errorf("default testnet3 apiBase = %q", got)
	}
	if got := c3.ExplorerTxURL("abc"); got != "https://mempool.space/testnet/tx/abc" {
		t.Errorf("default testnet3 explorer URL = %q", got)
	}
	c4, err := chains.Get(chains.IDTBTC4, chains.Config{})
	if err != nil {
		t.Fatalf("chains.Get(tbtc4, {}): %v", err)
	}
	if got := c4.(*chain).apiBase; got != "https://mempool.space/testnet4/api" {
		t.Errorf("default testnet4 apiBase = %q", got)
	}
	if got := c4.ExplorerTxURL("abc"); got != "https://mempool.space/testnet4/tx/abc" {
		t.Errorf("default testnet4 explorer URL = %q", got)
	}
}

// TestSignetMetadata checks the signet chain's static metadata (ADR 0010):
// registry ID, display name, ADR 0007 chain info, and that addresses derive
// with the shared testnet HRP "tb".
func TestSignetMetadata(t *testing.T) {
	c := New(Signet, "")
	if c.ID() != chains.IDBTCSIGNET {
		t.Errorf("ID() = %q, want %q", c.ID(), chains.IDBTCSIGNET)
	}
	if c.DisplayName() != "Bitcoin Signet" {
		t.Errorf("DisplayName() = %q", c.DisplayName())
	}
	want := chains.ChainInfo{Blockchain: "Bitcoin", Network: "signet", Currency: "SBTC", CurrencyName: "Signet BTC"}
	if got := c.Info(); got != want {
		t.Errorf("Info() = %+v, want %+v", got, want)
	}
	if c.Decimals() != 8 {
		t.Errorf("Decimals() = %d, want 8", c.Decimals())
	}
	if got := c.ExplorerTxURL("abc"); got != "https://mempool.space/signet/tx/abc" {
		t.Errorf("ExplorerTxURL = %q", got)
	}

	// Address derivation is shared with testnet3/4: same key, same tb1… address.
	w, err := c.NewWallet("signet")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	if !strings.HasPrefix(w.Address, "tb1") {
		t.Errorf("signet address %q does not start with tb1", w.Address)
	}
	if w.Chain != chains.IDBTCSIGNET {
		t.Errorf("wallet Chain = %q, want %q", w.Chain, chains.IDBTCSIGNET)
	}
	if err := c.ValidateAddress(w.Address); err != nil {
		t.Errorf("ValidateAddress(%q): %v", w.Address, err)
	}
}

// TestBalanceSignetPath checks that signet uses the /signet/api path
// (ADR 0010), mirroring TestBalanceTestnet4Path.
func TestBalanceSignetPath(t *testing.T) {
	var log requestLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"chain_stats":{"funded_txo_sum":1000,"spent_txo_sum":250}}`)
	}))
	defer srv.Close()

	c := New(Signet, srv.URL)
	addr := testWallet(t, c.(*chain), testPrivKey1).Address
	got, err := c.Balance(context.Background(), addr)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if got != "750" {
		t.Errorf("Balance = %q, want %q", got, "750")
	}
	if !log.contains("GET /signet/api/address/" + addr) {
		t.Errorf("signet must use /signet/api; got %v", log.reqs)
	}
}
