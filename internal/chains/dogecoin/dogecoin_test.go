package dogecoin

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// All tests in this file run fully offline against net/http/httptest fakes
// of the Esplora/electrs-style API. No test ever hits a real endpoint.

// testWallet returns the wallet for the privkey-1 derivation vector
// (address nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2, see address_test.go).
func testWallet() *chains.Wallet {
	return &chains.Wallet{
		ID:            "doge-testnet-1",
		Chain:         chains.IDDOGE,
		Address:       "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2",
		PrivateKeyHex: "0000000000000000000000000000000000000000000000000000000000000001",
		CreatedAt:     time.Unix(1700000000, 0).UTC(),
	}
}

// testDestAddress is the privkey-2 testnet vector, used as a send
// destination.
const testDestAddress = "nUoWxHhgWqZjMQtMdzDm5Hv34zkbacZa64"

// countingHandler wraps a handler and counts requests.
type countingHandler struct {
	h     http.Handler
	count *int64
}

func (c *countingHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt64(c.count, 1)
	c.h.ServeHTTP(w, r)
}

// genesisMux returns a ServeMux with the lazy testnet-check route
// (GET /block/<testnet genesis hash>) registered, so chains built against
// the fake server pass checkNetwork.
func genesisMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /block/{hash}", func(w http.ResponseWriter, r *http.Request) {
		hash := r.PathValue("hash")
		if !strings.EqualFold(hash, testnetGenesisHash) {
			http.Error(w, "Block not found", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":%q,"height":0}`, testnetGenesisHash)
	})
	return mux
}

// newFakeChain builds a chain against an httptest server running handler.
func newFakeChain(t *testing.T, handler http.Handler) chains.Chain {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return New(srv.URL)
}

// TestBalance checks the confirmed-balance mapping and its error paths.
func TestBalance(t *testing.T) {
	mux := genesisMux()
	mux.HandleFunc("GET /address/{addr}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"chain_stats":{"funded_txo_sum":100000000,"spent_txo_sum":25000000,"tx_count":3},"mempool_stats":{"funded_txo_sum":999,"spent_txo_sum":0}}`)
	})
	c := newFakeChain(t, mux)

	got, err := c.Balance(context.Background(), testWallet().Address)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if got != "75000000" {
		t.Errorf("Balance = %s, want 75000000 (mempool stats ignored)", got)
	}

	// Invalid address: refused before any HTTP call.
	var calls int64
	c2 := newFakeChain(t, &countingHandler{h: mux, count: &calls})
	if _, err := c2.Balance(context.Background(), "not-an-address"); err == nil {
		t.Error("Balance accepted an invalid address")
	}
	if calls != 0 {
		t.Errorf("invalid address triggered %d HTTP calls, want 0", calls)
	}
}

// TestBalanceAPIError checks that API failures surface as errors.
func TestBalanceAPIError(t *testing.T) {
	mux := genesisMux()
	mux.HandleFunc("GET /address/{addr}", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	c := newFakeChain(t, mux)
	if _, err := c.Balance(context.Background(), testWallet().Address); err == nil {
		t.Error("Balance succeeded against a failing endpoint")
	}
}

// TestNetworkCheckEnforcement checks the ADR-0002 testnet-only enforcement:
// an endpoint that does not serve the testnet genesis block is refused, a
// clearly-mainnet configured URL is refused without any HTTP call, and the
// check result is cached.
func TestNetworkCheckEnforcement(t *testing.T) {
	// 1. Endpoint without the testnet genesis block (e.g. a mainnet or
	// wrong-chain electrs): every operation is refused with a loud error.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /block/{hash}", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Block not found", http.StatusBadRequest)
	})
	mux.HandleFunc("GET /address/{addr}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"chain_stats":{"funded_txo_sum":1,"spent_txo_sum":0}}`)
	})
	c := newFakeChain(t, mux)
	if _, err := c.Balance(context.Background(), testWallet().Address); err == nil {
		t.Error("Balance succeeded against an endpoint without the testnet genesis block")
	} else if !strings.Contains(err.Error(), "genesis") {
		t.Errorf("network-check error should mention the genesis marker: %v", err)
	}

	// 2. Clearly-mainnet configured URL: refused with no HTTP traffic.
	// The URL carries the QED MAINNET electrs host as userinfo so it
	// still dials the local fake server — the test stays offline even if
	// the refusal logic regresses.
	var calls int64
	srv := httptest.NewServer(&countingHandler{h: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{}`)
	}), count: &calls})
	t.Cleanup(srv.Close)
	mainnetURL := "http://doge-electrs-demo.qed.me@" + strings.TrimPrefix(srv.URL, "http://")
	mainnetChain := New(mainnetURL)
	if _, err := mainnetChain.Balance(context.Background(), testWallet().Address); err == nil {
		t.Error("Balance succeeded with a mainnet-configured URL")
	} else if !strings.Contains(err.Error(), "testnet-only") {
		t.Errorf("mainnet-URL error should name the testnet-only scope: %v", err)
	}
	if calls != 0 {
		t.Errorf("mainnet-configured chain made %d HTTP calls, want 0", calls)
	}

	// 3. The check is cached: repeated operations hit the genesis route
	// only once.
	var genesisCalls int64
	mux3 := http.NewServeMux()
	mux3.HandleFunc("GET /block/{hash}", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&genesisCalls, 1)
		fmt.Fprintf(w, `{"id":%q,"height":0}`, testnetGenesisHash)
	})
	mux3.HandleFunc("GET /address/{addr}", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"chain_stats":{"funded_txo_sum":5,"spent_txo_sum":0}}`)
	})
	c3 := newFakeChain(t, mux3)
	for i := 0; i < 3; i++ {
		if _, err := c3.Balance(context.Background(), testWallet().Address); err != nil {
			t.Fatalf("Balance %d: %v", i, err)
		}
	}
	if genesisCalls != 1 {
		t.Errorf("genesis check ran %d times over 3 operations, want 1 (cached)", genesisCalls)
	}
}

// TestListTransactions checks the history mapping: incoming, outgoing,
// pending, unrelated filtering, confirmations against the tip, and limit
// capping.
func TestListTransactions(t *testing.T) {
	const tip = 100
	ourAddr := testWallet().Address
	mux := genesisMux()
	mux.HandleFunc("GET /blocks/tip/height", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%d", tip)
	})
	mux.HandleFunc("GET /address/{addr}/txs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[
		  {
		    "txid": "aa00000000000000000000000000000000000000000000000000000000000001",
		    "status": {"confirmed": true, "block_height": 90, "block_time": 1700000100},
		    "vin": [{"prevout": {"scriptpubkey_address": "nFromAddress000000000000000000001", "value": 60000000}}],
		    "vout": [
		      {"scriptpubkey_address": %q, "value": 55000000},
		      {"scriptpubkey_address": "nOtherAddress00000000000000000002", "value": 4000000}
		    ]
		  },
		  {
		    "txid": "bb00000000000000000000000000000000000000000000000000000000000002",
		    "status": {"confirmed": true, "block_height": 95, "block_time": 1700000200},
		    "vin": [{"prevout": {"scriptpubkey_address": %q, "value": 100000000}}],
		    "vout": [
		      {"scriptpubkey_address": "nOtherAddress00000000000000000002", "value": 60000000},
		      {"scriptpubkey_address": %q, "value": 39000000}
		    ]
		  },
		  {
		    "txid": "cc00000000000000000000000000000000000000000000000000000000000003",
		    "status": {"confirmed": false},
		    "vin": [{"prevout": {"scriptpubkey_address": "nFromAddress000000000000000000001", "value": 7000000}}],
		    "vout": [{"scriptpubkey_address": %q, "value": 7000000}]
		  },
		  {
		    "txid": "dd00000000000000000000000000000000000000000000000000000000000004",
		    "status": {"confirmed": true, "block_height": 99, "block_time": 1700000300},
		    "vin": [{"prevout": {"scriptpubkey_address": "nSomeone00000000000000000000003", "value": 1000}}],
		    "vout": [{"scriptpubkey_address": "nSomeone00000000000000000000004", "value": 900}]
		  }
		]`, ourAddr, ourAddr, ourAddr, ourAddr)
	})
	c := newFakeChain(t, mux)

	txs, err := c.ListTransactions(context.Background(), ourAddr, 10)
	if err != nil {
		t.Fatalf("ListTransactions: %v", err)
	}
	// The unrelated transaction (dd…) is filtered out.
	if len(txs) != 3 {
		t.Fatalf("got %d transactions, want 3 (unrelated filtered)", len(txs))
	}

	in := txs[0]
	if in.Hash != "aa00000000000000000000000000000000000000000000000000000000000001" {
		t.Errorf("incoming hash = %s", in.Hash)
	}
	if !in.Incoming || in.From != "nFromAddress000000000000000000001" || in.To != ourAddr {
		t.Errorf("incoming mapping wrong: %+v", in)
	}
	if in.AmountBase != "55000000" || in.FeeBase != "0" {
		t.Errorf("incoming amounts wrong: amount %s fee %s", in.AmountBase, in.FeeBase)
	}
	if in.Status != "confirmed" || in.Confirmations != tip-90+1 {
		t.Errorf("incoming status wrong: %q confs %d", in.Status, in.Confirmations)
	}
	if in.Time != time.Unix(1700000100, 0).UTC() {
		t.Errorf("incoming time = %v", in.Time)
	}

	out := txs[1]
	if out.Incoming || out.From != ourAddr || out.To != "nOtherAddress00000000000000000002" {
		t.Errorf("outgoing mapping wrong: %+v", out)
	}
	// Amount is what left our control (the output not paying us back);
	// the fee is inputs − outputs.
	if out.AmountBase != "60000000" || out.FeeBase != "1000000" {
		t.Errorf("outgoing amounts wrong: amount %s fee %s", out.AmountBase, out.FeeBase)
	}
	if out.Confirmations != tip-95+1 {
		t.Errorf("outgoing confirmations = %d, want %d", out.Confirmations, tip-95+1)
	}

	pend := txs[2]
	if pend.Status != "pending" || pend.Confirmations != 0 || !pend.Time.IsZero() {
		t.Errorf("pending mapping wrong: %+v", pend)
	}
	if !pend.Incoming || pend.AmountBase != "7000000" {
		t.Errorf("pending amounts wrong: %+v", pend)
	}

	// Limit capping.
	limited, err := c.ListTransactions(context.Background(), ourAddr, 2)
	if err != nil {
		t.Fatalf("ListTransactions limit=2: %v", err)
	}
	if len(limited) != 2 {
		t.Errorf("limit=2 returned %d transactions", len(limited))
	}
}

// TestListTransactionsAPIError checks error propagation.
func TestListTransactionsAPIError(t *testing.T) {
	mux := genesisMux()
	mux.HandleFunc("GET /address/{addr}/txs", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	})
	c := newFakeChain(t, mux)
	if _, err := c.ListTransactions(context.Background(), testWallet().Address, 10); err == nil {
		t.Error("ListTransactions succeeded against a failing endpoint")
	}
}

// TestSendEndToEnd runs the full build→sign→broadcast flow against a fake
// API and verifies the broadcast payload byte by byte: legacy serialization
// (no segwit marker/flag/witness), correct prevout, outputs, change, fee,
// and a scriptSig whose signature verifies against the legacy sighash.
func TestSendEndToEnd(t *testing.T) {
	wallet := testWallet()
	priv := secp256k1.PrivKeyFromBytes([]byte{1})
	pubKey := priv.PubKey().SerializeCompressed()
	ourHash := encoding.Hash160(pubKey)
	destHash, err := decodeAddress(testDestAddress)
	if err != nil {
		t.Fatalf("decode dest: %v", err)
	}

	const utxoTxid = "ab00000000000000000000000000000000000000000000000000000000000001"
	const unconfirmedTxid = "cd00000000000000000000000000000000000000000000000000000000000002"

	var broadcastHex string
	mux := genesisMux()
	mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("addr") != wallet.Address {
			http.Error(w, "unknown address", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `[
		  {"txid":%q,"vout":1,"value":100000000,"status":{"confirmed":true,"block_height":50,"block_time":1700000000}},
		  {"txid":%q,"vout":0,"value":9000000,"status":{"confirmed":false}}
		]`, utxoTxid, unconfirmedTxid)
	})
	mux.HandleFunc("POST /tx", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		broadcastHex = strings.TrimSpace(string(body))
		raw, err := encoding.HexDecode(broadcastHex)
		if err != nil {
			http.Error(w, "bad hex", http.StatusBadRequest)
			return
		}
		// Answer with the txid of the received transaction, like a real
		// electrs/esplora endpoint does.
		fmt.Fprint(w, txidFromRaw(raw))
	})
	c := newFakeChain(t, mux)

	txid, err := c.Send(context.Background(), wallet, testDestAddress, "50000000")
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if broadcastHex == "" {
		t.Fatal("no transaction was broadcast")
	}
	raw, err := encoding.HexDecode(broadcastHex)
	if err != nil {
		t.Fatalf("broadcast body is not hex: %v", err)
	}
	if want := txidFromRaw(raw); txid != want {
		t.Errorf("Send returned txid %s, broadcast transaction hashes to %s", txid, want)
	}

	// Parse and verify the broadcast transaction.
	tx, err := parseTransaction(raw)
	if err != nil {
		t.Fatalf("parse broadcast tx: %v", err)
	}
	if len(raw) > 6 && raw[4] == 0x00 && raw[5] == 0x01 {
		t.Error("broadcast transaction carries a segwit marker/flag")
	}
	if tx.version != 1 || tx.locktime != 0 {
		t.Errorf("version/locktime = %d/%d, want 1/0", tx.version, tx.locktime)
	}
	// Only the confirmed UTXO is spent (the unconfirmed one is ignored).
	if len(tx.inputs) != 1 {
		t.Fatalf("got %d inputs, want 1 (confirmed UTXO only)", len(tx.inputs))
	}
	in := tx.inputs[0]
	if in.outpoint.index != 1 {
		t.Errorf("input vout = %d, want 1", in.outpoint.index)
	}
	wantPrevHash, _ := encoding.HexDecode(utxoTxid)
	for i := 0; i < 32; i++ {
		if in.outpoint.hash[i] != wantPrevHash[31-i] {
			t.Fatalf("input prevhash byte %d = %#02x, want %#02x (reversed display txid)", i, in.outpoint.hash[i], wantPrevHash[31-i])
		}
	}
	if in.sequence != 0xFFFFFFFF {
		t.Errorf("sequence = %#08x, want 0xffffffff", in.sequence)
	}

	// Outputs: payment to the destination, change back to ourselves.
	// Fee = estimateFee(1,2) = (10+148+68)*1000 = 226000 koinu.
	const wantFee = 226000
	if len(tx.outputs) != 2 {
		t.Fatalf("got %d outputs, want 2 (payment + change)", len(tx.outputs))
	}
	if tx.outputs[0].value != 50000000 {
		t.Errorf("payment output = %d, want 50000000", tx.outputs[0].value)
	}
	if string(tx.outputs[0].script) != string(p2pkhScript(destHash)) {
		t.Errorf("payment script = %x, want P2PKH of destination", tx.outputs[0].script)
	}
	wantChange := int64(100000000 - 50000000 - wantFee)
	if tx.outputs[1].value != wantChange {
		t.Errorf("change output = %d, want %d", tx.outputs[1].value, wantChange)
	}
	if string(tx.outputs[1].script) != string(p2pkhScript(ourHash)) {
		t.Errorf("change script = %x, want P2PKH of the wallet address", tx.outputs[1].script)
	}
	if fee := int64(100000000) - tx.outputs[0].value - tx.outputs[1].value; fee != wantFee {
		t.Errorf("actual fee = %d, want %d", fee, wantFee)
	}

	// Verify the input signature the way a node's CHECKSIG would.
	scriptSig := in.scriptSig
	if len(scriptSig) < 2 {
		t.Fatalf("scriptSig too short: %d bytes", len(scriptSig))
	}
	sigLen := int(scriptSig[0])
	sigWithType := scriptSig[1 : 1+sigLen]
	rest := scriptSig[1+sigLen:]
	if len(rest) != 34 || rest[0] != 33 {
		t.Fatalf("bad pubkey push in scriptSig: %x", rest)
	}
	if string(rest[1:]) != string(pubKey) {
		t.Error("scriptSig pubkey push differs from the wallet pubkey")
	}
	if sigWithType[len(sigWithType)-1] != byte(sighashAll) {
		t.Errorf("sighash type byte = %#02x, want 0x01", sigWithType[len(sigWithType)-1])
	}
	digest := legacySighash(tx, p2pkhScript(ourHash), 0, sighashAll)
	sig, err := ecdsa.ParseDERSignature(sigWithType[:len(sigWithType)-1])
	if err != nil {
		t.Fatalf("parse DER signature: %v", err)
	}
	pub, err := secp256k1.ParsePubKey(rest[1:])
	if err != nil {
		t.Fatalf("parse pubkey: %v", err)
	}
	if !sig.Verify(digest[:], pub) {
		t.Error("broadcast signature does not verify against the legacy sighash")
	}
}

// TestSendErrors covers the Send error matrix. Each case asserts an error
// and — where noted — that no HTTP call was made.
func TestSendErrors(t *testing.T) {
	wallet := testWallet()

	// Handler that serves a valid network check, one confirmed UTXO of
	// 100000000 koinu, and a broadcast endpoint; request counting lets
	// cases assert "refused before any HTTP call".
	newServer := func(t *testing.T, calls *int64, broadcastStatus int, broadcastBody string) chains.Chain {
		mux := genesisMux()
		mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `[{"txid":"ab00000000000000000000000000000000000000000000000000000000000001","vout":1,"value":100000000,"status":{"confirmed":true}}]`)
		})
		mux.HandleFunc("POST /tx", func(w http.ResponseWriter, r *http.Request) {
			if broadcastStatus != http.StatusOK {
				http.Error(w, "sendrawtransaction: rejected", broadcastStatus)
				return
			}
			if broadcastBody != "" {
				fmt.Fprint(w, broadcastBody)
				return
			}
			body, _ := io.ReadAll(r.Body)
			raw, err := encoding.HexDecode(strings.TrimSpace(string(body)))
			if err != nil {
				http.Error(w, "bad hex", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, txidFromRaw(raw))
		})
		return newFakeChain(t, &countingHandler{h: mux, count: calls})
	}

	cases := []struct {
		name       string
		wallet     *chains.Wallet
		to         string
		amount     string
		wantErr    string
		wantNoHTTP bool
	}{
		{
			name:       "mainnet destination",
			wallet:     wallet,
			to:         "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE",
			amount:     "50000000",
			wantErr:    "testnet-only",
			wantNoHTTP: true,
		},
		{
			name:       "malformed destination",
			wallet:     wallet,
			to:         "not-an-address",
			amount:     "50000000",
			wantErr:    "destination",
			wantNoHTTP: true,
		},
		{
			name:       "amount below dust",
			wallet:     wallet,
			to:         testDestAddress,
			amount:     "999999",
			wantErr:    "dust",
			wantNoHTTP: true,
		},
		{
			name:       "zero amount",
			wallet:     wallet,
			to:         testDestAddress,
			amount:     "0",
			wantErr:    "invalid amount",
			wantNoHTTP: true,
		},
		{
			name:       "non-numeric amount",
			wallet:     wallet,
			to:         testDestAddress,
			amount:     "1.5",
			wantErr:    "invalid amount",
			wantNoHTTP: true,
		},
		{
			name: "wallet address does not match key",
			wallet: &chains.Wallet{
				ID:            "doge-testnet-9",
				Chain:         chains.IDDOGE,
				Address:       testDestAddress, // someone else's address
				PrivateKeyHex: wallet.PrivateKeyHex,
			},
			to:         testDestAddress,
			amount:     "50000000",
			wantErr:    "does not match",
			wantNoHTTP: true,
		},
		{
			name: "bad private key hex",
			wallet: &chains.Wallet{
				ID:            "doge-testnet-8",
				Chain:         chains.IDDOGE,
				Address:       wallet.Address,
				PrivateKeyHex: "zz",
			},
			to:         testDestAddress,
			amount:     "50000000",
			wantErr:    "private key",
			wantNoHTTP: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls int64
			c := newServer(t, &calls, http.StatusOK, "")
			_, err := c.Send(context.Background(), tc.wallet, tc.to, tc.amount)
			if err == nil {
				t.Fatal("Send succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
			if tc.wantNoHTTP && calls != 0 {
				t.Errorf("refused send made %d HTTP calls, want 0", calls)
			}
		})
	}

	// Insufficient funds: UTXO smaller than amount + fee.
	t.Run("insufficient funds", func(t *testing.T) {
		mux := genesisMux()
		mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `[{"txid":"ab00000000000000000000000000000000000000000000000000000000000001","vout":1,"value":1000000,"status":{"confirmed":true}}]`)
		})
		c := newFakeChain(t, mux)
		_, err := c.Send(context.Background(), wallet, testDestAddress, "50000000")
		if err == nil || !strings.Contains(err.Error(), "insufficient funds") {
			t.Errorf("error = %v, want insufficient funds", err)
		}
	})

	// No confirmed UTXOs (only unconfirmed ones).
	t.Run("no confirmed utxos", func(t *testing.T) {
		mux := genesisMux()
		mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `[{"txid":"ab00000000000000000000000000000000000000000000000000000000000001","vout":1,"value":100000000,"status":{"confirmed":false}}]`)
		})
		c := newFakeChain(t, mux)
		_, err := c.Send(context.Background(), wallet, testDestAddress, "50000000")
		if err == nil || !strings.Contains(err.Error(), "no confirmed utxos") {
			t.Errorf("error = %v, want no confirmed utxos", err)
		}
	})

	// UTXO endpoint failure.
	t.Run("utxo endpoint error", func(t *testing.T) {
		mux := genesisMux()
		mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		})
		c := newFakeChain(t, mux)
		if _, err := c.Send(context.Background(), wallet, testDestAddress, "50000000"); err == nil {
			t.Error("Send succeeded against a failing UTXO endpoint")
		}
	})

	// Broadcast rejection.
	t.Run("broadcast rejected", func(t *testing.T) {
		var calls int64
		c := newServer(t, &calls, http.StatusBadRequest, "")
		_, err := c.Send(context.Background(), wallet, testDestAddress, "50000000")
		if err == nil || !strings.Contains(err.Error(), "broadcast") {
			t.Errorf("error = %v, want broadcast failure", err)
		}
	})

	// Broadcast answers with a txid that does not match the signed
	// transaction.
	t.Run("broadcast txid mismatch", func(t *testing.T) {
		var calls int64
		c := newServer(t, &calls, http.StatusOK, "ff00000000000000000000000000000000000000000000000000000000000099")
		_, err := c.Send(context.Background(), wallet, testDestAddress, "50000000")
		if err == nil || !strings.Contains(err.Error(), "hashes to") {
			t.Errorf("error = %v, want txid mismatch", err)
		}
	})

	// Network check failure refuses the send.
	t.Run("network check failure", func(t *testing.T) {
		mux := http.NewServeMux() // no genesis route
		mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `[]`)
		})
		c := newFakeChain(t, mux)
		_, err := c.Send(context.Background(), wallet, testDestAddress, "50000000")
		if err == nil || !strings.Contains(err.Error(), "genesis") {
			t.Errorf("error = %v, want network-check failure", err)
		}
	})
}

// TestSendChangeBelowDust checks that change below the dust threshold is
// folded into the fee instead of creating a dust output.
func TestSendChangeBelowDust(t *testing.T) {
	wallet := testWallet()
	// UTXO of exactly amount + fee(1 input, 1 output) + 500000 koinu:
	// the 500000 remainder is below the 1000000 dust threshold, so no
	// change output is created and the remainder goes to the fee.
	const utxoValue = 50000000 + 192000 + 500000
	var broadcastHex string
	mux := genesisMux()
	mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[{"txid":"ab00000000000000000000000000000000000000000000000000000000000001","vout":0,"value":%d,"status":{"confirmed":true}}]`, utxoValue)
	})
	mux.HandleFunc("POST /tx", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		broadcastHex = strings.TrimSpace(string(body))
		raw, _ := encoding.HexDecode(broadcastHex)
		fmt.Fprint(w, txidFromRaw(raw))
	})
	c := newFakeChain(t, mux)

	if _, err := c.Send(context.Background(), wallet, testDestAddress, "50000000"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	raw, err := encoding.HexDecode(broadcastHex)
	if err != nil {
		t.Fatalf("broadcast body is not hex: %v", err)
	}
	tx, err := parseTransaction(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(tx.outputs) != 1 {
		t.Fatalf("got %d outputs, want 1 (dust change folded into fee)", len(tx.outputs))
	}
	if fee := int64(utxoValue) - tx.outputs[0].value; fee != 192000+500000 {
		t.Errorf("fee = %d, want %d (remainder folded in)", fee, 192000+500000)
	}
}
