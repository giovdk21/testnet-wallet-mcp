package dogecoin

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// TestRealNetworkTransaction pins the Go legacy sighash against a REAL
// Dogecoin testnet transaction whose signatures the live network accepted:
// tx b2482c81a33aef4e86ef7de2ff38891e392929336cde01bf8d08ef758ca1dc2a
// (block 4,072,604), fetched live on 2026-12-30 via the SoChain v3 API (see
// testdata/real_tx.json for the exact source URLs). The expected digests
// were computed by an INDEPENDENT pure-Python from-spec implementation
// (tmp/orchestrate/research/verify_real_tx.py, written from the dogecoin
// Core source text, not from this Go code); all 7 of the transaction's real
// ECDSA signatures verify against those digests. This test asserts that (a)
// the Go implementation reproduces those digests exactly and (b) the
// transaction's real signatures verify against the Go-computed digests.
func TestRealNetworkTransaction(t *testing.T) {
	data, err := os.ReadFile("testdata/real_tx.json")
	if err != nil {
		t.Fatalf("read testdata/real_tx.json: %v", err)
	}
	var vec struct {
		Txid     string `json:"txid"`
		RawTxHex string `json:"raw_tx_hex"`
		Inputs   []struct {
			Index              int    `json:"index"`
			PrevTxid           string `json:"prev_txid"`
			PrevVout           uint32 `json:"prev_vout"`
			PrevAddress        string `json:"prev_address"`
			ScriptCodeHex      string `json:"script_code_hex"`
			ExpectedSighashHex string `json:"expected_sighash_all_hex"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal(data, &vec); err != nil {
		t.Fatalf("parse testdata/real_tx.json: %v", err)
	}
	raw, err := encoding.HexDecode(vec.RawTxHex)
	if err != nil {
		t.Fatalf("decode raw tx: %v", err)
	}
	tx, err := parseTransaction(raw)
	if err != nil {
		t.Fatalf("parse raw tx: %v", err)
	}
	// The real transaction is legacy format and its txid must match.
	if got := txidFromRaw(raw); !strings.EqualFold(got, vec.Txid) {
		t.Errorf("txid = %s, want %s", got, vec.Txid)
	}
	if len(tx.inputs) != len(vec.Inputs) {
		t.Fatalf("parsed %d inputs, vector file has %d", len(tx.inputs), len(vec.Inputs))
	}

	for _, in := range vec.Inputs {
		i := in.Index
		scriptCode, err := encoding.HexDecode(in.ScriptCodeHex)
		if err != nil {
			t.Fatalf("input %d: decode scriptCode: %v", i, err)
		}
		// (a) Go digest == independent from-spec digest (display order).
		digest := legacySighash(tx, scriptCode, i, sighashAll)
		var rev [32]byte
		for j := 0; j < 32; j++ {
			rev[j] = digest[31-j]
		}
		if got := encoding.HexEncode(rev[:]); got != in.ExpectedSighashHex {
			t.Errorf("input %d: Go sighash %s, independent reference %s", i, got, in.ExpectedSighashHex)
			continue
		}
		// The input must reference the prevout the vector file records.
		wantPrev, err := encoding.HexDecode(in.PrevTxid)
		if err != nil {
			t.Fatalf("input %d: decode prev txid: %v", i, err)
		}
		for j := 0; j < 32; j++ {
			if tx.inputs[i].outpoint.hash[j] != wantPrev[31-j] {
				t.Fatalf("input %d: prevhash byte %d mismatch", i, j)
			}
		}
		if tx.inputs[i].outpoint.index != in.PrevVout {
			t.Errorf("input %d: vout = %d, want %d", i, tx.inputs[i].outpoint.index, in.PrevVout)
		}

		// (b) The transaction's REAL signature verifies against the
		// Go-computed digest, the way a node's CHECKSIG would.
		scriptSig := tx.inputs[i].scriptSig
		if len(scriptSig) < 2 {
			t.Fatalf("input %d: scriptSig too short", i)
		}
		sigLen := int(scriptSig[0])
		if 1+sigLen+1 > len(scriptSig) {
			t.Fatalf("input %d: bad signature push", i)
		}
		sigWithType := scriptSig[1 : 1+sigLen]
		rest := scriptSig[1+sigLen:]
		if len(rest) != 34 || rest[0] != 33 {
			t.Fatalf("input %d: bad pubkey push", i)
		}
		if sigWithType[len(sigWithType)-1] != byte(sighashAll) {
			t.Errorf("input %d: real signature hash type = %#02x, want SIGHASH_ALL", i, sigWithType[len(sigWithType)-1])
		}
		sig, err := ecdsa.ParseDERSignature(sigWithType[:len(sigWithType)-1])
		if err != nil {
			t.Fatalf("input %d: parse real DER signature: %v", i, err)
		}
		pub, err := secp256k1.ParsePubKey(rest[1:])
		if err != nil {
			t.Fatalf("input %d: parse real pubkey: %v", i, err)
		}
		if !sig.Verify(digest[:], pub) {
			t.Errorf("input %d: REAL network signature does not verify against the Go-computed legacy sighash", i)
		}
		// Negative control: a wrong scriptCode must not verify.
		badDigest := legacySighash(tx, make([]byte, 25), i, sighashAll)
		if sig.Verify(badDigest[:], pub) {
			t.Errorf("input %d: signature verifies against a wrong-scriptCode digest (negative control failed)", i)
		}
	}
}
