package dogecoin

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// TestLegacySighashVectors pins the legacy (pre-segwit) sighash
// implementation against the published Bitcoin Core test vectors:
// bitcoin/bitcoin src/test/data/sighash.json (copied verbatim to
// testdata/sighash.json), exercised by bitcoin/bitcoin
// src/test/sighash_tests.cpp (sighash_from_data) via
// SignatureHash(scriptCode, tx, nIn, nHashType, 0, SigVersion::BASE).
// Dogecoin's algorithm is identical (dogecoin/dogecoin src/script/
// interpreter.cpp) because Dogecoin never adopted segwit.
//
// Each vector is [raw_tx_hex, scriptCode_hex, input_index, hashType,
// expected_sighash_hex]. The expected hash is uint256::GetHex() output,
// i.e. the REVERSED (display-order) hex of the digest, so the comparison
// reverses our computed digest. hashType is a signed 32-bit value.
func TestLegacySighashVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/sighash.json")
	if err != nil {
		t.Fatalf("read testdata/sighash.json: %v", err)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		t.Fatalf("parse testdata/sighash.json: %v", err)
	}
	run := 0
	for i, raw := range entries {
		var fields []json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if len(fields) == 1 {
			continue // comment line, like the C++ test skips
		}
		if len(fields) != 5 {
			t.Fatalf("entry %d: want 5 fields, got %d", i, len(fields))
		}
		var rawTxHex, scriptHex, expectedHex string
		var nIn int
		var hashType int64
		if err := json.Unmarshal(fields[0], &rawTxHex); err != nil {
			t.Fatalf("entry %d raw_tx: %v", i, err)
		}
		if err := json.Unmarshal(fields[1], &scriptHex); err != nil {
			t.Fatalf("entry %d script: %v", i, err)
		}
		if err := json.Unmarshal(fields[2], &nIn); err != nil {
			t.Fatalf("entry %d input_index: %v", i, err)
		}
		if err := json.Unmarshal(fields[3], &hashType); err != nil {
			t.Fatalf("entry %d hashType: %v", i, err)
		}
		if err := json.Unmarshal(fields[4], &expectedHex); err != nil {
			t.Fatalf("entry %d expected hash: %v", i, err)
		}

		rawTx, err := encoding.HexDecode(rawTxHex)
		if err != nil {
			t.Fatalf("entry %d: decode raw tx: %v", i, err)
		}
		tx, err := parseTransaction(rawTx)
		if err != nil {
			t.Fatalf("entry %d: parse raw tx: %v", i, err)
		}
		scriptCode, err := encoding.HexDecode(scriptHex)
		if err != nil {
			t.Fatalf("entry %d: decode scriptCode: %v", i, err)
		}

		digest := legacySighash(tx, scriptCode, nIn, hashType)
		// uint256::GetHex() prints the digest reversed (display order).
		var rev [32]byte
		for j := 0; j < 32; j++ {
			rev[j] = digest[31-j]
		}
		got := encoding.HexEncode(rev[:])
		if got != strings.ToLower(expectedHex) {
			t.Errorf("entry %d (nIn=%d hashType=%d): sighash %s, want %s", i, nIn, hashType, got, expectedHex)
			continue
		}
		run++
	}
	if run == 0 {
		t.Fatal("no vectors ran")
	}
	t.Logf("pinned %d published legacy sighash vectors", run)
}

// TestLegacySighashSpecialCases covers the uint256::ONE branches of
// SignatureHash that the published vectors do not exercise: an out-of-range
// input index, and SIGHASH_SINGLE with no corresponding output.
func TestLegacySighashSpecialCases(t *testing.T) {
	tx := &transaction{
		version: 1,
		inputs: []txInput{
			{outpoint: outpoint{index: 0}, sequence: 0xFFFFFFFF},
		},
		outputs: []txOutput{
			{value: 1000, script: p2pkhScript([20]byte{1})},
		},
		locktime: 0,
	}
	scriptCode := p2pkhScript([20]byte{2})

	if got := legacySighash(tx, scriptCode, 5, sighashAll); got != sighashOne {
		t.Errorf("out-of-range input index: got %x, want uint256 ONE", got)
	}
	if got := legacySighash(tx, scriptCode, -1, sighashAll); got != sighashOne {
		t.Errorf("negative input index: got %x, want uint256 ONE", got)
	}
	// SIGHASH_SINGLE with nIn=1 but only 1 output (index 0): no
	// corresponding output -> uint256 ONE (the historical "SIGHASH_SINGLE
	// bug" behavior, preserved by Dogecoin Core).
	if got := legacySighash(tx, scriptCode, 0, sighashSingle); got == sighashOne {
		t.Errorf("SIGHASH_SINGLE with matching output returned uint256 ONE")
	}
	tx2 := &transaction{
		version: 1,
		inputs: []txInput{
			{outpoint: outpoint{index: 0}, sequence: 0xFFFFFFFF},
			{outpoint: outpoint{index: 1}, sequence: 0xFFFFFFFF},
		},
		outputs: []txOutput{{value: 1000, script: p2pkhScript([20]byte{1})}},
	}
	if got := legacySighash(tx2, scriptCode, 1, sighashSingle); got != sighashOne {
		t.Errorf("SIGHASH_SINGLE with nIn >= len(outputs): got %x, want uint256 ONE", got)
	}
}

// TestSerializeParseRoundTrip round-trips a built, signed transaction
// through serialize→parse and checks every field, and verifies the
// serialization is legacy (no segwit marker/flag/witness).
func TestSerializeParseRoundTrip(t *testing.T) {
	priv := secp256k1.PrivKeyFromBytes([]byte{1})
	pubKey := priv.PubKey().SerializeCompressed()
	ourHash := encoding.Hash160(pubKey)

	tx := &transaction{
		version: 1,
		inputs: []txInput{
			{outpoint: outpoint{hash: [32]byte{0xaa}, index: 3}, sequence: 0xFFFFFFFF},
			{outpoint: outpoint{hash: [32]byte{0xbb}, index: 1}, sequence: 0xFFFFFFFE},
		},
		outputs: []txOutput{
			{value: 50000000, script: p2pkhScript([20]byte{9})},
			{value: 49000000, script: p2pkhScript(ourHash)},
		},
		locktime: 0,
	}
	scriptCode := p2pkhScript(ourHash)
	for i := range tx.inputs {
		if err := signInput(tx, i, priv, pubKey, scriptCode); err != nil {
			t.Fatalf("sign input %d: %v", i, err)
		}
	}

	raw := tx.serialize()
	// Legacy serialization: after the 4-byte version comes the input
	// count varint directly — never the segwit marker 0x00 + flag 0x01.
	if len(raw) > 6 && raw[4] == 0x00 && raw[5] == 0x01 {
		t.Fatal("serialization carries a segwit marker/flag; Dogecoin is legacy-only")
	}

	parsed, err := parseTransaction(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.version != tx.version || parsed.locktime != tx.locktime {
		t.Errorf("version/locktime mismatch: %+v vs %+v", parsed, tx)
	}
	if len(parsed.inputs) != len(tx.inputs) || len(parsed.outputs) != len(tx.outputs) {
		t.Fatalf("input/output count mismatch: %d/%d vs %d/%d",
			len(parsed.inputs), len(parsed.outputs), len(tx.inputs), len(tx.outputs))
	}
	for i := range tx.inputs {
		if parsed.inputs[i].outpoint != tx.inputs[i].outpoint {
			t.Errorf("input %d outpoint mismatch", i)
		}
		if parsed.inputs[i].sequence != tx.inputs[i].sequence {
			t.Errorf("input %d sequence mismatch", i)
		}
		if string(parsed.inputs[i].scriptSig) != string(tx.inputs[i].scriptSig) {
			t.Errorf("input %d scriptSig mismatch", i)
		}
	}
	for i := range tx.outputs {
		if parsed.outputs[i].value != tx.outputs[i].value {
			t.Errorf("output %d value mismatch", i)
		}
		if string(parsed.outputs[i].script) != string(tx.outputs[i].script) {
			t.Errorf("output %d script mismatch", i)
		}
	}
	// Re-serializing the parsed transaction reproduces the same bytes and
	// therefore the same txid.
	if string(parsed.serialize()) != string(raw) {
		t.Error("re-serialization differs from original")
	}
	if txidFromRaw(parsed.serialize()) != txidFromRaw(raw) {
		t.Error("txid not stable across round-trip")
	}
}

// TestSignVerifyRoundTrip signs a legacy P2PKH input and verifies the
// signature against the pubkey exactly the way a node's CHECKSIG would:
// extract the signature and pubkey pushes from the scriptSig, recompute
// the legacy sighash over the transaction with the P2PKH scriptCode, and
// ECDSA-verify.
func TestSignVerifyRoundTrip(t *testing.T) {
	privBytes := make([]byte, 32)
	privBytes[31] = 0x42
	priv := secp256k1.PrivKeyFromBytes(privBytes)
	pubKey := priv.PubKey().SerializeCompressed()
	ourHash := encoding.Hash160(pubKey)

	tx := &transaction{
		version: 1,
		inputs: []txInput{
			{outpoint: outpoint{hash: [32]byte{0x11}, index: 0}, sequence: 0xFFFFFFFF},
		},
		outputs: []txOutput{
			{value: 123456789, script: p2pkhScript([20]byte{7})},
		},
		locktime: 0,
	}
	scriptCode := p2pkhScript(ourHash)
	if err := signInput(tx, 0, priv, pubKey, scriptCode); err != nil {
		t.Fatalf("signInput: %v", err)
	}

	// Parse the scriptSig the way script evaluation would: two pushes.
	scriptSig := tx.inputs[0].scriptSig
	if len(scriptSig) < 2 {
		t.Fatalf("scriptSig too short: %d bytes", len(scriptSig))
	}
	sigLen := int(scriptSig[0])
	if sigLen == 0 || 1+sigLen+1 > len(scriptSig) {
		t.Fatalf("bad signature push length %d", sigLen)
	}
	sigWithType := scriptSig[1 : 1+sigLen]
	rest := scriptSig[1+sigLen:]
	if len(rest) < 1 || int(rest[0]) != 33 || len(rest) != 1+33 {
		t.Fatalf("bad pubkey push: %x", rest)
	}
	pushedPubKey := rest[1:]
	if string(pushedPubKey) != string(pubKey) {
		t.Error("scriptSig pubkey push differs from the signing pubkey")
	}
	if sigWithType[len(sigWithType)-1] != byte(sighashAll) {
		t.Errorf("signature hash type byte = %#02x, want 0x01 (SIGHASH_ALL)", sigWithType[len(sigWithType)-1])
	}

	// Recompute the digest over the transaction as serialized for sighash
	// (scriptSigs blanked except the signed input's scriptCode) and verify.
	digest := legacySighash(tx, scriptCode, 0, sighashAll)
	sig, err := ecdsa.ParseDERSignature(sigWithType[:len(sigWithType)-1])
	if err != nil {
		t.Fatalf("parse DER signature: %v", err)
	}
	pub, err := secp256k1.ParsePubKey(pushedPubKey)
	if err != nil {
		t.Fatalf("parse pubkey: %v", err)
	}
	if !sig.Verify(digest[:], pub) {
		t.Error("signature does not verify against the legacy sighash digest")
	}

	// A digest computed with a different scriptCode must NOT verify.
	otherDigest := legacySighash(tx, p2pkhScript([20]byte{0x99}), 0, sighashAll)
	if sig.Verify(otherDigest[:], pub) {
		t.Error("signature verifies against a digest with the wrong scriptCode")
	}
}

// TestSelectUTXOs exercises coin selection: exact funds, change above dust,
// change below dust folded into the fee, and insufficient funds.
func TestSelectUTXOs(t *testing.T) {
	utxo := func(txidByte byte, value int64) apiUTXO {
		var u apiUTXO
		u.Txid = fmt.Sprintf("%064x", txidByte)
		u.Value = value
		u.Status.Confirmed = true
		return u
	}
	// estimateFee(1,1) = (10+148+34)*1000 = 192000; estimateFee(1,2) =
	// (10+148+68)*1000 = 226000.
	cases := []struct {
		name       string
		utxos      []apiUTXO
		amount     int64
		wantChange int64
		wantFee    int64
		wantErr    bool
	}{
		{
			name:    "exact funds no change",
			utxos:   []apiUTXO{utxo(1, 50000000+192000)},
			amount:  50000000,
			wantFee: 192000,
		},
		{
			name:       "change above dust",
			utxos:      []apiUTXO{utxo(1, 100000000)},
			amount:     50000000,
			wantChange: 100000000 - 50000000 - 226000,
			wantFee:    226000,
		},
		{
			name:    "change below dust folded into fee",
			utxos:   []apiUTXO{utxo(1, 50000000+192000+500000)},
			amount:  50000000,
			wantFee: 192000 + 500000,
		},
		{
			name:       "largest first selection",
			utxos:      []apiUTXO{utxo(1, 1000000), utxo(2, 100000000)},
			amount:     50000000,
			wantChange: 100000000 - 50000000 - 226000,
			wantFee:    226000,
		},
		{
			name:    "insufficient funds",
			utxos:   []apiUTXO{utxo(1, 1000000)},
			amount:  50000000,
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			selected, change, fee, err := selectUTXOs(tc.utxos, tc.amount)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if change != tc.wantChange {
				t.Errorf("change = %d, want %d", change, tc.wantChange)
			}
			if fee != tc.wantFee {
				t.Errorf("fee = %d, want %d", fee, tc.wantFee)
			}
			var sum int64
			for _, u := range selected {
				sum += u.Value
			}
			if sum-int64(tc.amount)-change != fee {
				t.Errorf("fee inconsistency: inputs %d - amount %d - change %d != fee %d", sum, tc.amount, change, fee)
			}
		})
	}
}

// TestOutpointFromTxid checks the display-hex → little-endian outpoint
// conversion and its error cases.
func TestOutpointFromTxid(t *testing.T) {
	txid := "000000000000000000000000000000000000000000000000000000000000000a"
	op, err := outpointFromTxid(txid, 7)
	if err != nil {
		t.Fatalf("outpointFromTxid: %v", err)
	}
	if op.index != 7 {
		t.Errorf("index = %d, want 7", op.index)
	}
	if op.hash[0] != 0x0a || op.hash[31] != 0x00 {
		t.Errorf("hash byte order wrong: first byte %#02x, last %#02x", op.hash[0], op.hash[31])
	}
	if _, err := outpointFromTxid("zz", 0); err == nil {
		t.Error("expected error for non-hex txid")
	}
	if _, err := outpointFromTxid("abcd", 0); err == nil {
		t.Error("expected error for short txid")
	}
}

// TestTxidFromRaw checks the txid derivation against an independently
// computed double-SHA256 (reversed hex).
func TestTxidFromRaw(t *testing.T) {
	raw, _ := hex.DecodeString("0100000001" + strings.Repeat("00", 36) + "0000ffffffff" + "01" + "00f2052a01000000" + "0000000000")
	h := encoding.Hash256(raw)
	want := encoding.HexEncode(reverse(h[:]))
	if got := txidFromRaw(raw); got != want {
		t.Errorf("txidFromRaw = %s, want %s", got, want)
	}
}

func reverse(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}
