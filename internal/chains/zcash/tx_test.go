package zcash

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// testTx builds a small transparent-only v5 transaction for tests.
func testTx(t *testing.T) *transaction {
	t.Helper()
	tx := &transaction{
		version:      txVersionV5,
		versionGroup: versionGroupIDV5,
		branchID:     consensusBranchID,
		lockTime:     0,
		expiryHeight: 4804200,
	}
	op1, err := outpointFromTxid(strings.Repeat("ab", 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	op2, err := outpointFromTxid(strings.Repeat("cd", 32), 0)
	if err != nil {
		t.Fatal(err)
	}
	tx.inputs = []txInput{
		{outpoint: op1, sequence: 0xFFFFFFFF},
		{outpoint: op2, sequence: 0xFFFFFFFE},
	}
	var destHash, changeHash [20]byte
	for i := range destHash {
		destHash[i] = byte(i)
		changeHash[i] = byte(255 - i)
	}
	tx.outputs = []txOutput{
		{value: 100000, scriptPubKey: p2pkhScript(destHash)},
		{value: 50000, scriptPubKey: p2pkhScript(changeHash)},
	}
	return tx
}

// TestSerializeRoundTrip checks build → serialize → parse → serialize.
func TestSerializeRoundTrip(t *testing.T) {
	tx := testTx(t)
	raw := tx.serialize()
	parsed, err := parseTransaction(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.version != tx.version || parsed.versionGroup != tx.versionGroup ||
		parsed.branchID != tx.branchID || parsed.lockTime != tx.lockTime ||
		parsed.expiryHeight != tx.expiryHeight {
		t.Errorf("header mismatch after round-trip: %+v", parsed)
	}
	if len(parsed.inputs) != 2 || len(parsed.outputs) != 2 {
		t.Fatalf("counts after round-trip: %d in, %d out", len(parsed.inputs), len(parsed.outputs))
	}
	for i := range tx.inputs {
		if parsed.inputs[i].outpoint != tx.inputs[i].outpoint ||
			parsed.inputs[i].sequence != tx.inputs[i].sequence {
			t.Errorf("input %d mismatch after round-trip", i)
		}
	}
	for i := range tx.outputs {
		if parsed.outputs[i].value != tx.outputs[i].value ||
			!bytes.Equal(parsed.outputs[i].scriptPubKey, tx.outputs[i].scriptPubKey) {
			t.Errorf("output %d mismatch after round-trip", i)
		}
	}
	if got := parsed.serialize(); !bytes.Equal(got, raw) {
		t.Errorf("re-serialize mismatch (%d vs %d bytes)", len(got), len(raw))
	}
	// A transparent-only transaction built by this package serializes the
	// canonical empty shielded sections: three zero compactSize counts.
	if !bytes.HasSuffix(raw, []byte{0x00, 0x00, 0x00}) {
		t.Errorf("transparent-only tx does not end with the empty shielded sections")
	}
	// Header layout: overwintered v5, ZIP-225 version group, branch ID.
	if hex.EncodeToString(raw[:4]) != "05000080" {
		t.Errorf("header = %x, want 05000080 (overwintered v5)", raw[:4])
	}
	if hex.EncodeToString(raw[4:8]) != "0a27a726" {
		t.Errorf("version group = %x, want 0a27a726 (0x26A7270A LE)", raw[4:8])
	}
	if hex.EncodeToString(raw[8:12]) != "9230e142" {
		t.Errorf("branch ID = %x, want 9230e142 (0x42E13092 LE)", raw[8:12])
	}
}

// TestParseRejectsGarbage checks the parser's error paths.
func TestParseRejectsGarbage(t *testing.T) {
	if _, err := parseTransaction([]byte{0x01, 0x02}); err == nil {
		t.Error("parse of 2 bytes succeeded, want error")
	}
	raw := testTx(t).serialize()
	if _, err := parseTransaction(raw[:len(raw)-1]); err == nil {
		t.Error("parse of truncated tx succeeded, want error")
	}
	bad := append([]byte(nil), raw...)
	bad = append(bad, 0x00) // trailing byte
	if _, err := parseTransaction(bad); err == nil {
		t.Error("parse of tx with trailing byte succeeded, want error")
	}
	notOverwintered := append([]byte(nil), raw...)
	notOverwintered[3] = 0x00 // clear the fOverwintered flag
	if _, err := parseTransaction(notOverwintered); err == nil {
		t.Error("parse of non-overwintered tx succeeded, want error")
	}
}

// TestTxidDisplayOrder checks that the displayed txid is the reversed
// ZIP-244 digest (the uint256 display convention verified against the live
// chain on 2026-12-30) and that outpoints serialize in digest order.
func TestTxidDisplayOrder(t *testing.T) {
	tx := testTx(t)
	digest := tx.txidDigest()
	display := tx.txid()
	want := make([]byte, 32)
	for i := 0; i < 32; i++ {
		want[i] = digest[31-i]
	}
	if display != hex.EncodeToString(want) {
		t.Errorf("txid = %s, want reversed digest %x", display, want)
	}
	// The outpoint hash must equal the forward digest bytes, i.e. the
	// reverse of the displayed txid.
	op, err := outpointFromTxid(display, 3)
	if err != nil {
		t.Fatal(err)
	}
	if op.hash != digest {
		t.Errorf("outpoint hash = %x, want forward digest %x", op.hash, digest)
	}
	if op.index != 3 {
		t.Errorf("outpoint index = %d, want 3", op.index)
	}
}

// TestSignVerify builds a transaction, signs every input, and verifies each
// ECDSA signature against the ZIP-244 digest and the public key.
func TestSignVerify(t *testing.T) {
	privBytes := mustUnhex(t, testnetVectors[0].privKeyHex)
	priv := secp256k1.PrivKeyFromBytes(privBytes)
	pubKey := priv.PubKey().SerializeCompressed()
	ourHash := encoding.Hash160(pubKey)

	tx := testTx(t)
	// Both inputs spend P2PKH coins of our key.
	spent := make([]spentCoin, len(tx.inputs))
	for i := range spent {
		spent[i] = spentCoin{value: 200000 + int64(i), scriptPubKey: p2pkhScript(ourHash)}
	}
	for i := range tx.inputs {
		if err := signInput(tx, i, priv, pubKey, spent); err != nil {
			t.Fatalf("signInput %d: %v", i, err)
		}
	}
	for i := range tx.inputs {
		scriptSig := tx.inputs[i].scriptSig
		// scriptSig = push(sig||0x01) || push(pubkey)
		if len(scriptSig) < 2+1+33 {
			t.Fatalf("input %d: scriptSig too short (%d bytes)", i, len(scriptSig))
		}
		sigLen := int(scriptSig[0])
		sigWithType := scriptSig[1 : 1+sigLen]
		if sigWithType[len(sigWithType)-1] != sighashAll {
			t.Errorf("input %d: sighash byte = %#x, want 0x01", i, sigWithType[len(sigWithType)-1])
		}
		der := sigWithType[:len(sigWithType)-1]
		sig, err := ecdsa.ParseDERSignature(der)
		if err != nil {
			t.Fatalf("input %d: parse DER: %v", i, err)
		}
		if !bytes.Equal(scriptSig[1+sigLen+1:], pubKey) || scriptSig[1+sigLen] != byte(len(pubKey)) {
			t.Errorf("input %d: pubkey push mismatch", i)
		}
		digest := signatureDigest(tx, sighashAll, i, spent, emptySaplingDigest(), emptyOrchardDigest())
		if !sig.Verify(digest[:], priv.PubKey()) {
			t.Errorf("input %d: signature does not verify against the ZIP-244 digest", i)
		}
		// A different input index must produce a different digest.
		other := signatureDigest(tx, sighashAll, (i+1)%len(tx.inputs), spent, emptySaplingDigest(), emptyOrchardDigest())
		if other == digest {
			t.Errorf("input %d: digest does not depend on the input index", i)
		}
	}
	// The signed transaction still round-trips.
	raw := tx.serialize()
	if _, err := parseTransaction(raw); err != nil {
		t.Errorf("parse of signed tx: %v", err)
	}
}

// TestZip317Fee checks the conventional fee against the ZIP-317 Revision 3
// formula (NU8 parameters): 1000 zats per logical action, grace window 2,
// 160 legacy input bytes per action, 34 bytes per output action, P2PKH
// inputs charged at the standard 150 bytes.
func TestZip317Fee(t *testing.T) {
	cases := []struct {
		nIn, nOut int
		want      int64
	}{
		{1, 1, 2000}, // max(ceil(150/160), ceil(34/34)) = 1 -> grace 2
		{1, 2, 2000}, // max(1, 2) = 2
		{2, 2, 2000}, // max(ceil(300/160)=2, 2) = 2
		{2, 1, 2000}, // max(2, 1) = 2
		{3, 2, 3000}, // max(ceil(450/160)=3, 2) = 3
		{3, 1, 3000}, // max(3, 1) = 3
		{4, 2, 3000}, // max(ceil(600/160)=4, 2) = 4 -> 4000? see below
		{10, 2, 10000},
		{1, 10, 10000},
	}
	// {4,2}: ceil(600/160) = 4 (3.75 -> 4), max(4,2) = 4 -> 4000.
	cases[6].want = 4000
	for _, c := range cases {
		if got := zip317Fee(c.nIn, c.nOut); got != c.want {
			t.Errorf("zip317Fee(%d, %d) = %d, want %d", c.nIn, c.nOut, got, c.want)
		}
	}
	// Grace window: a 1-in-1-out transaction still pays 2 actions.
	if zip317Fee(1, 1) != 2*marginalFee {
		t.Errorf("grace window not applied: %d", zip317Fee(1, 1))
	}
}

// TestSelectUTXOs checks coin selection: largest-first, change above dust,
// dust folded into the fee, and insufficient funds.
func TestSelectUTXOs(t *testing.T) {
	mk := func(value int64) utxo {
		return utxo{txid: strings.Repeat("ab", 32), vout: 0, value: value, scriptPubKey: []byte{0x51}}
	}
	// Change above dust: 100000 in, send 50000, fee 2000 -> change 48000.
	sel, change, fee, err := selectUTXOs([]utxo{mk(100000)}, 50000)
	if err != nil {
		t.Fatalf("selectUTXOs: %v", err)
	}
	if len(sel) != 1 || change != 48000 || fee != 2000 {
		t.Errorf("got %d selected, change %d, fee %d; want 1, 48000, 2000", len(sel), change, fee)
	}
	// Change at or below dust folds into the fee: send 97900 of 100000 with
	// fee 2000 -> remainder 100 <= 54? No: 100000-97900-2000 = 100 > 54, so
	// change output. Use 97950: remainder 50 <= 54 -> folded.
	sel, change, fee, err = selectUTXOs([]utxo{mk(100000)}, 97950)
	if err != nil {
		t.Fatalf("selectUTXOs dust: %v", err)
	}
	if change != 0 {
		t.Errorf("dust change = %d, want 0 (folded into fee)", change)
	}
	if fee != 100000-97950 {
		t.Errorf("folded fee = %d, want %d", fee, 100000-97950)
	}
	if fee < zip317Fee(1, 1) {
		t.Errorf("folded fee %d below conventional minimum %d", fee, zip317Fee(1, 1))
	}
	// Multiple inputs, largest first.
	sel, _, _, err = selectUTXOs([]utxo{mk(10000), mk(90000), mk(50000)}, 80000)
	if err != nil {
		t.Fatalf("selectUTXOs multi: %v", err)
	}
	if len(sel) != 1 || sel[0].value != 90000 {
		t.Errorf("largest-first selection = %+v, want the 90000 utxo alone", sel)
	}
	// Insufficient funds.
	if _, _, _, err = selectUTXOs([]utxo{mk(1000)}, 50000); err == nil {
		t.Error("selectUTXOs with insufficient funds succeeded, want error")
	}
	// Exact spend with no change: 52000 in, send 50000, fee 2000.
	sel, change, fee, err = selectUTXOs([]utxo{mk(52000)}, 50000)
	if err != nil {
		t.Fatalf("selectUTXOs exact: %v", err)
	}
	if change != 0 || fee != 2000 {
		t.Errorf("exact spend: change %d fee %d, want 0, 2000", change, fee)
	}
}

// TestDustThreshold pins the dust constant to zcashd's formula:
// 3*floor(100*(34+148)/1000) = 54 zatoshis for a 34-byte P2PKH output.
func TestDustThreshold(t *testing.T) {
	const oneThirdDustThresholdRate = 100
	outputSize := 34 // 8 value + 1 script length + 25 P2PKH script
	spendSize := 148 // typical input size per the zcashd comment
	want := 3 * (oneThirdDustThresholdRate * (outputSize + spendSize) / 1000)
	if dustThreshold != int64(want) {
		t.Errorf("dustThreshold = %d, want %d", dustThreshold, want)
	}
}
