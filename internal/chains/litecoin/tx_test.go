package litecoin

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// TestBIP143NativeP2WPKH reproduces the "Native P2WPKH" example of BIP-143:
// https://raw.githubusercontent.com/bitcoin/bips/master/bip-0143.mediawiki
//
// The sighash algorithm is identical for Litecoin (Bitcoin-derived), so the
// published Bitcoin vector applies unchanged: the BIP's unsigned transaction
// (version 1, locktime 17) has two inputs; the second is a P2WPKH input
// (scriptPubKey 00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1, value 6 BTC)
// controlled by private key
// 619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9
// (pubkey 025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357).
// Signing that input with SIGHASH_ALL must yield the sighash
// c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670 and the
// DER signature 304402203609e17b…eebee01 published in the BIP. (The BIP's
// first input is a legacy P2PK input signed with the legacy sighash
// algorithm, which this wallet never produces, so only the second input's
// digest, signature and witness segment are reproduced.)
func TestBIP143NativeP2WPKH(t *testing.T) {
	mustHex := func(s string) []byte {
		t.Helper()
		b, err := encoding.HexDecode(s)
		if err != nil {
			t.Fatalf("hex %q: %v", s, err)
		}
		return b
	}
	mustHash := func(s string) (h [32]byte) {
		t.Helper()
		b := mustHex(s)
		if len(b) != 32 {
			t.Fatalf("hash %q: got %d bytes, want 32", s, len(b))
		}
		copy(h[:], b)
		return h
	}
	le64 := func(s string) int64 { return int64(binary.LittleEndian.Uint64(mustHex(s))) }
	le32 := func(s string) uint32 { return binary.LittleEndian.Uint32(mustHex(s)) }

	// The unsigned transaction from the BIP text, field by field (hashes
	// and integers in serialization order, as they appear in the hex).
	tx := &transaction{
		version: 1,
		inputs: []txInput{
			{
				outpoint: outpoint{hash: mustHash("fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f"), index: le32("00000000")},
				sequence: le32("eeffffff"),
			},
			{
				outpoint: outpoint{hash: mustHash("ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a"), index: le32("01000000")},
				sequence: le32("ffffffff"),
			},
		},
		outputs: []txOutput{
			{value: le64("202cb20600000000"), script: mustHex("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")},
			{value: le64("9093510d00000000"), script: mustHex("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac")},
		},
		locktime: le32("11000000"),
	}

	priv := secp256k1.PrivKeyFromBytes(mustHex("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9"))
	pubKey := priv.PubKey().SerializeCompressed()
	if got := encoding.HexEncode(pubKey); got != "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357" {
		t.Fatalf("pubkey = %s", got)
	}
	program := encoding.Hash160(pubKey)
	if got := encoding.HexEncode(program[:]); got != "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1" {
		t.Fatalf("witness program = %s (the BIP scriptPubKey is 0014%s)", got, got)
	}
	scriptCode := p2pkhScript(program)
	if got := encoding.HexEncode(scriptCode); got != "76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac" {
		t.Fatalf("scriptCode = %s", got)
	}

	const amount = 600000000 // 6 BTC in satoshis (BIP: "value: 6")
	digest := sighashBIP143(tx, 1, scriptCode, amount, sighashAll)
	const wantDigest = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
	if got := encoding.HexEncode(digest[:]); got != wantDigest {
		t.Fatalf("sighash = %s, want %s", got, wantDigest)
	}

	if err := signInput(tx, 1, priv, pubKey, scriptCode, amount); err != nil {
		t.Fatalf("signInput: %v", err)
	}
	witness := tx.inputs[1].witness
	if len(witness) != 2 {
		t.Fatalf("witness items = %d, want 2", len(witness))
	}
	const wantSig = "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee01"
	if got := encoding.HexEncode(witness[0]); got != wantSig {
		t.Errorf("signature = %s, want %s", got, wantSig)
	}
	if !bytes.Equal(witness[1], pubKey) {
		t.Errorf("witness pubkey mismatch")
	}
	// The signature must verify against the digest and the public key.
	sig, err := ecdsa.ParseDERSignature(witness[0][:len(witness[0])-1])
	if err != nil {
		t.Fatalf("parse DER signature: %v", err)
	}
	if !sig.Verify(digest[:], priv.PubKey()) {
		t.Errorf("signature does not verify against the BIP-143 digest")
	}

	// The serialized witness of input 1 must appear verbatim in the BIP's
	// signed transaction (input 0 is the legacy P2PK input, out of scope).
	const bipSignedTx = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000"
	segment := "02" + "47" + wantSig + "21" + encoding.HexEncode(pubKey) // 2 items, 71-byte sig, 33-byte pubkey
	if !strings.Contains(bipSignedTx, segment) {
		t.Errorf("witness segment not found in the BIP signed transaction")
	}
}

// TestSerializeRoundTrip builds a transaction the way Send does, serializes
// it, and parses the bytes back, checking the segwit layout (marker 0x00,
// flag 0x01) and every field.
func TestSerializeRoundTrip(t *testing.T) {
	keyBytes := make([]byte, 32)
	keyBytes[31] = 1
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	program, pubKey := witnessProgram(priv)

	displayTxid := strings.Repeat("ab", 32)
	op, err := outpointFromTxid(displayTxid, 3)
	if err != nil {
		t.Fatalf("outpointFromTxid: %v", err)
	}
	tx := &transaction{
		version: 2,
		inputs: []txInput{
			{outpoint: op, sequence: 0xFFFFFFFF},
		},
		outputs: []txOutput{
			{value: 50000, script: p2wpkhScript(program)},
			{value: 49297, script: p2wpkhScript(program)},
		},
		locktime: 0,
	}
	if err := signInput(tx, 0, priv, pubKey, p2pkhScript(program), 100000); err != nil {
		t.Fatalf("signInput: %v", err)
	}
	raw := tx.serialize()
	if len(raw) < 10 {
		t.Fatalf("serialized transaction too short: %d bytes", len(raw))
	}
	if raw[4] != 0x00 || raw[5] != 0x01 {
		t.Errorf("marker/flag = %02x %02x, want 00 01", raw[4], raw[5])
	}

	pt := parseRawTx(t, raw)
	if pt.version != 2 {
		t.Errorf("version = %d, want 2", pt.version)
	}
	if len(pt.inputs) != 1 || len(pt.outputs) != 2 {
		t.Fatalf("inputs/outputs = %d/%d, want 1/2", len(pt.inputs), len(pt.outputs))
	}
	in := pt.inputs[0]
	if in.txidDisplay != displayTxid {
		t.Errorf("input txid round trip = %s, want %s", in.txidDisplay, displayTxid)
	}
	if in.vout != 3 {
		t.Errorf("input vout = %d, want 3", in.vout)
	}
	if len(in.scriptSig) != 0 {
		t.Errorf("scriptSig = %x, want empty", in.scriptSig)
	}
	if in.sequence != 0xFFFFFFFF {
		t.Errorf("sequence = %08x, want ffffffff", in.sequence)
	}
	if len(in.witness) != 2 {
		t.Errorf("witness items = %d, want 2", len(in.witness))
	}
	if pt.outputs[0].value != 50000 || pt.outputs[1].value != 49297 {
		t.Errorf("output values = %d/%d, want 50000/49297", pt.outputs[0].value, pt.outputs[1].value)
	}
	if !bytes.Equal(pt.outputs[0].script, p2wpkhScript(program)) {
		t.Errorf("output script = %s, want %s", encoding.HexEncode(pt.outputs[0].script), encoding.HexEncode(p2wpkhScript(program)))
	}
	if pt.locktime != 0 {
		t.Errorf("locktime = %d, want 0", pt.locktime)
	}
	if got := txidFromRaw(raw); len(got) != 64 {
		t.Errorf("txidFromRaw = %q, want 64 hex chars", got)
	}
}

func TestOutpointFromTxid(t *testing.T) {
	// Display-order hex must be reversed into serialization order.
	display := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	op, err := outpointFromTxid(display, 7)
	if err != nil {
		t.Fatalf("outpointFromTxid: %v", err)
	}
	if op.hash[0] != 0x1f || op.hash[31] != 0x00 {
		t.Errorf("hash not reversed: first byte %02x, last byte %02x", op.hash[0], op.hash[31])
	}
	if op.index != 7 {
		t.Errorf("index = %d, want 7", op.index)
	}
	if _, err := outpointFromTxid("abcd", 0); err == nil {
		t.Errorf("short txid: expected error, got nil")
	}
	if _, err := outpointFromTxid("zz"+display[2:], 0); err == nil {
		t.Errorf("non-hex txid: expected error, got nil")
	}
}

func TestScriptTemplates(t *testing.T) {
	var program [20]byte
	for i := range program {
		program[i] = byte(i + 1)
	}
	const programHex = "0102030405060708090a0b0c0d0e0f1011121314"
	if got := encoding.HexEncode(p2wpkhScript(program)); got != "0014"+programHex {
		t.Errorf("p2wpkhScript = %s, want 0014%s", got, programHex)
	}
	if got := encoding.HexEncode(p2pkhScript(program)); got != "76a914"+programHex+"88ac" {
		t.Errorf("p2pkhScript = %s, want 76a914%s88ac", got, programHex)
	}
}

func TestEstimateFee(t *testing.T) {
	cases := []struct {
		nIn, nOut int
		rate      int64
		want      int64
	}{
		{1, 1, 5, 548},   // ceil(109.5 vB * 5)
		{1, 2, 5, 703},   // ceil(140.5 vB * 5)
		{2, 2, 10, 2085}, // 208.5 vB * 10
		{1, 1, 1, 110},   // ceil(109.5 vB * 1)
	}
	for _, tc := range cases {
		if got := estimateFee(tc.nIn, tc.nOut, tc.rate); got != tc.want {
			t.Errorf("estimateFee(%d, %d, %d) = %d, want %d", tc.nIn, tc.nOut, tc.rate, got, tc.want)
		}
	}
}

// TestDustThreshold pins the Litecoin-specific dust constant: policy.h sets
// DUST_RELAY_TX_FEE = 30000 sat/kvB (10x Bitcoin) and GetDustThreshold prices
// a P2WPKH output at 98 bytes → ceil(30000*98/1000) = 2940 litoshis.
func TestDustThreshold(t *testing.T) {
	if dustThreshold != 2940 {
		t.Errorf("dustThreshold = %d, want 2940 (Litecoin P2WPKH dust)", dustThreshold)
	}
}

func makeUTXO(value int64) utxo {
	return utxo{txid: strings.Repeat("ab", 32), value: value, confirmed: true}
}

func TestSelectUTXOs(t *testing.T) {
	cases := []struct {
		name       string
		utxos      []utxo
		amount     int64
		rate       int64
		wantN      int
		wantChange int64
		wantFee    int64
		wantErr    bool
	}{
		{"exact cover, no change", []utxo{makeUTXO(100000)}, 99452, 5, 1, 0, 548, false},
		{"change above dust", []utxo{makeUTXO(100000)}, 50000, 5, 1, 49297, 703, false},
		{"dust change folded into fee", []utxo{makeUTXO(53000)}, 50000, 5, 1, 0, 3000, false},
		{"change would be dust after the extra output fee", []utxo{makeUTXO(53548)}, 50000, 5, 1, 0, 3548, false},
		{"largest first", []utxo{makeUTXO(10000), makeUTXO(60000), makeUTXO(30000)}, 50000, 5, 1, 9297, 703, false},
		{"multiple inputs", []utxo{makeUTXO(20000), makeUTXO(20000), makeUTXO(20000)}, 50000, 5, 3, 8617, 1383, false},
		{"insufficient funds", []utxo{makeUTXO(1000)}, 50000, 5, 0, 0, 0, true},
		{"zero value skipped", []utxo{makeUTXO(0), makeUTXO(53000)}, 50000, 5, 1, 0, 3000, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			selected, change, fee, err := selectUTXOs(tc.utxos, tc.amount, tc.rate)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got selected=%d change=%d fee=%d", len(selected), change, fee)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(selected) != tc.wantN {
				t.Errorf("selected %d utxos, want %d", len(selected), tc.wantN)
			}
			if change != tc.wantChange {
				t.Errorf("change = %d, want %d", change, tc.wantChange)
			}
			if fee != tc.wantFee {
				t.Errorf("fee = %d, want %d", fee, tc.wantFee)
			}
			// Invariant: selected sum = amount + fee + change.
			var sum int64
			for _, u := range selected {
				sum += u.value
			}
			if sum != tc.amount+fee+change {
				t.Errorf("selected sum %d != amount+fee+change %d", sum, tc.amount+fee+change)
			}
		})
	}

	// Largest-first ordering: the 60000 utxo must be picked before the
	// smaller ones.
	selected, _, _, err := selectUTXOs([]utxo{makeUTXO(10000), makeUTXO(60000), makeUTXO(30000)}, 50000, 5)
	if err != nil {
		t.Fatalf("selectUTXOs: %v", err)
	}
	if len(selected) != 1 || selected[0].value != 60000 {
		t.Errorf("largest-first selection = %v, want the 60000 utxo", selected)
	}

	// Invalid parameters are rejected.
	if _, _, _, err := selectUTXOs([]utxo{makeUTXO(100000)}, 0, 5); err == nil {
		t.Errorf("zero amount: expected error")
	}
	if _, _, _, err := selectUTXOs([]utxo{makeUTXO(100000)}, 50000, 0); err == nil {
		t.Errorf("zero fee rate: expected error")
	}
}
