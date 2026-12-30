package litecoin

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// outpoint is a transaction output reference in serialization order: the
// 32-byte transaction hash little-endian (reversed relative to the display
// hex the API returns) plus the output index.
type outpoint struct {
	hash  [32]byte
	index uint32
}

// outpointFromTxid converts a display-order txid hex (as returned by the
// API) and an output index into an outpoint.
func outpointFromTxid(txid string, index uint32) (outpoint, error) {
	var op outpoint
	b, err := encoding.HexDecode(txid)
	if err != nil {
		return op, fmt.Errorf("decode txid: %w", err)
	}
	if len(b) != 32 {
		return op, fmt.Errorf("txid is %d bytes, want 32", len(b))
	}
	for i := 0; i < 32; i++ {
		op.hash[i] = b[31-i] // display hex is big-endian; serialization is little-endian
	}
	op.index = index
	return op, nil
}

// txInput is one transaction input. scriptSig is empty for the native
// segwit inputs this wallet creates; witness holds the stack items set by
// signInput.
type txInput struct {
	outpoint  outpoint
	scriptSig []byte
	sequence  uint32
	witness   [][]byte
}

// txOutput is one transaction output; value is in litoshis (base units).
type txOutput struct {
	value  int64
	script []byte
}

// transaction is a Litecoin transaction as this package builds it. The
// serialization format is identical to Bitcoin's (Litecoin is Bitcoin-
// derived): version, segwit marker/flag, inputs, outputs, witnesses,
// locktime.
type transaction struct {
	version  int32
	inputs   []txInput
	outputs  []txOutput
	locktime uint32
}

// writeVarint appends a Bitcoin compactSize unsigned integer.
func writeVarint(buf *bytes.Buffer, n uint64) {
	var b [8]byte
	switch {
	case n < 0xFD:
		buf.WriteByte(byte(n))
	case n <= 0xFFFF:
		buf.WriteByte(0xFD)
		binary.LittleEndian.PutUint16(b[:2], uint16(n))
		buf.Write(b[:2])
	case n <= 0xFFFFFFFF:
		buf.WriteByte(0xFE)
		binary.LittleEndian.PutUint32(b[:4], uint32(n))
		buf.Write(b[:4])
	default:
		buf.WriteByte(0xFF)
		binary.LittleEndian.PutUint64(b[:8], n)
		buf.Write(b[:8])
	}
}

func writeUint32LE(buf *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	buf.Write(b[:])
}

func writeUint64LE(buf *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	buf.Write(b[:])
}

func writeOutput(buf *bytes.Buffer, o *txOutput) {
	writeUint64LE(buf, uint64(o.value))
	writeVarint(buf, uint64(len(o.script)))
	buf.Write(o.script)
}

func writeInput(buf *bytes.Buffer, in *txInput) {
	buf.Write(in.outpoint.hash[:])
	writeUint32LE(buf, in.outpoint.index)
	writeVarint(buf, uint64(len(in.scriptSig)))
	buf.Write(in.scriptSig)
	writeUint32LE(buf, in.sequence)
}

// serialize returns the full BIP-144 transaction serialization: version,
// segwit marker 0x00 and flag 0x01, inputs, outputs, per-input witness
// stacks, and locktime.
func (tx *transaction) serialize() []byte {
	var buf bytes.Buffer
	writeUint32LE(&buf, uint32(tx.version))
	buf.WriteByte(0x00) // marker
	buf.WriteByte(0x01) // flag
	writeVarint(&buf, uint64(len(tx.inputs)))
	for i := range tx.inputs {
		writeInput(&buf, &tx.inputs[i])
	}
	writeVarint(&buf, uint64(len(tx.outputs)))
	for i := range tx.outputs {
		writeOutput(&buf, &tx.outputs[i])
	}
	for i := range tx.inputs {
		w := tx.inputs[i].witness
		writeVarint(&buf, uint64(len(w)))
		for _, item := range w {
			writeVarint(&buf, uint64(len(item)))
			buf.Write(item)
		}
	}
	writeUint32LE(&buf, tx.locktime)
	return buf.Bytes()
}

// sighashAll is the only signature hash type this wallet uses.
const sighashAll = 1

// sighashBIP143 computes the BIP-143 signature digest for the input at
// index, given the scriptCode, the spent output's amount in litoshis, and
// the hash type. Only SIGHASH_ALL (hashType 1) semantics are implemented —
// the only mode this wallet signs with; hashPrevouts, hashSequence and
// hashOutputs are always the ALL variants. The algorithm is identical to
// Bitcoin's (Litecoin uses the same BIP-143).
func sighashBIP143(tx *transaction, index int, scriptCode []byte, amount int64, hashType uint32) [32]byte {
	var prevouts, sequences, outputs bytes.Buffer
	for i := range tx.inputs {
		prevouts.Write(tx.inputs[i].outpoint.hash[:])
		writeUint32LE(&prevouts, tx.inputs[i].outpoint.index)
		writeUint32LE(&sequences, tx.inputs[i].sequence)
	}
	for i := range tx.outputs {
		writeOutput(&outputs, &tx.outputs[i])
	}
	hashPrevouts := encoding.Hash256(prevouts.Bytes())
	hashSequence := encoding.Hash256(sequences.Bytes())
	hashOutputs := encoding.Hash256(outputs.Bytes())

	var pre bytes.Buffer
	writeUint32LE(&pre, uint32(tx.version))
	pre.Write(hashPrevouts[:])
	pre.Write(hashSequence[:])
	pre.Write(tx.inputs[index].outpoint.hash[:])
	writeUint32LE(&pre, tx.inputs[index].outpoint.index)
	writeVarint(&pre, uint64(len(scriptCode)))
	pre.Write(scriptCode)
	writeUint64LE(&pre, uint64(amount))
	writeUint32LE(&pre, tx.inputs[index].sequence)
	pre.Write(hashOutputs[:])
	writeUint32LE(&pre, tx.locktime)
	writeUint32LE(&pre, hashType)
	return encoding.Hash256(pre.Bytes())
}

// p2wpkhScript returns the scriptPubKey of a v0 P2WPKH output:
// OP_0 <20-byte program> (0x00 0x14 <program>).
func p2wpkhScript(program [20]byte) []byte {
	script := make([]byte, 0, 22)
	script = append(script, 0x00, 0x14)
	return append(script, program[:]...)
}

// p2pkhScript returns the P2PKH scriptPubKey for a 20-byte hash160
// (OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG). BIP-143 uses it
// as the scriptCode when signing P2WPKH inputs.
func p2pkhScript(hash160 [20]byte) []byte {
	script := make([]byte, 0, 25)
	script = append(script, 0x76, 0xa9, 0x14)
	script = append(script, hash160[:]...)
	return append(script, 0x88, 0xac)
}

// signInput signs the input at index of tx — a P2WPKH input whose spent
// output pays to the key behind priv — with BIP-143 SIGHASH_ALL, and sets
// the input's witness to [DER signature || 0x01, compressed pubkey].
// scriptCode is the P2PKH script of the spent output; amount is its value
// in litoshis.
func signInput(tx *transaction, index int, priv *secp256k1.PrivateKey, pubKey []byte, scriptCode []byte, amount int64) error {
	if index < 0 || index >= len(tx.inputs) {
		return fmt.Errorf("input index %d out of range (0..%d)", index, len(tx.inputs)-1)
	}
	digest := sighashBIP143(tx, index, scriptCode, amount, sighashAll)
	sig := ecdsa.Sign(priv, digest[:])
	der := sig.Serialize()
	sigWithType := make([]byte, 0, len(der)+1)
	sigWithType = append(sigWithType, der...)
	sigWithType = append(sigWithType, byte(sighashAll))
	tx.inputs[index].witness = [][]byte{sigWithType, pubKey}
	return nil
}

// txidFromRaw returns the display-order txid (reversed double-SHA256, hex)
// of a serialized transaction.
func txidFromRaw(raw []byte) string {
	h := encoding.Hash256(raw)
	var rev [32]byte
	for i := 0; i < 32; i++ {
		rev[i] = h[31-i]
	}
	return encoding.HexEncode(rev[:])
}

// Virtual-size estimates for a transaction spending P2WPKH inputs and paying
// P2WPKH outputs: ~10.5 vbytes of overhead, 68 per input, 31 per output.
// They are tracked in tenths of a vbyte to keep all math in integers.
// (Same estimates as the bitcoin package: the transaction format and
// witness shapes are identical.)
const (
	vsizeOverheadTenths = 105
	vsizeInputTenths    = 680
	vsizeOutputTenths   = 310
)

// dustThreshold is the minimum change output value in litoshis; smaller
// change is folded into the fee instead of creating a dust output.
//
// Litecoin-specific value: src/policy/policy.h sets DUST_RELAY_TX_FEE to
// 30000 sat/kvB (ten times Bitcoin's 3000), and GetDustThreshold
// (src/policy/policy.cpp) prices a P2WPKH output at 31 serialized bytes
// plus a 67-byte witness input share = 98 bytes, so the dust threshold is
// ceil(30000 * 98 / 1000) = 2940 litoshis (Bitcoin: 294).
const dustThreshold = 2940

// estimateFee returns the fee in litoshis for a transaction with nInputs
// P2WPKH inputs and nOutputs P2WPKH outputs at feeRate sat/vB, rounding up.
func estimateFee(nInputs, nOutputs int, feeRate int64) int64 {
	vsizeTenths := int64(vsizeOverheadTenths + vsizeInputTenths*nInputs + vsizeOutputTenths*nOutputs)
	return (vsizeTenths*feeRate + 9) / 10 // ceil(vsize * feeRate)
}

// selectUTXOs picks UTXOs (largest first) until they cover amount plus the
// fee at feeRate sat/vB. It returns the selected UTXOs, the change value
// (0 when no change output should be created) and the fee. Change above
// dustThreshold gets its own output (the fee is recomputed with the extra
// output); change at or below dust is folded into the fee. An error is
// returned when the UTXOs cannot cover amount plus fee.
func selectUTXOs(utxos []utxo, amount, feeRate int64) (selected []utxo, change, fee int64, err error) {
	if amount <= 0 {
		return nil, 0, 0, fmt.Errorf("amount must be positive")
	}
	if feeRate <= 0 {
		return nil, 0, 0, fmt.Errorf("fee rate must be positive")
	}
	sorted := make([]utxo, len(utxos))
	copy(sorted, utxos)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].value > sorted[j].value })
	var sum int64
	for _, u := range sorted {
		if u.value <= 0 {
			continue
		}
		selected = append(selected, u)
		sum += u.value
		nIn := len(selected)
		// Option A: no change output.
		feeNoChange := estimateFee(nIn, 1, feeRate)
		if sum < amount+feeNoChange {
			continue
		}
		if remainder := sum - amount - feeNoChange; remainder <= dustThreshold {
			// No change output; the remainder goes to the fee.
			return selected, 0, sum - amount, nil
		}
		// Option B: a change output back to the wallet's own address.
		feeWithChange := estimateFee(nIn, 2, feeRate)
		if changeValue := sum - amount - feeWithChange; changeValue > dustThreshold {
			return selected, changeValue, feeWithChange, nil
		}
		// The change would be dust: skip the change output and fold the
		// remainder into the fee.
		return selected, 0, sum - amount, nil
	}
	return nil, 0, 0, fmt.Errorf("insufficient funds: confirmed utxos total %d litoshis, need %d plus fee", sum, amount)
}
