package dogecoin

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// This file implements Dogecoin's LEGACY (pre-segwit) transaction format and
// signature hash. Dogecoin never adopted segwit (the SEGWIT deployment in
// dogecoin/dogecoin src/chainparams.cpp has nTimeout = 0, i.e. disabled), so
// transactions serialize without marker/flag/witness and inputs are signed
// with the legacy sighash algorithm — a code path the bitcoin package does
// not have (it implements BIP-143 only).
//
// The algorithm mirrors Dogecoin Core exactly (dogecoin/dogecoin@master
// src/script/interpreter.cpp: SignatureHash + CTransactionSignatureSerializer,
// src/script/script.h: GetOp2, src/primitives/transaction.h: CTxOut::SetNull),
// verified 2026-12-30, and is pinned by the published Bitcoin Core pre-segwit
// test vectors in testdata/sighash.json (bitcoin/bitcoin src/test/data/
// sighash.json — the algorithm is identical).

// outpoint is a transaction output reference in serialization order: the
// 32-byte transaction hash little-endian (reversed relative to the display
// hex the API returns) plus the output index.
type outpoint struct {
	hash  [32]byte
	index uint32
}

// outpointFromTxid converts a display-order txid hex (as returned by the
// explorer API) and an output index into an outpoint.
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

// txInput is one transaction input. scriptSig holds the signature push and
// pubkey push set by signInput.
type txInput struct {
	outpoint  outpoint
	scriptSig []byte
	sequence  uint32
}

// txOutput is one transaction output; value is in koinu (base units).
type txOutput struct {
	value  int64
	script []byte
}

// transaction is a legacy Dogecoin transaction as this package builds it.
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

// serialize returns the LEGACY transaction serialization: version, varint
// vin, inputs, varint vout, outputs, locktime. There is NO segwit marker,
// flag, or witness data (Dogecoin has no segwit).
func (tx *transaction) serialize() []byte {
	var buf bytes.Buffer
	writeUint32LE(&buf, uint32(tx.version))
	writeVarint(&buf, uint64(len(tx.inputs)))
	for i := range tx.inputs {
		writeInput(&buf, &tx.inputs[i])
	}
	writeVarint(&buf, uint64(len(tx.outputs)))
	for i := range tx.outputs {
		writeOutput(&buf, &tx.outputs[i])
	}
	writeUint32LE(&buf, tx.locktime)
	return buf.Bytes()
}

// Signature hash types (dogecoin src/script/interpreter.h). Only SIGHASH_ALL
// is used for signing, but the full algorithm is implemented so the
// published Bitcoin Core pre-segwit vectors (which cover every hash type)
// pin it.
const (
	sighashAll          = 1
	sighashNone         = 2
	sighashSingle       = 3
	sighashAnyoneCanPay = 0x80
	sighashBaseMask     = 0x1f
	opPushData1         = 0x4c
	opPushData2         = 0x4d
	opPushData4         = 0x4e
	opCodeSeparator     = 0xab
)

// sighashOne is uint256::ONE in internal byte order (0x01 followed by 31
// zero bytes): the digest returned for an out-of-range input index or for
// SIGHASH_SINGLE when the input index has no corresponding output
// (dogecoin src/script/interpreter.cpp SignatureHash).
var sighashOne = [32]byte{1}

// getOp mirrors CScript::GetOp2 (dogecoin src/script/script.h): it parses
// one script instruction at pos and returns the opcode, the position after
// the whole instruction, and whether parsing succeeded. On failure next
// reflects the C++ iterator's partial advancement (past the opcode and any
// length bytes already read, but not past truncated push data), which
// serializeScriptCode relies on for bug compatibility.
func getOp(script []byte, pos int) (op byte, next int, ok bool) {
	if pos >= len(script) {
		return 0, pos, false
	}
	op = script[pos]
	next = pos + 1
	if op > opPushData4 {
		return op, next, true
	}
	var nSize uint64
	switch {
	case op < opPushData1:
		nSize = uint64(op)
	case op == opPushData1:
		if len(script)-next < 1 {
			return op, next, false
		}
		nSize = uint64(script[next])
		next++
	case op == opPushData2:
		if len(script)-next < 2 {
			return op, next, false
		}
		nSize = uint64(binary.LittleEndian.Uint16(script[next:]))
		next += 2
	default: // opPushData4
		if len(script)-next < 4 {
			return op, next, false
		}
		nSize = uint64(binary.LittleEndian.Uint32(script[next:]))
		next += 4
	}
	if uint64(len(script)-next) < nSize {
		return op, next, false
	}
	next += int(nSize)
	return op, next, true
}

// serializeScriptCode writes the scriptCode the way
// CTransactionSignatureSerializer::SerializeScriptCode does (dogecoin
// src/script/interpreter.cpp): a compactSize length of
// len(scriptCode) − (number of OP_CODESEPARATOR opcodes), followed by the
// script bytes with each OP_CODESEPARATOR opcode removed. OP_CODESEPARATORs
// inside pushed data are not counted (GetOp skips push operands). The
// behavior on scripts that fail to parse mid-way — including the case where
// fewer bytes are written than the compactSize announces — is reproduced
// exactly, because the published sighash vectors were generated by this
// code.
func serializeScriptCode(buf *bytes.Buffer, scriptCode []byte) {
	// First pass: count OP_CODESEPARATOR opcodes as GetOp parses them.
	nSeparators := 0
	for pos := 0; ; {
		op, next, ok := getOp(scriptCode, pos)
		pos = next
		if !ok {
			break
		}
		if op == opCodeSeparator {
			nSeparators++
		}
	}
	writeVarint(buf, uint64(len(scriptCode)-nSeparators))
	// Second pass: write the segments between OP_CODESEPARATOR opcodes.
	itBegin, it := 0, 0
	for {
		op, next, ok := getOp(scriptCode, it)
		it = next // the C++ iterator advances even when GetOp fails
		if !ok {
			break
		}
		if op == opCodeSeparator {
			buf.Write(scriptCode[itBegin : it-1]) // up to, excluding, the 0xab
			itBegin = it
		}
	}
	if itBegin != len(scriptCode) {
		buf.Write(scriptCode[itBegin:it])
	}
}

// legacySighash computes the pre-segwit (legacy) signature hash for the
// input at index nIn, mirroring dogecoin src/script/interpreter.cpp
// SignatureHash with SigVersion::BASE:
//
//   - nIn out of range, or SIGHASH_SINGLE with nIn >= len(outputs),
//     returns uint256::ONE;
//   - the preimage is the transaction serialized with: every input's
//     scriptSig blanked except input nIn's, which carries scriptCode
//     (OP_CODESEPARATORs removed); other inputs' sequences zeroed under
//     SIGHASH_NONE/SIGHASH_SINGLE; outputs dropped under SIGHASH_NONE, or
//     truncated to nIn+1 under SIGHASH_SINGLE with all but output nIn
//     replaced by a null CTxOut (value -1, empty script); only input nIn
//     serialized under SIGHASH_ANYONECANPAY;
//   - the 4-byte little-endian hashType is appended;
//   - the digest is SHA256d of the preimage.
//
// hashType is a signed 32-bit value; the bit tests match C++ int semantics.
func legacySighash(tx *transaction, scriptCode []byte, nIn int, hashType int64) [32]byte {
	if nIn < 0 || nIn >= len(tx.inputs) {
		return sighashOne
	}
	baseType := hashType & sighashBaseMask
	if baseType == sighashSingle && nIn >= len(tx.outputs) {
		return sighashOne
	}
	anyoneCanPay := hashType&sighashAnyoneCanPay != 0
	hashSingle := baseType == sighashSingle
	hashNone := baseType == sighashNone

	var buf bytes.Buffer
	writeUint32LE(&buf, uint32(tx.version))
	nInputs := len(tx.inputs)
	if anyoneCanPay {
		nInputs = 1
	}
	writeVarint(&buf, uint64(nInputs))
	for i := 0; i < nInputs; i++ {
		idx := i
		if anyoneCanPay {
			idx = nIn
		}
		in := &tx.inputs[idx]
		buf.Write(in.outpoint.hash[:])
		writeUint32LE(&buf, in.outpoint.index)
		if idx != nIn {
			writeVarint(&buf, 0) // blank out other inputs' scriptSigs
		} else {
			serializeScriptCode(&buf, scriptCode)
		}
		if idx != nIn && (hashSingle || hashNone) {
			writeUint32LE(&buf, 0) // let the others update at will
		} else {
			writeUint32LE(&buf, in.sequence)
		}
	}
	nOutputs := len(tx.outputs)
	if hashNone {
		nOutputs = 0
	} else if hashSingle {
		nOutputs = nIn + 1
	}
	writeVarint(&buf, uint64(nOutputs))
	for j := 0; j < nOutputs; j++ {
		if hashSingle && j != nIn {
			// Null CTxOut (CTxOut::SetNull): nValue = -1, empty script.
			writeUint64LE(&buf, 0xFFFFFFFFFFFFFFFF)
			writeVarint(&buf, 0)
		} else {
			writeOutput(&buf, &tx.outputs[j])
		}
	}
	writeUint32LE(&buf, tx.locktime)
	writeUint32LE(&buf, uint32(hashType)) // int32 little-endian
	return encoding.Hash256(buf.Bytes())
}

// signInput signs the input at index of tx — a legacy P2PKH input whose
// spent output pays to the key behind priv — with legacy SIGHASH_ALL, and
// sets the input's scriptSig to <push(DER signature || 0x01)> <push(compressed
// pubkey)>. scriptCode is the P2PKH scriptPubKey of the spent output.
func signInput(tx *transaction, index int, priv *secp256k1.PrivateKey, pubKey []byte, scriptCode []byte) error {
	if index < 0 || index >= len(tx.inputs) {
		return fmt.Errorf("input index %d out of range (0..%d)", index, len(tx.inputs)-1)
	}
	digest := legacySighash(tx, scriptCode, index, sighashAll)
	sig := ecdsa.Sign(priv, digest[:])
	der := sig.Serialize()
	sigWithType := make([]byte, 0, len(der)+1)
	sigWithType = append(sigWithType, der...)
	sigWithType = append(sigWithType, byte(sighashAll))
	// Both pushes are direct single-byte-length pushes: the DER signature
	// with hash type is at most 73 bytes (< 0x4c) and the compressed
	// pubkey is 33 bytes (0x21).
	scriptSig := make([]byte, 0, 2+len(sigWithType)+len(pubKey))
	scriptSig = append(scriptSig, byte(len(sigWithType)))
	scriptSig = append(scriptSig, sigWithType...)
	scriptSig = append(scriptSig, byte(len(pubKey)))
	scriptSig = append(scriptSig, pubKey...)
	tx.inputs[index].scriptSig = scriptSig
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

// parseTransaction parses a serialized transaction (legacy format, or
// segwit marker/flag format whose witness stacks are skipped) back into a
// transaction. It exists so tests can round-trip build→serialize→parse and
// verify broadcast payloads; the wallet itself only builds transactions.
func parseTransaction(raw []byte) (*transaction, error) {
	r := &byteReader{b: raw}
	tx := &transaction{}
	version, err := r.uint32()
	if err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	tx.version = int32(version)
	// Segwit marker 0x00 + nonzero flag: skip the flag and remember to
	// skip witness stacks after the outputs. Dogecoin never produces
	// these, but the published sighash vectors are parsed the same way
	// Bitcoin Core parses them (TX_WITH_WITNESS).
	segwit := false
	if b, err := r.peek(); err == nil && b == 0x00 {
		if flag, err := r.peekAt(1); err == nil && flag != 0x00 {
			r.pos += 2
			segwit = true
		}
	}
	nInputs, err := r.varint()
	if err != nil {
		return nil, fmt.Errorf("input count: %w", err)
	}
	for i := uint64(0); i < nInputs; i++ {
		var in txInput
		hash, err := r.bytes(32)
		if err != nil {
			return nil, fmt.Errorf("input %d prevhash: %w", i, err)
		}
		copy(in.outpoint.hash[:], hash)
		index, err := r.uint32()
		if err != nil {
			return nil, fmt.Errorf("input %d index: %w", i, err)
		}
		in.outpoint.index = index
		scriptLen, err := r.varint()
		if err != nil {
			return nil, fmt.Errorf("input %d script length: %w", i, err)
		}
		script, err := r.bytes(scriptLen)
		if err != nil {
			return nil, fmt.Errorf("input %d script: %w", i, err)
		}
		in.scriptSig = script
		seq, err := r.uint32()
		if err != nil {
			return nil, fmt.Errorf("input %d sequence: %w", i, err)
		}
		in.sequence = seq
		tx.inputs = append(tx.inputs, in)
	}
	nOutputs, err := r.varint()
	if err != nil {
		return nil, fmt.Errorf("output count: %w", err)
	}
	for i := uint64(0); i < nOutputs; i++ {
		value, err := r.uint64()
		if err != nil {
			return nil, fmt.Errorf("output %d value: %w", i, err)
		}
		scriptLen, err := r.varint()
		if err != nil {
			return nil, fmt.Errorf("output %d script length: %w", i, err)
		}
		script, err := r.bytes(scriptLen)
		if err != nil {
			return nil, fmt.Errorf("output %d script: %w", i, err)
		}
		tx.outputs = append(tx.outputs, txOutput{value: int64(value), script: script})
	}
	if segwit {
		for i := range tx.inputs {
			nItems, err := r.varint()
			if err != nil {
				return nil, fmt.Errorf("input %d witness count: %w", i, err)
			}
			for j := uint64(0); j < nItems; j++ {
				itemLen, err := r.varint()
				if err != nil {
					return nil, fmt.Errorf("input %d witness item length: %w", i, err)
				}
				if _, err := r.bytes(itemLen); err != nil {
					return nil, fmt.Errorf("input %d witness item: %w", i, err)
				}
			}
		}
	}
	locktime, err := r.uint32()
	if err != nil {
		return nil, fmt.Errorf("locktime: %w", err)
	}
	tx.locktime = locktime
	if r.pos != len(r.b) {
		return nil, fmt.Errorf("trailing %d bytes after locktime", len(r.b)-r.pos)
	}
	return tx, nil
}

// byteReader is a minimal cursor over a byte slice for parseTransaction.
type byteReader struct {
	b   []byte
	pos int
}

func (r *byteReader) peek() (byte, error) { return r.peekAt(0) }

func (r *byteReader) peekAt(off int) (byte, error) {
	if r.pos+off >= len(r.b) {
		return 0, fmt.Errorf("unexpected end of transaction")
	}
	return r.b[r.pos+off], nil
}

func (r *byteReader) bytes(n uint64) ([]byte, error) {
	if n > uint64(len(r.b)-r.pos) {
		return nil, fmt.Errorf("unexpected end of transaction (want %d bytes, have %d)", n, len(r.b)-r.pos)
	}
	out := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

func (r *byteReader) uint32() (uint32, error) {
	b, err := r.bytes(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b), nil
}

func (r *byteReader) uint64() (uint64, error) {
	b, err := r.bytes(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}

func (r *byteReader) varint() (uint64, error) {
	first, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	switch first[0] {
	case 0xFD:
		b, err := r.bytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.LittleEndian.Uint16(b)), nil
	case 0xFE:
		b, err := r.bytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.LittleEndian.Uint32(b)), nil
	case 0xFF:
		b, err := r.bytes(8)
		if err != nil {
			return 0, err
		}
		return binary.LittleEndian.Uint64(b), nil
	default:
		return uint64(first[0]), nil
	}
}

// Fee and dust constants, verified 2026-12-30 against Dogecoin Core
// (dogecoin/dogecoin@master):
//
//   - RECOMMENDED_MIN_TX_FEE = COIN/100 = 0.01 DOGE (src/policy/policy.h);
//     the wallet's DEFAULT_TRANSACTION_MINFEE and DEFAULT_FALLBACK_FEE both
//     derive from it (src/wallet/wallet.h), so 0.01 DOGE/kB = 1000 koinu
//     per byte is the verified default fee rate. It is 10x the node's
//     DEFAULT_MIN_RELAY_TX_FEE of 0.001 DOGE/kB (src/validation.h).
//   - The wallet's DEFAULT_DISCARD_THRESHOLD = COIN/100 = 0.01 DOGE =
//     1,000,000 koinu (src/wallet/wallet.h): outputs smaller than this are
//     rejected and smaller change is discarded to fee. The node's hard
//     dust limit is lower (DEFAULT_HARD_DUST_LIMIT = 100,000 koinu,
//     src/policy/policy.h; dust is a flat amount, not size-based —
//     CTxOut::IsDust in src/primitives/transaction.h), so the wallet
//     discard threshold is the conservative bound used here.
const (
	// feeRatePerByte is the fee rate in koinu per serialized byte
	// (0.01 DOGE/kB, the Dogecoin Core wallet default).
	feeRatePerByte = 1000
	// dustThreshold is the minimum output value in koinu (0.01 TDOGE,
	// the Dogecoin Core wallet discard threshold).
	dustThreshold = 1000000
)

// Serialized-size estimates for a legacy transaction spending P2PKH inputs
// and paying P2PKH outputs: 10 bytes of overhead (version, locktime, count
// varints), ~148 bytes per input (outpoint 36 + scriptSig length 1 + ~107
// scriptSig + sequence 4), 34 bytes per output (value 8 + script length 1 +
// 25-byte P2PKH script).
const (
	txOverheadBytes = 10
	txInputBytes    = 148
	txOutputBytes   = 34
)

// estimateFee returns the fee in koinu for a transaction with nInputs P2PKH
// inputs and nOutputs P2PKH outputs at the verified constant fee rate.
func estimateFee(nInputs, nOutputs int) int64 {
	size := txOverheadBytes + txInputBytes*nInputs + txOutputBytes*nOutputs
	return int64(size) * feeRatePerByte
}

// selectUTXOs picks UTXOs (largest first) until they cover amount plus the
// fee at the constant fee rate. It returns the selected UTXOs, the change
// value (0 when no change output should be created) and the fee. Change at
// or above dustThreshold gets its own output (the fee is recomputed with
// the extra output); smaller change is folded into the fee, mirroring the
// Dogecoin Core wallet's discard threshold. An error is returned when the
// UTXOs cannot cover amount plus fee.
func selectUTXOs(utxos []apiUTXO, amount int64) (selected []apiUTXO, change, fee int64, err error) {
	if amount <= 0 {
		return nil, 0, 0, fmt.Errorf("amount must be positive")
	}
	sorted := make([]apiUTXO, len(utxos))
	copy(sorted, utxos)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Value > sorted[j].Value })
	var sum int64
	for _, u := range sorted {
		if u.Value <= 0 {
			continue
		}
		selected = append(selected, u)
		sum += u.Value
		nIn := len(selected)
		// Option A: no change output.
		feeNoChange := estimateFee(nIn, 1)
		if sum < amount+feeNoChange {
			continue
		}
		if remainder := sum - amount - feeNoChange; remainder < dustThreshold {
			// No change output; the remainder goes to the fee.
			return selected, 0, sum - amount, nil
		}
		// Option B: a change output back to the wallet's own address.
		feeWithChange := estimateFee(nIn, 2)
		if changeValue := sum - amount - feeWithChange; changeValue >= dustThreshold {
			return selected, changeValue, feeWithChange, nil
		}
		// The change would be dust: skip the change output and fold the
		// remainder into the fee.
		return selected, 0, sum - amount, nil
	}
	return nil, 0, 0, fmt.Errorf("insufficient funds: confirmed utxos total %d koinu, need %d koinu plus fee", sum, amount)
}
