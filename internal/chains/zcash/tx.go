package zcash

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// sighash types (legacy script system encodings reused by ZIP-244).
const (
	sighashAll          = 0x01
	sighashNone         = 0x02
	sighashSingle       = 0x03
	sighashAnyoneCanPay = 0x80
)

// ZIP-317 fee parameters in effect on testnet at the current height
// (Revision 3 from NU8, with the Revision 2 marginal fee from ZIP-2009,
// active on testnet since height 4,465,026). Verified 2026-12-30 against
// the ZIP-317 text, ZIP-2009 and librustzcash's zip317.rs.
const (
	// marginalFee is the ZIP-317 conventional fee per logical action.
	marginalFee = 1000
	// graceActions is the ZIP-317 grace window.
	graceActions = 2
	// rev3InputBytesPerAction is the Revision 3 (NU8) legacy transparent
	// input bytes per logical action (150 before NU8).
	rev3InputBytesPerAction = 160
	// p2pkhStandardInputSize is the size charged per P2PKH input by the
	// reference wallet (librustzcash charges the standard size rather than
	// the exact serialized size, which is at most 149 bytes).
	p2pkhStandardInputSize = 150
	// p2pkhStandardOutputSize is the serialized size of a P2PKH output
	// (8 value + 1 script length + 25 script).
	p2pkhStandardOutputSize = 34
)

// dustThreshold is the dust limit for a legacy P2PKH output: zcashd's
// CTxOut::GetDustThreshold() = 3*floor(100*(34+148)/1000) = 54 zatoshis
// (policy.h ONE_THIRD_DUST_THRESHOLD_RATE = 100). Change at or below this
// is folded into the fee instead of creating a dust output.
const dustThreshold = 54

// outpoint is a transaction output reference in serialization order: the
// 32-byte transaction hash in internal byte order (the ZIP-244 txid digest
// bytes; the reverse of the displayed txid hex) plus the output index.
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
		op.hash[i] = b[31-i] // display hex is reversed digest order
	}
	op.index = index
	return op, nil
}

// txInput is one transparent transaction input.
type txInput struct {
	outpoint  outpoint
	scriptSig []byte
	sequence  uint32
}

// txOutput is one transparent transaction output; value is in zatoshis.
type txOutput struct {
	value        int64
	scriptPubKey []byte
}

// transaction is a v5 transaction as this package builds and parses it.
// Production transactions are transparent-only; shieldedRaw retains the
// parsed shielded section verbatim so parsed transactions round-trip.
type transaction struct {
	version      uint32 // 5
	versionGroup uint32 // 0x26A7270A
	branchID     uint32 // consensus branch ID of the target epoch
	lockTime     uint32
	expiryHeight uint32
	inputs       []txInput
	outputs      []txOutput
	// shieldedRaw is the raw bytes from nSpendsSapling to the end of the
	// transaction, as parsed. Nil for transactions built by this package,
	// which serialize the canonical empty shielded sections.
	shieldedRaw []byte
}

// spentCoin is the spent output data a ZIP-244 transparent sighash commits
// to: the coin's value and scriptPubKey.
type spentCoin struct {
	value        int64
	scriptPubKey []byte
}

// utxo is one spendable confirmed output of the wallet.
type utxo struct {
	txid         string
	vout         uint32
	value        int64
	scriptPubKey []byte
}

// writeCompactSize appends a Bitcoin compactSize unsigned integer.
func writeCompactSize(buf *bytes.Buffer, n uint64) {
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

// readCompactSize reads a compactSize unsigned integer from b at off,
// returning the value and the new offset.
func readCompactSize(b []byte, off int) (uint64, int, error) {
	if off >= len(b) {
		return 0, off, fmt.Errorf("compactSize: unexpected end of data")
	}
	n := b[off]
	switch n {
	case 0xFD:
		if off+3 > len(b) {
			return 0, off, fmt.Errorf("compactSize: truncated 0xFD")
		}
		return uint64(binary.LittleEndian.Uint16(b[off+1:])), off + 3, nil
	case 0xFE:
		if off+5 > len(b) {
			return 0, off, fmt.Errorf("compactSize: truncated 0xFE")
		}
		return uint64(binary.LittleEndian.Uint32(b[off+1:])), off + 5, nil
	case 0xFF:
		if off+9 > len(b) {
			return 0, off, fmt.Errorf("compactSize: truncated 0xFF")
		}
		return binary.LittleEndian.Uint64(b[off+1:]), off + 9, nil
	default:
		return uint64(n), off + 1, nil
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

// serializeOutput writes one transparent output (value + scriptPubKey).
func serializeOutput(buf *bytes.Buffer, o *txOutput) {
	writeUint64LE(buf, uint64(o.value))
	writeCompactSize(buf, uint64(len(o.scriptPubKey)))
	buf.Write(o.scriptPubKey)
}

// serializeInput writes one transparent input.
func serializeInput(buf *bytes.Buffer, in *txInput) {
	buf.Write(in.outpoint.hash[:])
	writeUint32LE(buf, in.outpoint.index)
	writeCompactSize(buf, uint64(len(in.scriptSig)))
	buf.Write(in.scriptSig)
	writeUint32LE(buf, in.sequence)
}

// serialize returns the full ZIP-225 v5 serialization. Transactions built
// by this package are transparent-only: the Sapling and Orchard sections
// are the canonical empty encodings (three zero compactSize counts, and no
// valueBalance/anchor/proof/signature fields, which are present only when
// the corresponding counts are nonzero).
func (tx *transaction) serialize() []byte {
	var buf bytes.Buffer
	writeUint32LE(&buf, tx.version|0x80000000) // fOverwintered flag
	writeUint32LE(&buf, tx.versionGroup)
	writeUint32LE(&buf, tx.branchID)
	writeUint32LE(&buf, tx.lockTime)
	writeUint32LE(&buf, tx.expiryHeight)
	writeCompactSize(&buf, uint64(len(tx.inputs)))
	for i := range tx.inputs {
		serializeInput(&buf, &tx.inputs[i])
	}
	writeCompactSize(&buf, uint64(len(tx.outputs)))
	for i := range tx.outputs {
		serializeOutput(&buf, &tx.outputs[i])
	}
	if tx.shieldedRaw != nil {
		buf.Write(tx.shieldedRaw)
	} else {
		buf.WriteByte(0x00) // nSpendsSapling = 0
		buf.WriteByte(0x00) // nOutputsSapling = 0
		buf.WriteByte(0x00) // nActionsOrchard = 0
	}
	return buf.Bytes()
}

// parseTransaction parses a serialized v5 transaction. The transparent
// fields are decoded into the struct; the shielded section (from
// nSpendsSapling onward) is retained verbatim in shieldedRaw so the
// transaction round-trips, and its length is validated against the
// ZIP-225 field sizes.
func parseTransaction(raw []byte) (*transaction, error) {
	tx := &transaction{}
	if len(raw) < 20 {
		return nil, fmt.Errorf("transaction too short (%d bytes)", len(raw))
	}
	header := binary.LittleEndian.Uint32(raw[0:4])
	if header&0x80000000 == 0 {
		return nil, fmt.Errorf("transaction is not overwintered")
	}
	tx.version = header & 0x7FFFFFFF
	tx.versionGroup = binary.LittleEndian.Uint32(raw[4:8])
	tx.branchID = binary.LittleEndian.Uint32(raw[8:12])
	tx.lockTime = binary.LittleEndian.Uint32(raw[12:16])
	tx.expiryHeight = binary.LittleEndian.Uint32(raw[16:20])
	off := 20

	nIn, off2, err := readCompactSize(raw, off)
	if err != nil {
		return nil, err
	}
	off = off2
	for i := uint64(0); i < nIn; i++ {
		if off+36 > len(raw) {
			return nil, fmt.Errorf("input %d: truncated outpoint", i)
		}
		var in txInput
		copy(in.outpoint.hash[:], raw[off:off+32])
		in.outpoint.index = binary.LittleEndian.Uint32(raw[off+32 : off+36])
		off += 36
		sl, off2, err := readCompactSize(raw, off)
		if err != nil {
			return nil, err
		}
		off = off2
		if off+int(sl)+4 > len(raw) {
			return nil, fmt.Errorf("input %d: truncated scriptSig", i)
		}
		in.scriptSig = append([]byte(nil), raw[off:off+int(sl)]...)
		off += int(sl)
		in.sequence = binary.LittleEndian.Uint32(raw[off : off+4])
		off += 4
		tx.inputs = append(tx.inputs, in)
	}

	nOut, off2, err := readCompactSize(raw, off)
	if err != nil {
		return nil, err
	}
	off = off2
	for i := uint64(0); i < nOut; i++ {
		if off+8 > len(raw) {
			return nil, fmt.Errorf("output %d: truncated value", i)
		}
		var o txOutput
		o.value = int64(binary.LittleEndian.Uint64(raw[off : off+8]))
		off += 8
		sl, off2, err := readCompactSize(raw, off)
		if err != nil {
			return nil, err
		}
		off = off2
		if off+int(sl) > len(raw) {
			return nil, fmt.Errorf("output %d: truncated scriptPubKey", i)
		}
		o.scriptPubKey = append([]byte(nil), raw[off:off+int(sl)]...)
		off += int(sl)
		tx.outputs = append(tx.outputs, o)
	}

	// Shielded section: validate lengths per ZIP-225 and retain verbatim.
	shieldStart := off
	nSpends, off2, err := readCompactSize(raw, off)
	if err != nil {
		return nil, err
	}
	off = off2
	if off+96*int(nSpends) > len(raw) {
		return nil, fmt.Errorf("sapling spends: truncated")
	}
	off += 96 * int(nSpends)
	nSapOut, off2, err := readCompactSize(raw, off)
	if err != nil {
		return nil, err
	}
	off = off2
	if off+756*int(nSapOut) > len(raw) {
		return nil, fmt.Errorf("sapling outputs: truncated")
	}
	off += 756 * int(nSapOut)
	hasSapling := nSpends+nSapOut > 0
	if hasSapling {
		if off+8 > len(raw) {
			return nil, fmt.Errorf("valueBalanceSapling: truncated")
		}
		off += 8
	}
	if nSpends > 0 {
		if off+32+192*int(nSpends)+64*int(nSpends) > len(raw) {
			return nil, fmt.Errorf("sapling spend proofs/sigs: truncated")
		}
		off += 32 + 192*int(nSpends) + 64*int(nSpends)
	}
	if off+192*int(nSapOut) > len(raw) {
		return nil, fmt.Errorf("sapling output proofs: truncated")
	}
	off += 192 * int(nSapOut)
	if hasSapling {
		if off+64 > len(raw) {
			return nil, fmt.Errorf("bindingSigSapling: truncated")
		}
		off += 64
	}
	nOrchard, off2, err := readCompactSize(raw, off)
	if err != nil {
		return nil, err
	}
	off = off2
	if nOrchard > 0 {
		if off+820*int(nOrchard)+1+8+32 > len(raw) {
			return nil, fmt.Errorf("orchard actions: truncated")
		}
		off += 820*int(nOrchard) + 1 + 8 + 32
		proofsLen, off2, err := readCompactSize(raw, off)
		if err != nil {
			return nil, err
		}
		off = off2
		if off+int(proofsLen)+64*int(nOrchard)+64 > len(raw) {
			return nil, fmt.Errorf("orchard proofs/sigs: truncated")
		}
		off += int(proofsLen) + 64*int(nOrchard) + 64
	}
	if off != len(raw) {
		return nil, fmt.Errorf("transaction has %d trailing bytes", len(raw)-off)
	}
	tx.shieldedRaw = append([]byte(nil), raw[shieldStart:]...)
	return tx, nil
}

// --- ZIP-244 digests ---

// personalization returns the 16-byte BLAKE2b personalization for s,
// zero-padded. It panics if s is longer than 16 bytes (a programming
// error: all ZIP-244 personalization strings are exactly 16 bytes or
// built to be).
func personalization(s string) [16]byte {
	var p [16]byte
	if len(s) > 16 {
		panic("zcash: personalization string longer than 16 bytes: " + s)
	}
	copy(p[:], s)
	return p
}

// txHashPersonalization returns "ZcashTxHash_" || branchID-LE, the
// personalization of the ZIP-244 txid and signature digest top hash.
func txHashPersonalization(branchID uint32) [16]byte {
	var p [16]byte
	copy(p[:], "ZcashTxHash_")
	binary.LittleEndian.PutUint32(p[12:16], branchID)
	return p
}

// hashPersonalized is BLAKE2b-256 over the concatenation of parts with the
// given personalization.
func hashPersonalized(personal [16]byte, parts ...[]byte) [32]byte {
	var all []byte
	for _, p := range parts {
		all = append(all, p...)
	}
	return blake2b256Personal(personal, all)
}

// headerDigest is the ZIP-244 T.1/S.1 header digest.
func headerDigest(version, versionGroup, branchID, lockTime, expiryHeight uint32) [32]byte {
	var b [20]byte
	binary.LittleEndian.PutUint32(b[0:4], version|0x80000000)
	binary.LittleEndian.PutUint32(b[4:8], versionGroup)
	binary.LittleEndian.PutUint32(b[8:12], branchID)
	binary.LittleEndian.PutUint32(b[12:16], lockTime)
	binary.LittleEndian.PutUint32(b[16:20], expiryHeight)
	return hashPersonalized(personalization("ZTxIdHeadersHash"), b[:])
}

// prevoutsDigest is the ZIP-244 T.2a prevouts digest over all inputs.
func prevoutsDigest(inputs []txInput) [32]byte {
	var buf bytes.Buffer
	for i := range inputs {
		buf.Write(inputs[i].outpoint.hash[:])
		writeUint32LE(&buf, inputs[i].outpoint.index)
	}
	return hashPersonalized(personalization("ZTxIdPrevoutHash"), buf.Bytes())
}

// sequenceDigest is the ZIP-244 T.2b sequence digest over all inputs.
func sequenceDigest(inputs []txInput) [32]byte {
	var buf bytes.Buffer
	for i := range inputs {
		writeUint32LE(&buf, inputs[i].sequence)
	}
	return hashPersonalized(personalization("ZTxIdSequencHash"), buf.Bytes())
}

// outputsDigest is the ZIP-244 T.2c outputs digest over all outputs.
func outputsDigest(outputs []txOutput) [32]byte {
	var buf bytes.Buffer
	for i := range outputs {
		serializeOutput(&buf, &outputs[i])
	}
	return hashPersonalized(personalization("ZTxIdOutputsHash"), buf.Bytes())
}

// transparentDigest is the ZIP-244 T.2 transparent digest. With no
// transparent inputs or outputs it is the personalized hash of the empty
// byte array.
func transparentDigest(inputs []txInput, outputs []txOutput) [32]byte {
	if len(inputs)+len(outputs) == 0 {
		return hashPersonalized(personalization("ZTxIdTranspaHash"), []byte{})
	}
	p := prevoutsDigest(inputs)
	q := sequenceDigest(inputs)
	o := outputsDigest(outputs)
	return hashPersonalized(personalization("ZTxIdTranspaHash"), p[:], q[:], o[:])
}

// emptySaplingDigest is the ZIP-244 T.3 sapling digest of a transaction
// with no Sapling spends or outputs.
func emptySaplingDigest() [32]byte {
	return hashPersonalized(personalization("ZTxIdSaplingHash"), []byte{})
}

// emptyOrchardDigest is the ZIP-244 T.4 orchard digest of a transaction
// with no Orchard actions.
func emptyOrchardDigest() [32]byte {
	return hashPersonalized(personalization("ZTxIdOrchardHash"), []byte{})
}

// digestTreeTop is the ZIP-244 top hash ("ZcashTxHash_" || branchID) over
// the four branch digests; it is both the txid digest and, with the
// transparent signature digest substituted, the signature digest.
func digestTreeTop(branchID uint32, header, transparent, sapling, orchard [32]byte) [32]byte {
	return hashPersonalized(txHashPersonalization(branchID), header[:], transparent[:], sapling[:], orchard[:])
}

// headerDigestOf returns the header digest of tx.
func (tx *transaction) headerDigest() [32]byte {
	return headerDigest(tx.version, tx.versionGroup, tx.branchID, tx.lockTime, tx.expiryHeight)
}

// txidDigest returns the ZIP-244 txid digest of a transparent-only
// transaction (empty Sapling and Orchard digests).
func (tx *transaction) txidDigest() [32]byte {
	h := tx.headerDigest()
	t := transparentDigest(tx.inputs, tx.outputs)
	s := emptySaplingDigest()
	o := emptyOrchardDigest()
	return digestTreeTop(tx.branchID, h, t, s, o)
}

// txid returns the display-order transaction ID: the ZIP-244 txid digest
// in reversed byte order, hex-encoded (the uint256 display convention,
// verified against the live chain).
func (tx *transaction) txid() string {
	d := tx.txidDigest()
	var rev [32]byte
	for i := 0; i < 32; i++ {
		rev[i] = d[31-i]
	}
	return encoding.HexEncode(rev[:])
}

// isCoinbase reports whether tx is a coinbase transaction (one input
// spending the null outpoint).
func (tx *transaction) isCoinbase() bool {
	return len(tx.inputs) == 1 &&
		tx.inputs[0].outpoint.hash == ([32]byte{}) &&
		tx.inputs[0].outpoint.index == 0xFFFFFFFF
}

// transparentSigDigest is the ZIP-244 S.2 transparent signature digest.
// index is the input being signed; index < 0 produces the shielded-style
// digest (empty txin commitment, hash type SIGHASH_ALL), used for Sapling
// spends and Orchard actions. spent holds the value and scriptPubKey of
// every spent coin, in input order. hashType is one of the SIGHASH_*
// encodings.
func transparentSigDigest(tx *transaction, hashType byte, index int, spent []spentCoin) [32]byte {
	// Coinbase transactions and transactions without transparent inputs
	// use the T.2 transparent digest (ZIP-244 S.2).
	if tx.isCoinbase() || len(tx.inputs) == 0 {
		return transparentDigest(tx.inputs, tx.outputs)
	}
	anyone := hashType&sighashAnyoneCanPay != 0
	base := hashType & 0x1F

	var buf bytes.Buffer
	buf.WriteByte(hashType)

	// S.2b prevouts_sig_digest.
	if !anyone {
		d := prevoutsDigest(tx.inputs)
		buf.Write(d[:])
	} else {
		d := hashPersonalized(personalization("ZTxIdPrevoutHash"), []byte{})
		buf.Write(d[:])
	}
	// S.2c amounts_sig_digest.
	if !anyone {
		var amounts bytes.Buffer
		for _, c := range spent {
			writeUint64LE(&amounts, uint64(c.value))
		}
		d := hashPersonalized(personalization("ZTxTrAmountsHash"), amounts.Bytes())
		buf.Write(d[:])
	} else {
		d := hashPersonalized(personalization("ZTxTrAmountsHash"), []byte{})
		buf.Write(d[:])
	}
	// S.2d scriptpubkeys_sig_digest.
	if !anyone {
		var scripts bytes.Buffer
		for _, c := range spent {
			writeCompactSize(&scripts, uint64(len(c.scriptPubKey)))
			scripts.Write(c.scriptPubKey)
		}
		d := hashPersonalized(personalization("ZTxTrScriptsHash"), scripts.Bytes())
		buf.Write(d[:])
	} else {
		d := hashPersonalized(personalization("ZTxTrScriptsHash"), []byte{})
		buf.Write(d[:])
	}
	// S.2e sequence_sig_digest.
	if !anyone {
		d := sequenceDigest(tx.inputs)
		buf.Write(d[:])
	} else {
		d := hashPersonalized(personalization("ZTxIdSequencHash"), []byte{})
		buf.Write(d[:])
	}
	// S.2f outputs_sig_digest.
	switch {
	case base != sighashSingle && base != sighashNone:
		d := outputsDigest(tx.outputs)
		buf.Write(d[:])
	case base == sighashSingle && index >= 0 && index < len(tx.outputs):
		var one bytes.Buffer
		serializeOutput(&one, &tx.outputs[index])
		d := hashPersonalized(personalization("ZTxIdOutputsHash"), one.Bytes())
		buf.Write(d[:])
	default:
		d := hashPersonalized(personalization("ZTxIdOutputsHash"), []byte{})
		buf.Write(d[:])
	}
	// S.2g txin_sig_digest.
	if index >= 0 {
		var tin bytes.Buffer
		in := &tx.inputs[index]
		tin.Write(in.outpoint.hash[:])
		writeUint32LE(&tin, in.outpoint.index)
		writeUint64LE(&tin, uint64(spent[index].value))
		writeCompactSize(&tin, uint64(len(spent[index].scriptPubKey)))
		tin.Write(spent[index].scriptPubKey)
		writeUint32LE(&tin, in.sequence)
		d := hashPersonalized(personalization("Zcash___TxInHash"), tin.Bytes())
		buf.Write(d[:])
	} else {
		d := hashPersonalized(personalization("Zcash___TxInHash"), []byte{})
		buf.Write(d[:])
	}
	return hashPersonalized(personalization("ZTxIdTranspaHash"), buf.Bytes())
}

// signatureDigest is the ZIP-244 signature digest for the transparent
// input at index (index < 0 for the shielded-style digest). sapling and
// orchard are the transaction's T.3/T.4 digests — the empty digests for
// the transparent-only transactions this package builds.
func signatureDigest(tx *transaction, hashType byte, index int, spent []spentCoin, sapling, orchard [32]byte) [32]byte {
	h := tx.headerDigest()
	t := transparentSigDigest(tx, hashType, index, spent)
	return digestTreeTop(tx.branchID, h, t, sapling, orchard)
}

// signInput signs the transparent input at index of tx (SIGHASH_ALL) with
// priv and sets its scriptSig to <sig DER || 0x01> <compressed pubkey>.
// spent holds the value and scriptPubKey of every spent coin, in input
// order; the transaction must be transparent-only (empty Sapling and
// Orchard digests).
func signInput(tx *transaction, index int, priv *secp256k1.PrivateKey, pubKey []byte, spent []spentCoin) error {
	if index < 0 || index >= len(tx.inputs) {
		return fmt.Errorf("input index %d out of range (0..%d)", index, len(tx.inputs)-1)
	}
	if len(spent) != len(tx.inputs) {
		return fmt.Errorf("spent coin count %d does not match input count %d", len(spent), len(tx.inputs))
	}
	digest := signatureDigest(tx, sighashAll, index, spent, emptySaplingDigest(), emptyOrchardDigest())
	sig := ecdsa.Sign(priv, digest[:])
	der := sig.Serialize()
	sigWithType := make([]byte, 0, len(der)+1)
	sigWithType = append(sigWithType, der...)
	sigWithType = append(sigWithType, sighashAll)
	// scriptSig = push(sigWithType) || push(pubKey); both pushes are
	// single-byte length prefixed (<= 75 bytes).
	scriptSig := make([]byte, 0, 1+len(sigWithType)+1+len(pubKey))
	scriptSig = append(scriptSig, byte(len(sigWithType)))
	scriptSig = append(scriptSig, sigWithType...)
	scriptSig = append(scriptSig, byte(len(pubKey)))
	scriptSig = append(scriptSig, pubKey...)
	tx.inputs[index].scriptSig = scriptSig
	return nil
}

// --- ZIP-317 fee and coin selection ---

// ceilDiv returns ceil(a/b) for positive b.
func ceilDiv(a, b int64) int64 {
	return (a + b - 1) / b
}

// zip317Fee returns the ZIP-317 conventional fee in zatoshis for a
// transparent-only transaction with nInputs P2PKH inputs and nOutputs
// P2PKH outputs, at the current testnet height (Revision 3 parameters:
// 160 legacy input bytes per action from NU8, 34 bytes per output action,
// marginal fee 1000 zatoshis, grace window 2 actions). Following the
// reference wallet (librustzcash), each P2PKH input is charged the
// standard 150 bytes rather than its exact serialized size.
func zip317Fee(nInputs, nOutputs int) int64 {
	inActions := ceilDiv(int64(nInputs)*p2pkhStandardInputSize, rev3InputBytesPerAction)
	outActions := ceilDiv(int64(nOutputs)*p2pkhStandardOutputSize, p2pkhStandardOutputSize)
	actions := inActions
	if outActions > actions {
		actions = outActions
	}
	if actions < graceActions {
		actions = graceActions
	}
	return marginalFee * actions
}

// selectUTXOs picks UTXOs (largest first) until they cover amount plus
// the ZIP-317 conventional fee. It returns the selected UTXOs, the change
// value (0 when no change output should be created) and the fee actually
// paid. Change above dustThreshold gets its own output; smaller change is
// folded into the fee. An error is returned when the UTXOs cannot cover
// amount plus fee.
func selectUTXOs(utxos []utxo, amount int64) (selected []utxo, change, fee int64, err error) {
	if amount <= 0 {
		return nil, 0, 0, fmt.Errorf("amount must be positive")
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
		// Option A: a change output back to the wallet.
		feeWithChange := zip317Fee(nIn, 2)
		if sum >= amount+feeWithChange {
			if c := sum - amount - feeWithChange; c > dustThreshold {
				return selected, c, feeWithChange, nil
			}
		}
		// Option B: no change output; the remainder goes to the fee.
		feeNoChange := zip317Fee(nIn, 1)
		if sum >= amount+feeNoChange {
			return selected, 0, sum - amount, nil
		}
	}
	return nil, 0, 0, fmt.Errorf("insufficient funds: confirmed utxos total %d zat, need %d zat plus fee", sum, amount)
}
