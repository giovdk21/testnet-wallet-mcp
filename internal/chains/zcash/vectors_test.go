package zcash

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// This file verifies the package's ZIP-244 digest and ZIP-225 serialization
// code against the official test vectors published in the
// zcash/zcash-test-vectors repository (test-vectors/json/zip_0244.json and
// test-vectors/json/transaction_v5.json, fetched 2026-12-30; data tables in
// vectors_data_test.go). The ZIP-244 and ZIP-225 texts themselves contain no
// test vectors; this repository is the primary source.
//
// The vectors include transactions with Sapling and Orchard components, so
// verifying them requires the T.3/T.4 shielded digests and the authorizing
// data commitment. Those are test-only helpers below (a direct port of the
// reference generator zcash_test_vectors/transaction_hash.py); the package
// itself only ever builds transparent-only transactions, whose shielded
// digests are the empty personalised hashes.
//
// Vector digest columns are forward-hex of the digest bytes; the displayed
// txid on the chain is the reversed digest (verified against the live
// testnet chain on 2026-12-30).

// shieldedData is the test-only decode of a v5 transaction's shielded
// section (from nSpendsSapling to the end).
type shieldedData struct {
	spends []struct {
		cv, nullifier, rk []byte
	}
	outputs []struct {
		cv, cmu, epk, enc, outc []byte
	}
	valueBalanceSapling int64
	hasSapling          bool
	anchorSapling       []byte
	spendProofs         []byte // concatenated 192-byte proofs
	spendAuthSigs       []byte // concatenated 64-byte signatures
	outputProofs        []byte // concatenated 192-byte proofs
	bindingSigSapling   []byte
	actions             []struct {
		cv, nullifier, rk, cmx, epk, enc, outc []byte
	}
	flagsOrchard         byte
	valueBalanceOrchard  int64
	anchorOrchard        []byte
	proofsOrchard        []byte
	spendAuthSigsOrchard []byte // concatenated 64-byte signatures
	bindingSigOrchard    []byte
}

// parseShielded decodes the shielded section of raw, which must start at
// shieldStart (len(raw)-len(tx.shieldedRaw) for a package-parsed tx).
func parseShielded(t *testing.T, raw []byte, shieldStart int) *shieldedData {
	t.Helper()
	sd := &shieldedData{}
	off := shieldStart
	readCS := func() uint64 {
		n, next, err := readCompactSize(raw, off)
		if err != nil {
			t.Fatalf("parseShielded: %v", err)
		}
		off = next
		return n
	}
	take := func(n int) []byte {
		if off+n > len(raw) {
			t.Fatalf("parseShielded: truncated at off %d taking %d (len %d)", off, n, len(raw))
		}
		b := raw[off : off+n]
		off += n
		return b
	}
	nSpends := readCS()
	for i := uint64(0); i < nSpends; i++ {
		cv := take(32)
		nullifier := take(32)
		rk := take(32)
		sd.spends = append(sd.spends, struct {
			cv, nullifier, rk []byte
		}{cv, nullifier, rk})
	}
	nOutputs := readCS()
	for i := uint64(0); i < nOutputs; i++ {
		cv := take(32)
		cmu := take(32)
		epk := take(32)
		enc := take(580)
		outc := take(80)
		sd.outputs = append(sd.outputs, struct {
			cv, cmu, epk, enc, outc []byte
		}{cv, cmu, epk, enc, outc})
	}
	sd.hasSapling = nSpends+nOutputs > 0
	if sd.hasSapling {
		sd.valueBalanceSapling = int64(binary.LittleEndian.Uint64(take(8)))
	}
	if nSpends > 0 {
		sd.anchorSapling = take(32)
		sd.spendProofs = take(192 * int(nSpends))
		sd.spendAuthSigs = take(64 * int(nSpends))
	}
	sd.outputProofs = take(192 * int(nOutputs))
	if sd.hasSapling {
		sd.bindingSigSapling = take(64)
	}
	nActions := readCS()
	for i := uint64(0); i < nActions; i++ {
		cv := take(32)
		nullifier := take(32)
		rk := take(32)
		cmx := take(32)
		epk := take(32)
		enc := take(580)
		outc := take(80)
		sd.actions = append(sd.actions, struct {
			cv, nullifier, rk, cmx, epk, enc, outc []byte
		}{cv, nullifier, rk, cmx, epk, enc, outc})
	}
	if nActions > 0 {
		sd.flagsOrchard = take(1)[0]
		sd.valueBalanceOrchard = int64(binary.LittleEndian.Uint64(take(8)))
		sd.anchorOrchard = take(32)
		proofsLen := readCS()
		sd.proofsOrchard = take(int(proofsLen))
		sd.spendAuthSigsOrchard = take(64 * int(nActions))
		sd.bindingSigOrchard = take(64)
	}
	if off != len(raw) {
		t.Fatalf("parseShielded: ended at %d, raw len %d", off, len(raw))
	}
	return sd
}

// fullSaplingDigest is the ZIP-244 T.3 sapling digest including shielded
// components (test-only; production transactions use emptySaplingDigest).
func fullSaplingDigest(sd *shieldedData) [32]byte {
	if !sd.hasSapling {
		return emptySaplingDigest()
	}
	var spendsDigest [32]byte
	if len(sd.spends) > 0 {
		var nullifiers []byte
		for _, s := range sd.spends {
			nullifiers = append(nullifiers, s.nullifier...)
		}
		compact := hashPersonalized(personalization("ZTxIdSSpendCHash"), nullifiers)
		var nc bytes.Buffer
		for _, s := range sd.spends {
			nc.Write(s.cv)
			nc.Write(sd.anchorSapling)
			nc.Write(s.rk)
		}
		noncompact := hashPersonalized(personalization("ZTxIdSSpendNHash"), nc.Bytes())
		spendsDigest = hashPersonalized(personalization("ZTxIdSSpendsHash"), compact[:], noncompact[:])
	} else {
		spendsDigest = hashPersonalized(personalization("ZTxIdSSpendsHash"), []byte{})
	}
	var outputsDigest [32]byte
	if len(sd.outputs) > 0 {
		var compactIn, memosIn, ncIn bytes.Buffer
		for _, o := range sd.outputs {
			compactIn.Write(o.cmu)
			compactIn.Write(o.epk)
			compactIn.Write(o.enc[:52])
			memosIn.Write(o.enc[52:564])
			ncIn.Write(o.cv)
			ncIn.Write(o.enc[564:])
			ncIn.Write(o.outc)
		}
		compact := hashPersonalized(personalization("ZTxIdSOutC__Hash"), compactIn.Bytes())
		memos := hashPersonalized(personalization("ZTxIdSOutM__Hash"), memosIn.Bytes())
		noncompact := hashPersonalized(personalization("ZTxIdSOutN__Hash"), ncIn.Bytes())
		outputsDigest = hashPersonalized(personalization("ZTxIdSOutputHash"), compact[:], memos[:], noncompact[:])
	} else {
		outputsDigest = hashPersonalized(personalization("ZTxIdSOutputHash"), []byte{})
	}
	var vb [8]byte
	binary.LittleEndian.PutUint64(vb[:], uint64(sd.valueBalanceSapling))
	return hashPersonalized(personalization("ZTxIdSaplingHash"), spendsDigest[:], outputsDigest[:], vb[:])
}

// fullOrchardDigest is the ZIP-244 T.4 orchard digest including actions
// (test-only; production transactions use emptyOrchardDigest).
func fullOrchardDigest(sd *shieldedData) [32]byte {
	if len(sd.actions) == 0 {
		return emptyOrchardDigest()
	}
	var compactIn, memosIn, ncIn bytes.Buffer
	for _, a := range sd.actions {
		compactIn.Write(a.nullifier)
		compactIn.Write(a.cmx)
		compactIn.Write(a.epk)
		compactIn.Write(a.enc[:52])
		memosIn.Write(a.enc[52:564])
		ncIn.Write(a.cv)
		ncIn.Write(a.rk)
		ncIn.Write(a.enc[564:])
		ncIn.Write(a.outc)
	}
	compact := hashPersonalized(personalization("ZTxIdOrcActCHash"), compactIn.Bytes())
	memos := hashPersonalized(personalization("ZTxIdOrcActMHash"), memosIn.Bytes())
	noncompact := hashPersonalized(personalization("ZTxIdOrcActNHash"), ncIn.Bytes())
	var flags [1]byte
	flags[0] = sd.flagsOrchard
	var vb [8]byte
	binary.LittleEndian.PutUint64(vb[:], uint64(sd.valueBalanceOrchard))
	return hashPersonalized(personalization("ZTxIdOrchardHash"),
		compact[:], memos[:], noncompact[:], flags[:], vb[:], sd.anchorOrchard)
}

// fullAuthDigest is the ZIP-244 authorizing data commitment (test-only).
func fullAuthDigest(tx *transaction, sd *shieldedData) [32]byte {
	// A.1 transparent_scripts_digest.
	var scripts bytes.Buffer
	for i := range tx.inputs {
		writeCompactSize(&scripts, uint64(len(tx.inputs[i].scriptSig)))
		scripts.Write(tx.inputs[i].scriptSig)
	}
	tsd := hashPersonalized(personalization("ZTxAuthTransHash"), scripts.Bytes())
	// A.2 sapling_auth_digest.
	var sad [32]byte
	if sd.hasSapling {
		var b bytes.Buffer
		b.Write(sd.spendProofs)
		b.Write(sd.spendAuthSigs)
		b.Write(sd.outputProofs)
		b.Write(sd.bindingSigSapling)
		sad = hashPersonalized(personalization("ZTxAuthSapliHash"), b.Bytes())
	} else {
		sad = hashPersonalized(personalization("ZTxAuthSapliHash"), []byte{})
	}
	// A.3 orchard_auth_digest.
	var oad [32]byte
	if len(sd.actions) > 0 {
		var b bytes.Buffer
		b.Write(sd.proofsOrchard)
		b.Write(sd.spendAuthSigsOrchard)
		b.Write(sd.bindingSigOrchard)
		oad = hashPersonalized(personalization("ZTxAuthOrchaHash"), b.Bytes())
	} else {
		oad = hashPersonalized(personalization("ZTxAuthOrchaHash"), []byte{})
	}
	// Top hash: "ZTxAuthHash_" || branchID-LE.
	var p [16]byte
	copy(p[:], "ZTxAuthHash_")
	binary.LittleEndian.PutUint32(p[12:16], tx.branchID)
	return hashPersonalized(p, tsd[:], sad[:], oad[:])
}

// fullTxidDigest computes the txid digest of a parsed vector transaction
// using its real shielded digests.
func fullTxidDigest(tx *transaction, sd *shieldedData) [32]byte {
	h := tx.headerDigest()
	tr := transparentDigest(tx.inputs, tx.outputs)
	sap := fullSaplingDigest(sd)
	orc := fullOrchardDigest(sd)
	return digestTreeTop(tx.branchID, h, tr, sap, orc)
}

// digestHex returns the forward hex of a digest.
func digestHex(d [32]byte) string {
	return hex.EncodeToString(d[:])
}

// mustUnhex decodes hex or fails the test.
func mustUnhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// TestZIP244Vectors verifies the package's digest code against all ten
// official ZIP-244 vectors: txid digest, authorizing data commitment,
// shielded signature digest and every transparent sighash variant.
func TestZIP244Vectors(t *testing.T) {
	for i, v := range zip244Vectors {
		raw := mustUnhex(t, v.tx)
		tx, err := parseTransaction(raw)
		if err != nil {
			t.Fatalf("vector %d: parse: %v", i, err)
		}
		sd := parseShielded(t, raw, len(raw)-len(tx.shieldedRaw))

		spent := make([]spentCoin, len(v.amounts))
		for j := range v.amounts {
			spent[j] = spentCoin{value: v.amounts[j], scriptPubKey: mustUnhex(t, v.scriptPubKeys[j])}
		}
		if len(spent) != len(tx.inputs) && v.transparentInput >= 0 {
			t.Fatalf("vector %d: %d spent coins for %d inputs", i, len(spent), len(tx.inputs))
		}
		sap := fullSaplingDigest(sd)
		orc := fullOrchardDigest(sd)

		// TxId digest (forward hex per the vector file convention).
		if got := digestHex(fullTxidDigest(tx, sd)); got != v.txid {
			t.Errorf("vector %d: txid digest = %s, want %s", i, got, v.txid)
		}
		// Authorizing data commitment.
		if got := digestHex(fullAuthDigest(tx, sd)); got != v.authDigest {
			t.Errorf("vector %d: auth digest = %s, want %s", i, got, v.authDigest)
		}
		// Shielded signature digest (SIGHASH_ALL, no txin commitment).
		shielded := signatureDigest(tx, sighashAll, -1, spent, sap, orc)
		if got := digestHex(shielded); got != v.sighashShielded {
			t.Errorf("vector %d: sighash_shielded = %s, want %s", i, got, v.sighashShielded)
		}
		// Transparent sighash variants for the vector's chosen input.
		if v.transparentInput >= 0 {
			idx := v.transparentInput
			cases := []struct {
				name string
				ht   byte
				want string
			}{
				{"sighash_all", sighashAll, v.sighashAll},
				{"sighash_none", sighashNone, v.sighashNone},
				{"sighash_single", sighashSingle, v.sighashSingle},
				{"sighash_all_anyone", sighashAll | sighashAnyoneCanPay, v.sighashAllAnyone},
				{"sighash_none_anyone", sighashNone | sighashAnyoneCanPay, v.sighashNoneAnyone},
				{"sighash_single_anyone", sighashSingle | sighashAnyoneCanPay, v.sighashSingleAnyone},
			}
			for _, c := range cases {
				if c.want == "" {
					continue // vector has no value for this variant
				}
				got := signatureDigest(tx, c.ht, idx, spent, sap, orc)
				if digestHex(got) != c.want {
					t.Errorf("vector %d: %s = %x, want %s", i, c.name, got, c.want)
				}
			}
		}
	}
}

// TestZIP225Vectors verifies the package's v5 parser/serializer against all
// ten official ZIP-225 transaction vectors: structural fields, exact byte
// round-trip, and the txid digest.
func TestZIP225Vectors(t *testing.T) {
	for i, v := range zip225Vectors {
		raw := mustUnhex(t, v.tx)
		tx, err := parseTransaction(raw)
		if err != nil {
			t.Fatalf("vector %d: parse: %v", i, err)
		}
		if tx.version != v.version {
			t.Errorf("vector %d: version = %d, want %d", i, tx.version, v.version)
		}
		if tx.versionGroup != v.versionGroup {
			t.Errorf("vector %d: versionGroup = %#x, want %#x", i, tx.versionGroup, v.versionGroup)
		}
		if tx.branchID != v.branchID {
			t.Errorf("vector %d: branchID = %#x, want %#x", i, tx.branchID, v.branchID)
		}
		if tx.lockTime != v.lockTime {
			t.Errorf("vector %d: lockTime = %d, want %d", i, tx.lockTime, v.lockTime)
		}
		if tx.expiryHeight != v.expiryHeight {
			t.Errorf("vector %d: expiryHeight = %d, want %d", i, tx.expiryHeight, v.expiryHeight)
		}
		if len(tx.inputs) != v.txInCount {
			t.Errorf("vector %d: txInCount = %d, want %d", i, len(tx.inputs), v.txInCount)
		}
		if len(tx.outputs) != v.txOutCount {
			t.Errorf("vector %d: txOutCount = %d, want %d", i, len(tx.outputs), v.txOutCount)
		}
		sd := parseShielded(t, raw, len(raw)-len(tx.shieldedRaw))
		if len(sd.spends) != v.nSpendsSapling {
			t.Errorf("vector %d: nSpendsSapling = %d, want %d", i, len(sd.spends), v.nSpendsSapling)
		}
		if len(sd.outputs) != v.nOutputsSapling {
			t.Errorf("vector %d: nOutputsSapling = %d, want %d", i, len(sd.outputs), v.nOutputsSapling)
		}
		if len(sd.actions) != v.nActionsOrchard {
			t.Errorf("vector %d: nActionsOrchard = %d, want %d", i, len(sd.actions), v.nActionsOrchard)
		}
		// Exact byte round-trip.
		if got := tx.serialize(); !bytes.Equal(got, raw) {
			t.Errorf("vector %d: serialize(parse(raw)) != raw (%d vs %d bytes)", i, len(got), len(raw))
		}
		// TxId digest with the real shielded digests (forward hex).
		if got := digestHex(fullTxidDigest(tx, sd)); got != v.txid {
			t.Errorf("vector %d: txid digest = %s, want %s", i, got, v.txid)
		}
	}
}
