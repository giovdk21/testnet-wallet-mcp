package zcash

import (
	"encoding/hex"
	"testing"
)

// TestProductionConfigVector pins the production configuration (NU8 branch
// ID 0x42E13092, ZIP-225 v5 group, transparent-only) against an independently
// computed reference: the expected digests below were produced on 2026-12-30
// with a from-spec Python implementation (hashlib.blake2b personalization)
// that itself reproduces all ten official zcash-test-vectors ZIP-244 vectors.
// The synthetic transaction is: v5, locktime 0, expiry 4804220, one input
// (prevhash 000102…1f, index 1, sequence 0xFFFFFFFF, empty scriptSig), two
// P2PKH outputs (100000 to hash160 4d329d05…, 50000 to hash160 97e81b68…),
// spending a 200000-zat coin with the first output's scriptPubKey.
func TestProductionConfigVector(t *testing.T) {
	const (
		wantTxHex       = "050000800a27a7269230e142000000007c4e490001000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0100000000ffffffff02a0860100000000001976a9144d329d057d341269c5d69052dbef7e8ceb6a456c88ac50c30000000000001976a91497e81b68e1e601e949901f923da07c3d5632cef288ac000000"
		wantTxidDigest  = "26e71ceeda4e270cd9b59fee3d2340fb79ce76bb75a470d1d581cf297174cbb4"
		wantTxidDisplay = "b4cb747129cf81d5d170a475bb76ce79fb40233dee9fb5d90c274edaee1ce726"
		wantSighashAll  = "86543b8dc0805796878e2488b0862b2536547e82d0d9519c1f2a0fc993223bbf"
		wantSpentScript = "76a9144d329d057d341269c5d69052dbef7e8ceb6a456c88ac"
		wantDestHash    = "4d329d057d341269c5d69052dbef7e8ceb6a456c"
		wantChangeHash  = "97e81b68e1e601e949901f923da07c3d5632cef2"
		wantPrevHash    = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	)

	var destHash, changeHash [20]byte
	copy(destHash[:], mustUnhex(t, wantDestHash))
	copy(changeHash[:], mustUnhex(t, wantChangeHash))
	prevHashFull := mustUnhex(t, wantPrevHash)

	var op outpoint
	copy(op.hash[:], prevHashFull)
	op.index = 1

	tx := &transaction{
		version:      txVersionV5,
		versionGroup: versionGroupIDV5,
		branchID:     consensusBranchID,
		lockTime:     0,
		expiryHeight: 4804220,
		inputs: []txInput{
			{outpoint: op, sequence: 0xFFFFFFFF},
		},
		outputs: []txOutput{
			{value: 100000, scriptPubKey: p2pkhScript(destHash)},
			{value: 50000, scriptPubKey: p2pkhScript(changeHash)},
		},
	}

	// Serialization must match the reference byte-for-byte (pre-signing,
	// empty scriptSig, canonical empty shielded sections).
	if got := hex.EncodeToString(tx.serialize()); got != wantTxHex {
		t.Errorf("serialize = %s, want %s", got, wantTxHex)
	}
	// TxId digest (forward hex) and displayed txid (reversed digest).
	if got := digestHex(tx.txidDigest()); got != wantTxidDigest {
		t.Errorf("txid digest = %s, want %s", got, wantTxidDigest)
	}
	if got := tx.txid(); got != wantTxidDisplay {
		t.Errorf("displayed txid = %s, want %s", got, wantTxidDisplay)
	}
	// ZIP-244 SIGHASH_ALL for input 0 with the production branch ID.
	spent := []spentCoin{{value: 200000, scriptPubKey: mustUnhex(t, wantSpentScript)}}
	digest := signatureDigest(tx, sighashAll, 0, spent, emptySaplingDigest(), emptyOrchardDigest())
	if got := digestHex(digest); got != wantSighashAll {
		t.Errorf("sighash_all = %s, want %s", got, wantSighashAll)
	}
	// The package parser must round-trip the reference serialization.
	parsed, err := parseTransaction(mustUnhex(t, wantTxHex))
	if err != nil {
		t.Fatalf("parse reference tx: %v", err)
	}
	if digestHex(parsed.txidDigest()) != wantTxidDigest {
		t.Errorf("parsed txid digest = %s, want %s", digestHex(parsed.txidDigest()), wantTxidDigest)
	}
}
