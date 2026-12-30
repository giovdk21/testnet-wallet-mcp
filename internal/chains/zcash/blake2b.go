package zcash

import (
	"encoding/binary"
	"math/bits"
)

// BLAKE2b-256 with a 16-byte personalization string, hand-rolled per
// RFC 7693. golang.org/x/crypto/blake2b does not expose the BLAKE2b
// personalization field, which ZIP-244 requires for every digest
// (ADR-0004 allows hand-rolled primitives; no new modules). Verified
// against Python hashlib.blake2b(person=...) vectors and the official
// zcash/zcash-test-vectors ZIP-244 vectors.

// blake2bIV is the BLAKE2b initialization vector (RFC 7693 §2.1).
var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
	0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f,
	0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

// blake2bSigma is the message permutation schedule (RFC 7693 §2.5).
var blake2bSigma = [12][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
}

// blake2bG mixes one column/diagonal of the working vector.
func blake2bG(v *[16]uint64, a, b, c, d int, x, y uint64) {
	v[a] = v[a] + v[b] + x
	v[d] = bits.RotateLeft64(v[d]^v[a], -32)
	v[c] = v[c] + v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -24)
	v[a] = v[a] + v[b] + y
	v[d] = bits.RotateLeft64(v[d]^v[a], -16)
	v[c] = v[c] + v[d]
	v[b] = bits.RotateLeft64(v[b]^v[c], -63)
}

// blake2bCompress processes one 128-byte block. last marks the final block.
func blake2bCompress(h *[8]uint64, block *[128]byte, t uint64, last bool) {
	var m [16]uint64
	for i := range m {
		m[i] = binary.LittleEndian.Uint64(block[8*i:])
	}
	var v [16]uint64
	copy(v[0:8], h[:])
	copy(v[8:16], blake2bIV[:])
	v[12] ^= t // low word of the byte counter
	v[13] ^= 0 // high word of the byte counter (inputs are far below 2^64)
	if last {
		v[14] = ^v[14] // f0: final block flag
	}
	for r := 0; r < 12; r++ {
		s := blake2bSigma[r]
		blake2bG(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
		blake2bG(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
		blake2bG(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
		blake2bG(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
		blake2bG(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
		blake2bG(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
		blake2bG(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
		blake2bG(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
	}
	for i := 0; i < 8; i++ {
		h[i] ^= v[i] ^ v[i+8]
	}
}

// blake2b256Personal returns the BLAKE2b-256 digest of data with the given
// 16-byte personalization string (unkeyed, fanout 1, depth 1 — the Zcash
// usage). personal must be exactly 16 bytes; shorter strings are zero-padded
// by the caller via the personalization helpers in tx.go.
func blake2b256Personal(personal [16]byte, data []byte) [32]byte {
	h := blake2bIV
	// Parameter block word 0: digest_length(32) | key_length(0) | fanout(1) | depth(1).
	h[0] ^= uint64(32) | uint64(1)<<16 | uint64(1)<<24
	// Parameter block words 6 and 7: the personalization field.
	h[6] ^= binary.LittleEndian.Uint64(personal[0:8])
	h[7] ^= binary.LittleEndian.Uint64(personal[8:16])

	var block [128]byte
	n := len(data)
	// Full blocks, keeping the last block for the final flag.
	for len(data) > 128 {
		copy(block[:], data[:128])
		t := uint64(n - len(data) + 128)
		blake2bCompress(&h, &block, t, false)
		data = data[128:]
	}
	// Final block (also the only block when len(data) == 0).
	for i := range block {
		block[i] = 0
	}
	copy(block[:], data)
	blake2bCompress(&h, &block, uint64(n), true)

	var out [32]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[8*i:], h[i])
	}
	return out
}
