package solana

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// Test vectors in this file are verified against:
//   - solana-labs/solana sdk/program/src/short_vec.rs (ShortU16 compact-u16
//     encoding): https://github.com/solana-labs/solana/blob/v1.18.26/sdk/program/src/short_vec.rs
//   - solana-labs/solana sdk/program/src/system_instruction.rs
//     (SystemInstruction::Transfer = variant 2, bincode u32 LE discriminant
//     + u64 LE lamports): https://github.com/solana-labs/solana/blob/v1.18.26/sdk/program/src/system_instruction.rs
//   - solana-labs/solana sdk/program/src/message/legacy.rs, message/mod.rs,
//     instruction.rs (legacy message + CompiledInstruction layout):
//     https://github.com/solana-labs/solana/blob/v1.18.26/sdk/program/src/message/legacy.rs
//   - the Solana RPC docs getTransaction page, whose response example is a
//     real signed legacy system transfer (signature, account keys,
//     blockhash, instruction data, fee and balances):
//     https://solana.com/docs/rpc/http/gettransaction
//
// The getTransaction example transaction was rebuilt byte-for-byte with
// buildTransferMessage during development and its published ed25519
// signature verifies against the reconstructed message; the same check is
// locked in by TestBuildTransferMessageDocsVector below.

// Docs getTransaction example (a real signed mainnet system transfer of
// 1000000000 lamports with a 5000-lamport fee).
const (
	docsFromB58 = "9B5XszUGdMaxCZ7uSQhPzdks5ZQSmWxrmzCSvtJ6Ns6g" // fee payer / sender
	docsToB58   = "D1UPrG5kHPhEvwAoYpFymQkHsNNzx8jWooeAvKiPfgFQ" // recipient
	docsBHB58   = "TT2s5saKFUnuF8HkdtG6qdkgSSGcFZsuoq8XeuG7iPV"  // recent blockhash
	docsSigB58  = "4ReKprwf3WdLHRrzp4ctPWNBsQDPL3VZz3zMmoZfcGJMJCHh5Vq937mPdyxhCbw54wNnA6hZ7KfNpQdpt13yY7A9"
	docsDataB58 = "3Bxs3zzLZLuLQEYX" // instruction data, base58

	// docsMsgHex is the expected legacy message serialization for the
	// docs example: header 010001, 3 account keys, blockhash, one
	// compiled instruction (programIdIndex 2, accounts [0,1], 12-byte
	// transfer data for 1000000000 lamports).
	docsMsgHex = "0100010379726da52d99d60b07ead73b2f6f0bf6083cc85c77a94e34d691d78f8bcafec9" +
		"b26b37b1e77aaeae8b4effd77a3568f25174e9430904df53638e7af00a82dbaf" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"06c68920ee56b3641df7c38334ee30c7b1fb8025fd9924ff80cdaa5b42ee867c" +
		"01020200010c0200000000ca9a3b00000000"
)

func mustDecodePubkey(t *testing.T, s string) [32]byte {
	t.Helper()
	k, err := decodePubkey(s)
	if err != nil {
		t.Fatalf("decodePubkey(%q): %v", s, err)
	}
	return k
}

func TestShortvecVectors(t *testing.T) {
	// Compact-u16 encoding per sdk/program/src/short_vec.rs: 7 bits per
	// byte, LSB group first, continuation bit 0x80.
	cases := []struct {
		n    int
		want string
	}{
		{0, "00"},
		{1, "01"},
		{2, "02"},
		{3, "03"},
		{12, "0c"},
		{127, "7f"},
		{128, "8001"},
		{255, "ff01"},
		{300, "ac02"},
		{16383, "ff7f"},
		{16384, "808001"},
		{65535, "ffff03"},
	}
	for _, tc := range cases {
		got := hex.EncodeToString(appendShortvec(nil, tc.n))
		if got != tc.want {
			t.Errorf("appendShortvec(%d) = %s, want %s", tc.n, got, tc.want)
		}
	}
}

func TestShortvecRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 12, 127, 128, 255, 300, 16383, 16384, 65535} {
		enc := appendShortvec(nil, n)
		cur := &testCursor{t: t, b: enc}
		if got := cur.shortvec(); got != n {
			t.Errorf("shortvec decode of %x = %d, want %d", enc, got, n)
		}
		if cur.off != len(enc) {
			t.Errorf("shortvec decode of %x consumed %d of %d bytes", enc, cur.off, len(enc))
		}
	}
}

func TestSystemProgramAddress(t *testing.T) {
	// Known constant: base58 of 32 zero bytes.
	if got := encoding.Base58Encode(make([]byte, 32)); got != systemProgramAddress {
		t.Errorf("base58(32 zero bytes) = %q, want %q", got, systemProgramAddress)
	}
	k, err := decodePubkey(systemProgramAddress)
	if err != nil {
		t.Fatalf("decodePubkey(system program): %v", err)
	}
	if k != systemProgramID {
		t.Errorf("decoded system program ID = %x, want 32 zero bytes", k)
	}
}

func TestTransferInstructionData(t *testing.T) {
	// u32 LE discriminant 2 + u64 LE lamports (bincode enum encoding).
	cases := []struct {
		lamports uint64
		wantHex  string
	}{
		{1, "020000000100000000000000"},
		{1000000000, "0200000000ca9a3b00000000"},
	}
	for _, tc := range cases {
		got := hex.EncodeToString(transferInstructionData(tc.lamports))
		if got != tc.wantHex {
			t.Errorf("transferInstructionData(%d) = %s, want %s", tc.lamports, got, tc.wantHex)
		}
	}
	// The docs getTransaction example instruction data decodes to exactly
	// the transfer encoding of 1000000000 lamports.
	data, err := encoding.Base58Decode(docsDataB58)
	if err != nil {
		t.Fatalf("base58 decode docs instruction data: %v", err)
	}
	if got := hex.EncodeToString(data); got != "0200000000ca9a3b00000000" {
		t.Errorf("docs instruction data = %s, want 0200000000ca9a3b00000000", got)
	}
}

func TestBuildTransferMessageDocsVector(t *testing.T) {
	from := mustDecodePubkey(t, docsFromB58)
	to := mustDecodePubkey(t, docsToB58)
	bh := mustDecodePubkey(t, docsBHB58)

	msg := buildTransferMessage(from, to, bh, 1000000000)
	if got := hex.EncodeToString(msg); got != docsMsgHex {
		t.Fatalf("buildTransferMessage =\n%s\nwant\n%s", got, docsMsgHex)
	}

	// The published signature of the docs example transaction must verify
	// against the reconstructed message with the sender's public key.
	sig, err := encoding.Base58Decode(docsSigB58)
	if err != nil {
		t.Fatalf("base58 decode docs signature: %v", err)
	}
	if len(sig) != ed25519.SignatureSize {
		t.Fatalf("docs signature is %d bytes, want %d", len(sig), ed25519.SignatureSize)
	}
	if !ed25519.Verify(ed25519.PublicKey(from[:]), msg, sig) {
		t.Errorf("ed25519 signature of the docs example does not verify against the reconstructed message")
	}
}

func TestBuildTransferMessageRoundTrip(t *testing.T) {
	var from, to, bh [32]byte
	for i := range from {
		from[i] = byte(i)
		to[i] = byte(255 - i)
		bh[i] = byte(i * 7)
	}
	msg := buildTransferMessage(from, to, bh, 42)
	pm := parseTestMessage(t, msg)

	if pm.header != [3]byte{1, 0, 1} {
		t.Errorf("header = %v, want [1 0 1]", pm.header)
	}
	if len(pm.accountKeys) != 3 {
		t.Fatalf("account keys = %d, want 3", len(pm.accountKeys))
	}
	if pm.accountKeys[0] != from {
		t.Errorf("accountKeys[0] = %x, want from %x", pm.accountKeys[0], from)
	}
	if pm.accountKeys[1] != to {
		t.Errorf("accountKeys[1] = %x, want to %x", pm.accountKeys[1], to)
	}
	if pm.accountKeys[2] != systemProgramID {
		t.Errorf("accountKeys[2] = %x, want system program", pm.accountKeys[2])
	}
	if pm.recentBlockhash != bh {
		t.Errorf("recentBlockhash = %x, want %x", pm.recentBlockhash, bh)
	}
	if len(pm.instructions) != 1 {
		t.Fatalf("instructions = %d, want 1", len(pm.instructions))
	}
	ix := pm.instructions[0]
	if ix.programIDIndex != 2 {
		t.Errorf("programIDIndex = %d, want 2", ix.programIDIndex)
	}
	if len(ix.accounts) != 2 || ix.accounts[0] != 0 || ix.accounts[1] != 1 {
		t.Errorf("instruction accounts = %v, want [0 1]", ix.accounts)
	}
	if got := hex.EncodeToString(ix.data); got != "020000002a00000000000000" {
		t.Errorf("instruction data = %s, want 020000002a00000000000000 (42 lamports)", got)
	}
}

func TestParseDocsMessage(t *testing.T) {
	raw, err := hex.DecodeString(docsMsgHex)
	if err != nil {
		t.Fatalf("decode docsMsgHex: %v", err)
	}
	pm := parseTestMessage(t, raw)
	if pm.header != [3]byte{1, 0, 1} {
		t.Errorf("header = %v, want [1 0 1]", pm.header)
	}
	if len(pm.accountKeys) != 3 {
		t.Fatalf("account keys = %d, want 3", len(pm.accountKeys))
	}
	if got := encoding.Base58Encode(pm.accountKeys[0][:]); got != docsFromB58 {
		t.Errorf("accountKeys[0] = %s, want %s", got, docsFromB58)
	}
	if got := encoding.Base58Encode(pm.accountKeys[1][:]); got != docsToB58 {
		t.Errorf("accountKeys[1] = %s, want %s", got, docsToB58)
	}
	if got := encoding.Base58Encode(pm.recentBlockhash[:]); got != docsBHB58 {
		t.Errorf("recentBlockhash = %s, want %s", got, docsBHB58)
	}
	if len(pm.instructions) != 1 {
		t.Fatalf("instructions = %d, want 1", len(pm.instructions))
	}
	ix := pm.instructions[0]
	if ix.programIDIndex != 2 {
		t.Errorf("programIDIndex = %d, want 2", ix.programIDIndex)
	}
	if len(ix.accounts) != 2 || ix.accounts[0] != 0 || ix.accounts[1] != 1 {
		t.Errorf("instruction accounts = %v, want [0 1]", ix.accounts)
	}
	if got := encoding.Base58Encode(ix.data); got != docsDataB58 {
		t.Errorf("instruction data = %s, want %s", got, docsDataB58)
	}
}

// --- test-side parser for the legacy message format ---

// testCursor is a bounds-checked read cursor over a byte slice.
type testCursor struct {
	t   *testing.T
	b   []byte
	off int
}

func (c *testCursor) nextByte() byte {
	c.t.Helper()
	if c.off >= len(c.b) {
		c.t.Fatalf("cursor: read past end at offset %d (len %d)", c.off, len(c.b))
	}
	b := c.b[c.off]
	c.off++
	return b
}

func (c *testCursor) nextBytes(n int) []byte {
	c.t.Helper()
	if c.off+n > len(c.b) {
		c.t.Fatalf("cursor: read of %d bytes past end at offset %d (len %d)", n, c.off, len(c.b))
	}
	out := c.b[c.off : c.off+n]
	c.off += n
	return out
}

// shortvec decodes a compact-u16 length (7 bits per byte, continuation
// bit 0x80, at most 3 bytes).
func (c *testCursor) shortvec() int {
	c.t.Helper()
	var val uint32
	for i := 0; i < 3; i++ {
		elem := c.nextByte()
		val |= uint32(elem&0x7f) << (7 * i)
		if elem&0x80 == 0 {
			return int(val)
		}
	}
	c.t.Fatalf("cursor: shortvec longer than 3 bytes at offset %d", c.off)
	return 0
}

type parsedInstruction struct {
	programIDIndex byte
	accounts       []byte
	data           []byte
}

type parsedMessage struct {
	header          [3]byte
	accountKeys     [][32]byte
	recentBlockhash [32]byte
	instructions    []parsedInstruction
}

// parseTestMessage parses a legacy-format message, failing the test on
// any malformed input.
func parseTestMessage(t *testing.T, b []byte) parsedMessage {
	t.Helper()
	cur := &testCursor{t: t, b: b}
	var pm parsedMessage
	pm.header = [3]byte{cur.nextByte(), cur.nextByte(), cur.nextByte()}
	nKeys := cur.shortvec()
	for i := 0; i < nKeys; i++ {
		var k [32]byte
		copy(k[:], cur.nextBytes(32))
		pm.accountKeys = append(pm.accountKeys, k)
	}
	copy(pm.recentBlockhash[:], cur.nextBytes(32))
	nIx := cur.shortvec()
	for i := 0; i < nIx; i++ {
		var ix parsedInstruction
		ix.programIDIndex = cur.nextByte()
		nAcc := cur.shortvec()
		ix.accounts = cur.nextBytes(nAcc)
		nData := cur.shortvec()
		ix.data = cur.nextBytes(nData)
		pm.instructions = append(pm.instructions, ix)
	}
	if cur.off != len(b) {
		t.Fatalf("parseTestMessage: %d trailing bytes", len(b)-cur.off)
	}
	return pm
}
