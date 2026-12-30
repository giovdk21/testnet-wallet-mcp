package zcash

import (
	"bytes"
	"fmt"

	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// Transparent address version prefixes (two bytes each, unlike Bitcoin's
// single byte — protocol spec §5.6.1.1 and zcashd chainparams.cpp).
var (
	// testnetP2PKHPrefix encodes to addresses starting "tm".
	testnetP2PKHPrefix = [2]byte{0x1D, 0x25}
	// testnetP2SHPrefix encodes to addresses starting "t2" (not supported:
	// this package is P2PKH-only, ADR 0008).
	testnetP2SHPrefix = [2]byte{0x1C, 0xBA}
	// mainnetP2PKHPrefix encodes to addresses starting "t1" (rejected:
	// testnet-only scope, ADR 0002).
	mainnetP2PKHPrefix = [2]byte{0x1C, 0xB8}
	// mainnetP2SHPrefix encodes to addresses starting "t3" (rejected).
	mainnetP2SHPrefix = [2]byte{0x1C, 0xBD}
)

// addressHashLen is the length of a transparent address payload: the
// RIPEMD-160(SHA-256(compressed pubkey)) validating key hash.
const addressHashLen = 20

// encodeTransparentAddress base58check-encodes prefix||payload with a
// 4-byte double-SHA-256 checksum. internal/encoding's Base58CheckEncode
// only supports a single version byte, so the two-byte Zcash prefix is
// handled here (internal/encoding is not modified).
func encodeTransparentAddress(prefix [2]byte, payload [addressHashLen]byte) (string, error) {
	body := make([]byte, 0, 2+addressHashLen+4)
	body = append(body, prefix[0], prefix[1])
	body = append(body, payload[:]...)
	sum := encoding.Hash256(body)
	body = append(body, sum[:4]...)
	return encoding.Base58Encode(body), nil
}

// decodeTransparentAddress base58check-decodes address and requires the
// testnet P2PKH prefix with a 20-byte payload. It returns the payload
// (the validating key hash). Mainnet prefixes are rejected with an error
// naming the testnet-only scope (ADR 0002); testnet P2SH is rejected as
// out of scope (ADR 0008).
func decodeTransparentAddress(address string) ([addressHashLen]byte, error) {
	var out [addressHashLen]byte
	raw, err := encoding.Base58Decode(address)
	if err != nil {
		return out, fmt.Errorf("invalid address %q: %w", address, err)
	}
	if len(raw) < 2+addressHashLen+4 {
		return out, fmt.Errorf("invalid address %q: decoded length %d bytes, want %d", address, len(raw), 2+addressHashLen+4)
	}
	body, checksum := raw[:len(raw)-4], raw[len(raw)-4:]
	sum := encoding.Hash256(body)
	if !bytes.Equal(sum[:4], checksum) {
		return out, fmt.Errorf("invalid address %q: base58check checksum mismatch", address)
	}
	prefix := [2]byte{body[0], body[1]}
	payload := body[2:]
	switch prefix {
	case mainnetP2PKHPrefix, mainnetP2SHPrefix:
		return out, fmt.Errorf("invalid address %q: mainnet prefix %#02x%02x — this wallet is testnet-only (ADR 0002)", address, prefix[0], prefix[1])
	case testnetP2SHPrefix:
		return out, fmt.Errorf("invalid address %q: testnet P2SH (t2…) addresses are not supported; only P2PKH (tm…) is in scope (ADR 0008)", address)
	case testnetP2PKHPrefix:
		// ok
	default:
		return out, fmt.Errorf("invalid address %q: unknown version prefix %#02x%02x, want testnet P2PKH %#02x%02x", address, prefix[0], prefix[1], testnetP2PKHPrefix[0], testnetP2PKHPrefix[1])
	}
	if len(payload) != addressHashLen {
		return out, fmt.Errorf("invalid address %q: payload is %d bytes, want %d", address, len(payload), addressHashLen)
	}
	copy(out[:], payload)
	return out, nil
}

// addressFromPubKey derives the testnet P2PKH address for a compressed
// secp256k1 public key: base58check(0x1D25 || RIPEMD160(SHA256(pubkey))).
func addressFromPubKey(compressedPubKey []byte) (string, error) {
	if len(compressedPubKey) != 33 {
		return "", fmt.Errorf("compressed pubkey is %d bytes, want 33", len(compressedPubKey))
	}
	h := encoding.Hash160(compressedPubKey)
	return encodeTransparentAddress(testnetP2PKHPrefix, h)
}

// p2pkhScript returns the P2PKH scriptPubKey for a 20-byte validating key
// hash (OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG).
func p2pkhScript(hash [addressHashLen]byte) []byte {
	script := make([]byte, 0, 25)
	script = append(script, 0x76, 0xa9, 0x14)
	script = append(script, hash[:]...)
	return append(script, 0x88, 0xac)
}
