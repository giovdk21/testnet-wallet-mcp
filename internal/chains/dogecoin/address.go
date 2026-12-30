package dogecoin

import (
	"fmt"

	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// Base58check version prefixes, verified 2026-12-30 against the Dogecoin
// Core source (dogecoin/dogecoin@master src/chainparams.cpp, CTestNetParams
// and CMainParams) and cross-checked against live testnet addresses:
//
//	testnet P2PKH 0x71 (113) -> "n…" addresses
//	testnet P2SH  0xc4 (196)
//	testnet WIF   0xf1 (241)
//	mainnet P2PKH 0x1e (30)  -> "D…" addresses (rejected, ADR 0002)
//	mainnet P2SH  0x16 (22)  (rejected, ADR 0002)
const (
	testnetP2PKHPrefix byte = 0x71
	testnetP2SHPrefix  byte = 0xc4
	mainnetP2PKHPrefix byte = 0x1e
	mainnetP2SHPrefix  byte = 0x16
)

// addressHashLen is the length of a P2PKH address payload: the
// RIPEMD-160(SHA-256(compressed pubkey)) key hash.
const addressHashLen = 20

// encodeAddress base58check-encodes version||payload with a 4-byte
// double-SHA-256 checksum. Dogecoin uses a single version byte, so
// internal/encoding's Base58CheckEncode fits directly.
func encodeAddress(version byte, payload [addressHashLen]byte) string {
	return encoding.Base58CheckEncode(version, payload[:])
}

// decodeAddress base58check-decodes address and requires the testnet P2PKH
// prefix with a 20-byte payload, returning the key hash. Mainnet prefixes
// are rejected with an error naming the testnet-only scope (ADR 0002);
// testnet P2SH is rejected because this package is P2PKH-only (ADR 0012:
// Dogecoin has no segwit and this wallet does not do P2SH).
func decodeAddress(address string) ([addressHashLen]byte, error) {
	var out [addressHashLen]byte
	version, payload, err := encoding.Base58CheckDecode(address)
	if err != nil {
		return out, fmt.Errorf("invalid address %q: %w", address, err)
	}
	switch version {
	case mainnetP2PKHPrefix, mainnetP2SHPrefix:
		return out, fmt.Errorf("invalid address %q: mainnet prefix %#02x — this wallet is testnet-only (ADR 0002)", address, version)
	case testnetP2SHPrefix:
		return out, fmt.Errorf("invalid address %q: testnet P2SH addresses are not supported; only P2PKH (n…) is in scope (ADR 0012)", address)
	case testnetP2PKHPrefix:
		// ok
	default:
		return out, fmt.Errorf("invalid address %q: unknown version prefix %#02x, want testnet P2PKH %#02x", address, version, testnetP2PKHPrefix)
	}
	if len(payload) != addressHashLen {
		return out, fmt.Errorf("invalid address %q: payload is %d bytes, want %d", address, len(payload), addressHashLen)
	}
	copy(out[:], payload)
	return out, nil
}

// addressFromPubKey derives the testnet P2PKH address for a compressed
// secp256k1 public key: base58check(0x71 || RIPEMD160(SHA256(pubkey))).
func addressFromPubKey(compressedPubKey []byte) (string, error) {
	if len(compressedPubKey) != 33 {
		return "", fmt.Errorf("compressed pubkey is %d bytes, want 33", len(compressedPubKey))
	}
	h := encoding.Hash160(compressedPubKey)
	return encodeAddress(testnetP2PKHPrefix, h), nil
}

// p2pkhScript returns the P2PKH scriptPubKey for a 20-byte key hash
// (OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG). It is also the
// scriptCode used when signing a P2PKH input with the legacy sighash.
func p2pkhScript(hash [addressHashLen]byte) []byte {
	script := make([]byte, 0, 25)
	script = append(script, 0x76, 0xa9, 0x14)
	script = append(script, hash[:]...)
	return append(script, 0x88, 0xac)
}
