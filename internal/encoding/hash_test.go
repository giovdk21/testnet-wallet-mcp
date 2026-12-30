package encoding

import (
	"testing"
)

// TestSha256Empty checks SHA-256("") against the published value.
// Source: https://en.wikipedia.org/wiki/SHA-2 (example digests).
func TestSha256Empty(t *testing.T) {
	const want = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	sum := Sha256(nil)
	if got := HexEncode(sum[:]); got != want {
		t.Errorf("Sha256(\"\"): got %s, want %s", got, want)
	}
}

// TestSha256WIFStep checks SHA-256(0x80||privkey) against the step-by-step
// WIF derivation published on the Bitcoin wiki.
// Source: https://en.bitcoin.it/wiki/Wallet_import_format (step 3).
func TestSha256WIFStep(t *testing.T) {
	priv := mustPrivHex(t, "0C28FCA386C7A227600B2FE50B7CAE11EC86D3BF1FBE471BE89827E19D72AA1D")
	extended := append([]byte{0x80}, priv[:]...)
	const want = "8147786c4d15106333bf278d71dadaf1079ef2d2440a4dde37d747ded5403592"
	sum := Sha256(extended)
	if got := HexEncode(sum[:]); got != want {
		t.Errorf("Sha256(0x80||priv): got %s, want %s", got, want)
	}
}

// TestHash256WIFStep checks SHA256(SHA256(0x80||privkey)) against the
// published WIF derivation (the base58check checksum input).
// Source: https://en.bitcoin.it/wiki/Wallet_import_format (step 4).
func TestHash256WIFStep(t *testing.T) {
	priv := mustPrivHex(t, "0C28FCA386C7A227600B2FE50B7CAE11EC86D3BF1FBE471BE89827E19D72AA1D")
	extended := append([]byte{0x80}, priv[:]...)
	const want = "507a5b8dfed0fc6fe8801743720cedec06aa5c6fca72b07c49964492fb98a714"
	sum := Hash256(extended)
	if got := HexEncode(sum[:]); got != want {
		t.Errorf("Hash256(0x80||priv): got %s, want %s", got, want)
	}
}

// TestHash256AddressStep checks the double-SHA256 of the versioned pubkey
// hash in the published legacy-address derivation.
// Source: https://en.bitcoin.it/wiki/Technical_background_of_version_1_Bitcoin_addresses (step 6).
func TestHash256AddressStep(t *testing.T) {
	h160 := mustHex(t, "f54a5851e9372b87810a8e60cdd2e7cfd80b6e31")
	versioned := append([]byte{0x00}, h160...)
	const want = "c7f18fe8fcbed6396741e58ad259b5cb16b7fd7f041904147ba1dcffabf747fd"
	sum := Hash256(versioned)
	if got := HexEncode(sum[:]); got != want {
		t.Errorf("Hash256(0x00||h160): got %s, want %s", got, want)
	}
}

// TestHash160WikiPubkey checks RIPEMD160(SHA256(pubkey)) against the
// published legacy-address derivation.
// Source: https://en.bitcoin.it/wiki/Technical_background_of_version_1_Bitcoin_addresses (steps 2-3).
func TestHash160WikiPubkey(t *testing.T) {
	pubkey := mustHex(t, "0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352")
	const want = "f54a5851e9372b87810a8e60cdd2e7cfd80b6e31"
	sum := Hash160(pubkey)
	if got := HexEncode(sum[:]); got != want {
		t.Errorf("Hash160(pubkey): got %s, want %s", got, want)
	}
}

// TestHash160BIP173Pubkey checks RIPEMD160(SHA256(pubkey)) for the public
// key used in all BIP-173 examples; the resulting hash is the witness
// program of the BIP-173 P2WPKH example address.
// Source: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0173.mediawiki
// (Examples section + test vector BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4).
func TestHash160BIP173Pubkey(t *testing.T) {
	pubkey := mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	const want = "751e76e8199196d454941c45d1b3a323f1433bd6"
	sum := Hash160(pubkey)
	if got := HexEncode(sum[:]); got != want {
		t.Errorf("Hash160(pubkey): got %s, want %s", got, want)
	}
}

// TestHash160Empty checks Hash160("") = RIPEMD160(SHA256("")) against the
// composition of the two published empty-input digests:
// SHA-256("") from https://en.wikipedia.org/wiki/SHA-2 and RIPEMD-160 from
// https://en.wikipedia.org/wiki/RIPEMD (RIPEMD-160("") =
// 9c1185a5c5e9fc54612808977ee8f548b2258d31). The expected value below is
// RIPEMD-160 applied to the published SHA-256("") digest, computed with
// OpenSSL's RIPEMD-160 — the same primitive golang.org/x/crypto/ripemd160
// wraps.
func TestHash160Empty(t *testing.T) {
	const want = "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
	sum := Hash160(nil)
	if got := HexEncode(sum[:]); got != want {
		t.Errorf("Hash160(\"\"): got %s, want %s", got, want)
	}
}

// TestKeccak256Empty checks legacy Keccak-256("") — the Ethereum empty-code
// hash — against the value published in EIP-1052.
// Source: https://eips.ethereum.org/EIPS/eip-1052
// (also https://docs.ethers.org/v5/api/utils/hashing/).
func TestKeccak256Empty(t *testing.T) {
	const want = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
	if got := HexEncode(Keccak256(nil)); got != want {
		t.Errorf("Keccak256(\"\"): got %s, want %s", got, want)
	}
}

// TestKeccak256ABC checks legacy Keccak-256("abc") against the value
// published in the web3.py documentation as
// Web3.solidity_keccak(['uint8','uint8','uint8'], [97, 98, 99]) — i.e.
// keccak256 of the packed bytes 0x61 0x62 0x63 ("abc").
// Source: https://web3py.readthedocs.io/en/stable/web3.main.html
func TestKeccak256ABC(t *testing.T) {
	const want = "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
	if got := HexEncode(Keccak256([]byte("abc"))); got != want {
		t.Errorf("Keccak256(\"abc\"): got %s, want %s", got, want)
	}
}

// TestKeccak256NotSHA3 guards against accidentally using the standardized
// SHA3-256 (different padding) instead of legacy Keccak-256: the two must
// differ on the same input.
func TestKeccak256NotSHA3(t *testing.T) {
	// SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
	// (standardized 0x06 padding); legacy Keccak-256("") = c5d2460186f7... (EIP-1052).
	if got := HexEncode(Keccak256(nil)); got == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" {
		t.Errorf("Keccak256 returned the standardized SHA3-256 digest, want legacy Keccak")
	}
}
