package zcash

// Code generated from primary sources (fetched and cross-verified 2026-12-30);
// DO NOT EDIT BY HAND.
//
// bip32Vectors: private key -> compressed pubkey pairs extracted from the
// official BIP-32 test vectors (seed 000102030405060708090a0b0c0d0e0f, chains
// m and m/0H) as embedded in zcash/zcash-test-vectors
// zcash_test_vectors/transparent/bip_0032.py, which cites
// bip-0032.mediawiki and asserts its implementation against them. The xprv/
// xpub payloads carry the raw private key and compressed pubkey. The expected
// hash160 and tm…/t1… addresses were computed with an independent pure-Python
// secp256k1 + RIPEMD160(SHA256) + base58check implementation.
//
// testnetVectors: keys derived from seed 000102…1f via BIP-32 path
// m/44'/1'/account'/0/index (ZCASH_TEST_COINTYPE = 1 per zcash-test-vectors
// hd_common.py). The derivation pipeline was validated end-to-end against all
// 15 official zip_0320.json mainnet vectors (m/44'/133'/account'/0/index)
// before computing these testnet expectations.
//
// mainnetVectors: t1… address <-> validating key hash pairs from
// zcash/zcash-test-vectors test-vectors/json/zip_0320.json.
//
// liveAnchor: a real testnet address and its validating key hash,
// cross-verified on 2026-12-30 against the live chain via
// https://api.testnet.zecblock.com/v1: the address decodes to prefix
// 0x1D25 || hash160, and the same hash160 appears in the P2PKH
// scriptPubKey (76a914…88ac) of the address's UTXOs.

type keyVector struct {
	path       string // derivation path, or "BIP-32 test vector 1 chain m"
	privKeyHex string
	pubKeyHex  string
	hash160Hex string
	tmAddress  string
	t1Address  string
}

var bip32Vectors = []keyVector{
	{
		path:       "BIP-32 test vector 1 chain m",
		privKeyHex: "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
		pubKeyHex:  "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2",
		hash160Hex: "3442193e1bb70916e914552172cd4e2dbc9df811",
		tmAddress:  "tmEUfekwCArJoFTMEL2kFwQyrsDMCNX5ZFf",
		t1Address:  "t1NdvKvSnnBoJ7D9nfJSX5kK7GEGNs1bY4S",
	},
	{
		path:       "BIP-32 test vector 1 chain m/0H",
		privKeyHex: "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea",
		pubKeyHex:  "035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56",
		hash160Hex: "5c1bd648ed23aa5fd50ba52b2457c11e9e80a6a7",
		tmAddress:  "tmJ7NqyLd4RjCC1X5JUFBYp8Md9rjJ15Eo9",
		t1Address:  "t1SGdX8rDfmDh3mKddjwSh9Tc2Amupff8PT",
	},
}

var testnetVectors = []keyVector{
	{
		path:       "m/44'/1'/0'/0/0",
		privKeyHex: "77e58e83e2240aeb2150fe07714f425b0138169023b5767fe5a8f2c35d822235",
		pubKeyHex:  "021c5910d4546255d2dc5b77883117d7afbc907271265057b16a9fc99f840680c2",
		hash160Hex: "a5ef72f023487561f3611a3e8d002689547e7c73",
		tmAddress:  "tmQqjg2hqn5XMK9v1wtueg1CpzGbgTNGZQu",
		t1Address:  "t1YzzMCDSPR1rAuiaHAbupLY5PHWrzaufde",
	},
	{
		path:       "m/44'/1'/0'/0/1",
		privKeyHex: "93d9c7a02aeb40dd84de2c788652b148df927ddaa404b30e7f94442a0e373b94",
		pubKeyHex:  "02616efc84059ef32de0e090068d5ddee5090118203b562aa73dbe377a402caeb0",
		hash160Hex: "4ce0a958e60c87e1817d4226a107786ad2492a59",
		tmAddress:  "tmGiqpWKPJdraF2PqBzPojzkRbDE4fPTyAF",
		t1Address:  "t1Qt6VfpyuyM56nCPXG64tL5fzE9F86m7ue",
	},
	{
		path:       "m/44'/1'/1'/0/0",
		privKeyHex: "301af36222e70b8c26676232da8f5b592128964ea0f99cbc91962906100a7287",
		pubKeyHex:  "03e460d9e5c3faee681215a5d2c3fd27d101d39a890b59a93a53ad7659e53fcbf5",
		hash160Hex: "4dd8e5158c447dbc8696b5c99757c3183ad92c96",
		tmAddress:  "tmGoyC4XZ1GNCdJGk96K6mT8jxDQEhzVbfR",
		t1Address:  "t1QyDsE39cbrhV45JUN1MunTzMEKRCigbgs",
	},
}

type mainnetVector struct {
	t1Address  string
	hash160Hex string
}

var mainnetVectors = []mainnetVector{
	{t1Address: "t1V9mnyk5Z5cTNMCkLbaDwSskgJZucTLdgW", hash160Hex: "7bb83570b8fae146e03c5331a020b1e0892f631d"},
	{t1Address: "t1LZdE42PAt1wREUv1YMYRFwJDPHPW8toLL", hash160Hex: "1d81e86791c72d292f906e7c039a729e4b1ff7fc"},
	{t1Address: "t1M5AgJw56FNFRBNGtzAGX4AHfQh7ZCxd4w", hash160Hex: "231839e305c0a02ed681406faf222585f6623904"},
}

// liveAnchorAddress and liveAnchorHash160 are cross-verified against the
// live testnet chain (see the block comment above).
const (
	liveAnchorAddress = "tmTwLU5Y855hfBZ25ZaWuTvcrqjrCMFAZR9"
	liveAnchorHash160 = "c7e6f35e73951b549366fa71dafaf803353acc83"
)
