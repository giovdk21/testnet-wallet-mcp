package litecoin

import (
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// TestAddressVectorsKeyIO reproduces the Litecoin testnet vectors from the
// litecoin repo's own test data (src/test/data/key_io_valid.json at master,
// fetched via cdn.jsdelivr.net on 2026-12-30). Each vector pairs an address
// with its scriptPubKey; the P2WPKH ones (0014…) must round-trip through
// this package's encode/decode pipeline with HRP "tltc".
func TestAddressVectorsKeyIO(t *testing.T) {
	// [address, scriptPubKey hex] — chain "test" entries of key_io_valid.json.
	vectors := []struct {
		address string
		script  string
	}{
		{"tltc1qcrh3yqn4nlleplcez2yndq2ry8h9ncg3eludyu", "0014c0ef1202759fff90ff19128936814321ee59e111"},
		{"tltc1ql4k5ayv7p7w0t0ge7tpntgpkgw53g2paaw5wj2", "0014fd6d4e919e0f9cf5bd19f2c335a03643a914283d"},
	}
	for _, v := range vectors {
		prog, err := encoding.HexDecode(v.script[4:]) // strip OP_0 OP_DATA_20
		if err != nil || len(prog) != 20 {
			t.Fatalf("bad vector program %q: %v", v.script, err)
		}
		// program -> address
		addr, err := encoding.EncodeSegWitAddress(hrp, 0, prog)
		if err != nil {
			t.Fatalf("encode %s: %v", v.script, err)
		}
		if addr != v.address {
			t.Errorf("EncodeSegWitAddress(%s) = %s, want %s", v.script, addr, v.address)
		}
		// address -> program via the package's validation path
		got, err := validateP2WPKH(v.address)
		if err != nil {
			t.Errorf("validateP2WPKH(%s): %v", v.address, err)
			continue
		}
		if encoding.HexEncode(got[:]) != v.script[4:] {
			t.Errorf("validateP2WPKH(%s) program = %x, want %s", v.address, got, v.script[4:])
		}
		// the scriptPubKey must be the P2WPKH template of the program
		var program [20]byte
		copy(program[:], prog)
		if encoding.HexEncode(p2wpkhScript(program)) != v.script {
			t.Errorf("p2wpkhScript(%x) != vector script %s", program, v.script)
		}
	}
}

// TestAddressVectorsKeyIORegected confirms the other key_io_valid.json
// testnet vectors (P2WSH, taproot, future witness versions) decode under
// HRP "tltc" but are correctly REJECTED by validateP2WPKH (out of the
// P2WPKH-only scope, ADR 0011), and that the mainnet vectors are rejected
// with the testnet-only error (ADR 0002).
func TestAddressVectorsKeyIORejected(t *testing.T) {
	c := New("")
	cases := []struct {
		address   string
		wantInErr string
	}{
		// testnet P2WSH (v0, 32-byte program)
		{"tltc1quyl9ujpgwr2chdzdnnalen48sup245vdfnh2jxhsuq3yx80rrwlqt5ugx2", "20 for P2WPKH"},
		// testnet taproot (v1)
		{"tltc1p35n52jy6xkm4wd905tdy8qtagrn73kqdz73xe4zxpvq9t3fp50aqfjvmha", "witness version 1"},
		// testnet future witness version (v3)
		{"tltc1rgv5m6uvdk3kc7qsuz0c79v88ycs6qmx9", "witness version 3"},
		// mainnet bech32 (HRP ltc)
		{"ltc1qvyq0cc6rahyvsazfdje0twl7ez82ndmueysm0u", "TESTNET-ONLY"},
		{"ltc1qhxt04s5xnpy0kxw4x99n5hpdf5pmtzpq5gsag6", "TESTNET-ONLY"},
		// mainnet base58 P2PKH ('L…') and P2SH ('M…')
		{"La6PynTgzichVkcTCQuq8YB7CAv9wZrz5W", "TESTNET-ONLY"},
		{"MCwCgYjt3HcMNerfqPqg5jcJm7aCy89KeQ", "TESTNET-ONLY"},
		{"LZxHPL8cDRD9kQH5o9YavDmBk7BExu897C", "TESTNET-ONLY"},
		{"MHmNWXaF5oHkZF8N41PHBVcoW2rTAB8XWv", "TESTNET-ONLY"},
		// testnet legacy base58 (valid testnet, out of P2WPKH scope)
		{"mzK2FFDEhxqHcmrJw1ysqFkVyhUULo45hZ", "out of scope"},
		{"QfPTMiWG9aPQJVWYhTma8SKtVh5kRQ1Ca9", "out of scope"},
		// invalid vectors from key_io_invalid.json (bad checksum etc.)
		{"tltc1qh8tp3qqmtz474xju0rajr3uz8vw00j2r", "invalid address"},
		{"tltc1qywr4l8fyce9u6lwsykq4uez3g8kjfwterfxtjs784m526tavu84qeslpvf", "invalid address"},
	}
	for _, tc := range cases {
		err := c.ValidateAddress(tc.address)
		if err == nil {
			t.Errorf("ValidateAddress(%q): expected error, got nil", tc.address)
			continue
		}
		if !strings.Contains(err.Error(), tc.wantInErr) {
			t.Errorf("ValidateAddress(%q) error = %q, want it to contain %q", tc.address, err.Error(), tc.wantInErr)
		}
	}
}

// TestAddressDerivationReference pins private-key → tltc1 address derivation
// against an INDEPENDENT from-spec reference implementation (pure-Python
// secp256k1 + hash160 + BIP-173 bech32, tmp/orchestrate/research/ltc_ref.py,
// written for this task and cross-checked against the litecoin repo vectors
// and live mainnet data). These are not self-referential: the expected
// addresses were computed outside the Go code.
func TestAddressDerivationReference(t *testing.T) {
	vectors := []struct {
		privHex string
		pubKey  string
		program string
		address string
	}{
		{
			"0000000000000000000000000000000000000000000000000000000000000001",
			"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			"751e76e8199196d454941c45d1b3a323f1433bd6",
			"tltc1qw508d6qejxtdg4y5r3zarvary0c5xw7klfsuq0",
		},
		{
			"0000000000000000000000000000000000000000000000000000000000000002",
			"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
			"06afd46bcdfd22ef94ac122aa11f241244a37ecc",
			"tltc1qq6hag67dl53wl99vzg42z8eyzfz2xlkv4hp6em",
		},
		{
			// the BIP-143 example key
			"619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9",
			"025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357",
			"1d0f172a0ecb48aee1be1f2687d2963ae33f71a1",
			"tltc1qr583w2swedy2acd7rung055k8t3n7udpdza00j",
		},
		{
			"e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
			"0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2",
			"3442193e1bb70916e914552172cd4e2dbc9df811",
			"tltc1qx3ppj0smkuy3d6g525sh9n2w9k7fm7q34lkwqj",
		},
	}
	c := New("").(*chain)
	for _, v := range vectors {
		keyBytes, err := encoding.HexDecode(v.privHex)
		if err != nil {
			t.Fatalf("hex %q: %v", v.privHex, err)
		}
		priv := secp256k1.PrivKeyFromBytes(keyBytes)
		if got := encoding.HexEncode(priv.PubKey().SerializeCompressed()); got != v.pubKey {
			t.Errorf("priv %s: pubkey = %s, want %s", v.privHex[:8], got, v.pubKey)
		}
		program, _ := witnessProgram(priv)
		if got := encoding.HexEncode(program[:]); got != v.program {
			t.Errorf("priv %s: program = %s, want %s", v.privHex[:8], got, v.program)
		}
		addr, err := encoding.EncodeSegWitAddress(hrp, 0, program[:])
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if addr != v.address {
			t.Errorf("priv %s: address = %s, want %s", v.privHex[:8], addr, v.address)
		}
		// the full wallet pipeline must reproduce it too
		if w := testWallet(t, c, v.privHex); w.Address != v.address {
			t.Errorf("priv %s: pipeline address = %s, want %s", v.privHex[:8], w.Address, v.address)
		}
	}
}

// TestBIP173ProgramUnderTLTC re-encodes the witness program of the BIP-173
// mainnet example (bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4, program
// 751e76e8199196d454941c45d1b3a323f1433bd6 — hash160 of the generator
// point pubkey, i.e. private key 1) under the Litecoin testnet HRP. The
// data part must be identical to the BIP-173 address; only HRP and checksum
// differ. The expected tltc1… string was computed by the independent Python
// reference (ltc_ref.py).
func TestBIP173ProgramUnderTLTC(t *testing.T) {
	const (
		bip173Mainnet = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
		programHex    = "751e76e8199196d454941c45d1b3a323f1433bd6"
		wantTLTC      = "tltc1qw508d6qejxtdg4y5r3zarvary0c5xw7klfsuq0"
	)
	prog, err := encoding.HexDecode(programHex)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	addr, err := encoding.EncodeSegWitAddress(hrp, 0, prog)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if addr != wantTLTC {
		t.Errorf("address = %s, want %s", addr, wantTLTC)
	}
	// Data part (between "hrp1" and the 6 checksum chars) must match the
	// BIP-173 mainnet example exactly.
	dataPart := func(a string) string {
		i := strings.IndexByte(a, '1')
		return a[i+1 : len(a)-6]
	}
	if dataPart(addr) != dataPart(bip173Mainnet) {
		t.Errorf("data part %q != BIP-173 data part %q", dataPart(addr), dataPart(bip173Mainnet))
	}
	// And the BIP-173 mainnet address itself must be rejected (wrong HRP).
	if err := New("").ValidateAddress(bip173Mainnet); err == nil {
		t.Errorf("ValidateAddress(%s): expected error, got nil", bip173Mainnet)
	}
}

// TestLiveAddressScriptPairs pins address ↔ scriptPubKey pairs observed on
// the LIVE Litecoin testnet via the SoChain v3 API on 2026-12-30 (real
// UTXOs and transaction outputs, e.g. the nexusocean faucet return address
// holding 0.01 tLTC). Decoding the address must yield the program embedded
// in the observed scriptPubKey, and re-encoding must reproduce the address.
func TestLiveAddressScriptPairs(t *testing.T) {
	pairs := []struct {
		address string
		script  string // observed scriptPubKey hex (0014…)
	}{
		{"tltc1qchmgrzdeqtxrktlrmyjj694a6wdk8k2z8a257p", "0014c5f68189b902cc3b2fe3d9252d16bdd39b63d942"},
		{"tltc1qx7vl9lkll2vv4takh6cwh5glzv8hqddzerggd0", "00143799f2fedffa98caafb6beb0ebd11f130f7035a2"},
	}
	for _, p := range pairs {
		program, err := validateP2WPKH(p.address)
		if err != nil {
			t.Errorf("validateP2WPKH(%s): %v", p.address, err)
			continue
		}
		if got := encoding.HexEncode(p2wpkhScript(program)); got != p.script {
			t.Errorf("%s: script = %s, want observed %s", p.address, got, p.script)
		}
		addr, err := encoding.EncodeSegWitAddress(hrp, 0, program[:])
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if addr != p.address {
			t.Errorf("re-encode = %s, want %s", addr, p.address)
		}
	}
}
