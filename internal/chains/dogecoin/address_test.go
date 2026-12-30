package dogecoin

import (
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// TestAddressDerivationVectors pins key→address derivation against vectors
// computed independently (pure-Python secp256k1/base58check, 2026-12-30)
// from the primary-source parameters (dogecoin/dogecoin src/chainparams.cpp:
// testnet P2PKH prefix 0x71, mainnet 0x1e). The private keys are the
// secp256k1 scalars 1 and 2, whose compressed pubkeys are the well-known
// generator point G and 2G constants; hash160(compressed G) =
// 751e76e8199196d454941c45d1b3a323f1433bd6 is the same hash160 that yields
// the famous Bitcoin address 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH under
// prefix 0x00 — which the same independent computation reproduced,
// validating the toolchain end to end.
func TestAddressDerivationVectors(t *testing.T) {
	cases := []struct {
		name        string
		privKeyHex  string
		wantTestnet string
		wantMainnet string // derived with prefix 0x1e; used as a reject case
	}{
		{
			name:        "privkey 1 (pubkey G)",
			privKeyHex:  "0000000000000000000000000000000000000000000000000000000000000001",
			wantTestnet: "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2",
			wantMainnet: "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE",
		},
		{
			name:        "privkey 2 (pubkey 2G)",
			privKeyHex:  "0000000000000000000000000000000000000000000000000000000000000002",
			wantTestnet: "nUoWxHhgWqZjMQtMdzDm5Hv34zkbacZa64",
			wantMainnet: "D5kTEGxmas71USKAcAaJptKjq8NJc6EK8C",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyBytes, err := encoding.HexDecode(tc.privKeyHex)
			if err != nil {
				t.Fatalf("decode privkey: %v", err)
			}
			priv := secp256k1.PrivKeyFromBytes(keyBytes)
			pubKey := priv.PubKey().SerializeCompressed()

			got, err := addressFromPubKey(pubKey)
			if err != nil {
				t.Fatalf("addressFromPubKey: %v", err)
			}
			if got != tc.wantTestnet {
				t.Errorf("testnet address = %s, want %s", got, tc.wantTestnet)
			}

			// The same key under the mainnet prefix must produce the
			// independently computed mainnet address (and be rejected by
			// ValidateAddress as mainnet).
			if tc.wantMainnet != "" {
				h := encoding.Hash160(pubKey)
				mainnetAddr := encodeAddress(mainnetP2PKHPrefix, h)
				if mainnetAddr != tc.wantMainnet {
					t.Errorf("mainnet address = %s, want %s", mainnetAddr, tc.wantMainnet)
				}
				if err := (&chain{}).ValidateAddress(mainnetAddr); err == nil {
					t.Errorf("ValidateAddress accepted mainnet address %s", mainnetAddr)
				} else if !strings.Contains(err.Error(), "testnet-only") {
					t.Errorf("mainnet rejection error does not name the testnet-only scope: %v", err)
				}
			}
		})
	}
}

// TestLiveAddressCrossCheck pins validation against a REAL Dogecoin testnet
// address observed live on 2026-12-30: no2dRNaFqxNjWZLeTRu4XyCuzeGdE3VY2S
// (listed on blockexplorer.one/dogecoin/testnet). Its base58check payload is
// ce9ce654d90a769813d3aa9eb9ecbd2ed9390023, and the SoChain v3 API
// (https://sochain.com/api/v3/unspent_outputs/DOGETEST/<addr>) showed that
// exact hash160 in the address's live UTXO scriptPubKey
// 76a914ce9ce654d90a769813d3aa9eb9ecbd2ed939002388ac — an independent
// on-chain cross-check of the 0x71 prefix and the P2PKH script shape.
func TestLiveAddressCrossCheck(t *testing.T) {
	const address = "no2dRNaFqxNjWZLeTRu4XyCuzeGdE3VY2S"
	const wantPayloadHex = "ce9ce654d90a769813d3aa9eb9ecbd2ed9390023"
	const wantScriptHex = "76a914ce9ce654d90a769813d3aa9eb9ecbd2ed939002388ac"

	c := &chain{}
	if err := c.ValidateAddress(address); err != nil {
		t.Fatalf("ValidateAddress rejected a live testnet address: %v", err)
	}
	hash, err := decodeAddress(address)
	if err != nil {
		t.Fatalf("decodeAddress: %v", err)
	}
	if got := encoding.HexEncode(hash[:]); got != wantPayloadHex {
		t.Errorf("payload = %s, want %s", got, wantPayloadHex)
	}
	if got := encoding.HexEncode(p2pkhScript(hash)); got != wantScriptHex {
		t.Errorf("scriptPubKey = %s, want %s (the script seen on-chain for this address)", got, wantScriptHex)
	}

	// Two more live testnet addresses (from dogecoin/dogecoin discussion
	// #3626 and the DogecoinTestnetWallet project), both decoding to
	// version byte 0x71 with valid checksums when probed on 2026-12-30.
	for _, addr := range []string{
		"nawiiYr7RC9UTbnJQz9riZn9pHocNJvAWB",
		"nrRnCD6giGRTRYUf6D88vLiRzP3RFZsPCh",
	} {
		if err := c.ValidateAddress(addr); err != nil {
			t.Errorf("ValidateAddress rejected live testnet address %s: %v", addr, err)
		}
	}
}

// TestValidateAddressReject covers the accept/reject matrix: mainnet
// prefixes (ADR 0002), testnet P2SH (out of scope, ADR 0012), bad checksum,
// wrong payload length, and malformed input.
func TestValidateAddressReject(t *testing.T) {
	c := &chain{}
	valid := "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2" // privkey 1 testnet vector

	if err := c.ValidateAddress(valid); err != nil {
		t.Errorf("ValidateAddress rejected a valid testnet address: %v", err)
	}

	// Mainnet P2PKH (prefix 0x1e, "D…") and mainnet P2SH (prefix 0x16).
	mainnetP2PKH := encodeAddress(mainnetP2PKHPrefix, [20]byte{1, 2, 3})
	mainnetP2SH := encodeAddress(mainnetP2SHPrefix, [20]byte{1, 2, 3})
	for _, addr := range []string{mainnetP2PKH, mainnetP2SH, "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE"} {
		err := c.ValidateAddress(addr)
		if err == nil {
			t.Errorf("ValidateAddress accepted mainnet address %s", addr)
		} else if !strings.Contains(err.Error(), "testnet-only") {
			t.Errorf("mainnet address %s: error does not name the testnet-only scope: %v", addr, err)
		}
	}

	// Testnet P2SH (prefix 0xc4): valid base58check, wrong script type.
	testnetP2SH := encodeAddress(testnetP2SHPrefix, [20]byte{1, 2, 3})
	if err := c.ValidateAddress(testnetP2SH); err == nil {
		t.Errorf("ValidateAddress accepted testnet P2SH address %s", testnetP2SH)
	} else if !strings.Contains(err.Error(), "P2SH") {
		t.Errorf("testnet P2SH rejection should name P2SH scope: %v", err)
	}

	// Unknown version prefix.
	unknown := encodeAddress(0x6f, [20]byte{1, 2, 3}) // bitcoin testnet prefix
	if err := c.ValidateAddress(unknown); err == nil {
		t.Errorf("ValidateAddress accepted unknown-prefix address %s", unknown)
	}

	// Wrong payload length (19 bytes) with a valid checksum.
	shortPayload := encoding.Base58CheckEncode(testnetP2PKHPrefix, make([]byte, 19))
	if err := c.ValidateAddress(shortPayload); err == nil {
		t.Errorf("ValidateAddress accepted a 19-byte payload address %s", shortPayload)
	}

	// Bad checksum: flip the last character of a valid address.
	bad := valid[:len(valid)-1] + "3"
	if bad == valid {
		bad = valid[:len(valid)-1] + "4"
	}
	if err := c.ValidateAddress(bad); err == nil {
		t.Errorf("ValidateAddress accepted bad-checksum address %s", bad)
	}

	// Malformed inputs.
	for _, addr := range []string{"", "not-an-address", "0OIl", "n"} {
		if err := c.ValidateAddress(addr); err == nil {
			t.Errorf("ValidateAddress accepted malformed input %q", addr)
		}
	}
}

// TestNewWallet checks wallet generation: a 32-byte hex private key whose
// derived address validates and matches the wallet's address field.
func TestNewWallet(t *testing.T) {
	c := New("")
	w, err := c.NewWallet("test")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	if w.Chain != chains.IDDOGE {
		t.Errorf("wallet chain = %q, want %q", w.Chain, chains.IDDOGE)
	}
	if w.Label != "test" {
		t.Errorf("wallet label = %q, want %q", w.Label, "test")
	}
	keyBytes, err := encoding.HexDecode(w.PrivateKeyHex)
	if err != nil || len(keyBytes) != 32 {
		t.Fatalf("private key is not 32 bytes of hex (len %d, err %v)", len(keyBytes), err)
	}
	priv := secp256k1.PrivKeyFromBytes(keyBytes)
	derived, err := addressFromPubKey(priv.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatalf("addressFromPubKey: %v", err)
	}
	if derived != w.Address {
		t.Errorf("wallet address %s does not match key-derived address %s", w.Address, derived)
	}
	if err := c.ValidateAddress(w.Address); err != nil {
		t.Errorf("generated address does not validate: %v", err)
	}
	if !strings.HasPrefix(w.Address, "n") {
		t.Errorf("generated address %q does not start with 'n' (testnet 0x71 prefix)", w.Address)
	}
}

// TestContractMetadata pins the chains.Chain contract points (ADR 0007 /
// ADR 0012).
func TestContractMetadata(t *testing.T) {
	c := New("")
	if c.ID() != chains.IDDOGE {
		t.Errorf("ID() = %q, want %q", c.ID(), chains.IDDOGE)
	}
	info := c.Info()
	want := chains.ChainInfo{Blockchain: "Dogecoin", Network: "testnet", Currency: "TDOGE", CurrencyName: "Testnet Dogecoin"}
	if info != want {
		t.Errorf("Info() = %+v, want %+v", info, want)
	}
	if c.Decimals() != 8 {
		t.Errorf("Decimals() = %d, want 8", c.Decimals())
	}
	if c.DisplayName() != "Dogecoin testnet" {
		t.Errorf("DisplayName() = %q, want %q", c.DisplayName(), "Dogecoin testnet")
	}
	const txid = "b2482c81a33aef4e86ef7de2ff38891e392929336cde01bf8d08ef758ca1dc2a"
	wantURL := "https://blockexplorer.one/dogecoin/testnet/tx/" + txid
	if got := c.ExplorerTxURL(txid); got != wantURL {
		t.Errorf("ExplorerTxURL() = %q, want %q", got, wantURL)
	}
}

// TestFactoryRegistration checks the init() registration against the
// chains registry.
func TestFactoryRegistration(t *testing.T) {
	c, err := chains.Get(chains.IDDOGE, chains.Config{})
	if err != nil {
		t.Fatalf("chains.Get(IDDOGE): %v", err)
	}
	if c.ID() != chains.IDDOGE {
		t.Errorf("registered factory built chain with ID %q", c.ID())
	}
	// A custom endpoint flows through Config.DOGEAPIURL.
	c2, err := chains.Get(chains.IDDOGE, chains.Config{DOGEAPIURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("chains.Get with DOGEAPIURL: %v", err)
	}
	if c2.ID() != chains.IDDOGE {
		t.Errorf("custom-config factory built chain with ID %q", c2.ID())
	}
}
