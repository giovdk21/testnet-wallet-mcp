package ethereum

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	enc "github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// TestEIP155LegacyVector reproduces the complete worked example of EIP-155
// (https://eips.ethereum.org/EIPS/eip-155) with the production building
// blocks (enc.RLPEncode, enc.Keccak256, ecdsa.SignCompact): signing data,
// signing hash, v/r/s, and the final signed transaction must match the EIP
// text byte for byte. This anchors the RLP encoder, the keccak hash, and
// the deterministic (RFC 6979, low-S) signer against a published vector.
func TestEIP155LegacyVector(t *testing.T) {
	priv := secp256k1.PrivKeyFromBytes(mustHex(t, eip155PrivHex))
	to := mustHex(t, "3535353535353535353535353535353535353535")
	value := new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil) // 10**18
	gasPrice := big.NewInt(20_000_000_000)                         // 20 * 10**9

	// Address derivation for the EIP-155 key.
	addr, err := deriveAddress(priv)
	if err != nil {
		t.Fatalf("deriveAddress: %v", err)
	}
	if addr != eip155Address {
		t.Errorf("address = %s, want %s", addr, eip155Address)
	}

	// EIP-155 signing data: rlp([nonce, gasprice, startgas, to, value,
	// data, chainid, 0, 0]) with nonce=9, startgas=21000, chainid=1.
	signingData, err := enc.RLPEncode([]any{
		uint64(9), gasPrice, uint64(21000), to, value, []byte{},
		uint64(1), uint64(0), uint64(0),
	})
	if err != nil {
		t.Fatalf("RLPEncode signing data: %v", err)
	}
	const wantSigningData = "ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080"
	if got := hexString(signingData); got != wantSigningData {
		t.Errorf("signing data =\n%s\nwant\n%s", got, wantSigningData)
	}

	// Integration check: keccak256 of the signing payload must equal the
	// EIP's signing hash.
	sighash := enc.Keccak256(signingData)
	const wantSighash = "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
	if got := hexString(sighash); got != wantSighash {
		t.Errorf("signing hash =\n%s\nwant\n%s", got, wantSighash)
	}

	// Sign: v, r, s must match the EIP text (v = 37 = 0 + 2*1 + 35).
	sig := ecdsa.SignCompact(priv, sighash, false)
	if len(sig) != 65 {
		t.Fatalf("compact signature is %d bytes, want 65", len(sig))
	}
	recid := int(sig[0]) - 27
	r := new(big.Int).SetBytes(sig[1:33])
	s := new(big.Int).SetBytes(sig[33:65])
	wantR, _ := new(big.Int).SetString("18515461264373351373200002665853028612451056578545711640558177340181847433846", 10)
	wantS, _ := new(big.Int).SetString("46948507304638947509940763649030358759909902576025900602547168820602576006531", 10)
	if recid != 0 {
		t.Errorf("recid = %d, want 0 (v = 37)", recid)
	}
	if r.Cmp(wantR) != 0 {
		t.Errorf("r = %s, want %s", r, wantR)
	}
	if s.Cmp(wantS) != 0 {
		t.Errorf("s = %s, want %s", s, wantS)
	}

	// The signed legacy transaction must match the EIP text byte for byte.
	signed, err := enc.RLPEncode([]any{
		uint64(9), gasPrice, uint64(21000), to, value, []byte{},
		uint64(37), r, s,
	})
	if err != nil {
		t.Fatalf("RLPEncode signed tx: %v", err)
	}
	const wantSigned = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
	if got := hexString(signed); got != wantSigned {
		t.Errorf("signed tx =\n%s\nwant\n%s", got, wantSigned)
	}
}

// Golden values for the production EIP-1559 path, computed with an
// independent from-scratch python implementation (keccak256, secp256k1,
// RFC 6979, RLP) that reproduces the published EIP-155 vector above and
// whose payload construction was additionally validated against a real
// Hoodi transaction (signer recovery matches the transaction's from
// address). Fields: chain ID 560048, nonce 9, maxPriorityFeePerGas 1 gwei,
// baseFee 7 wei (maxFee = 2*7 + 1e9), gasLimit 21000, to 0x35..35,
// value 1 ETH, key 0x46..46.
const (
	golden1559Payload = "02f283088bb009843b9aca00843b9aca0e825208943535353535353535353535353535353535353535880de0b6b3a764000080c0"
	golden1559Sighash = "d2921a7bec90fd062f7685332494496f3f5741a2a4b78f18affc883ee2a01952"
	golden1559Signed  = "02f87583088bb009843b9aca00843b9aca0e825208943535353535353535353535353535353535353535880de0b6b3a764000080c001a0473718f2c9f92a591100a75cc7ecfbdc232a9119a3d646ea06a243ddff8e5206a0260f6948c9153f64e4734d1f640374f5e0dcc5386754df3017801b78675eb309"
	golden1559TxHash  = "690000cdc387001f578274c2be6b04faeb8660141e94e6373497c610644b2f5b"
	golden1559R       = "473718f2c9f92a591100a75cc7ecfbdc232a9119a3d646ea06a243ddff8e5206"
	golden1559S       = "260f6948c9153f64e4734d1f640374f5e0dcc5386754df3017801b78675eb309"
)

func golden1559Fields(t *testing.T) txFields {
	t.Helper()
	return txFields{
		chainID:  Hoodi.ChainID,
		nonce:    9,
		priority: big.NewInt(1_000_000_000),
		maxFee:   big.NewInt(1_000_000_014), // 2*7 + 1e9
		gasLimit: 21000,
		to:       mustHex(t, "3535353535353535353535353535353535353535"),
		value:    new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil),
	}
}

func TestEIP1559GoldenVector(t *testing.T) {
	priv := secp256k1.PrivKeyFromBytes(mustHex(t, eip155PrivHex))
	fields := golden1559Fields(t)

	payload, err := fields.signingPayload()
	if err != nil {
		t.Fatalf("signingPayload: %v", err)
	}
	if payload[0] != 0x02 {
		t.Errorf("payload type byte = %#x, want 0x02", payload[0])
	}
	if got := hexString(payload); got != golden1559Payload {
		t.Errorf("signing payload =\n%s\nwant\n%s", got, golden1559Payload)
	}

	sighash := enc.Keccak256(payload)
	if got := hexString(sighash); got != golden1559Sighash {
		t.Errorf("sighash =\n%s\nwant\n%s", got, golden1559Sighash)
	}

	// The payload must RLP-decode back to the same fields.
	items := rlpDecodeList(t, payload[1:])
	if len(items) != 9 {
		t.Fatalf("payload decodes to %d fields, want 9", len(items))
	}
	checkRPLEqual(t, "chainId", items[0], new(big.Int).SetUint64(Hoodi.ChainID))
	checkRPLEqual(t, "nonce", items[1], big.NewInt(9))
	checkRPLEqual(t, "maxPriorityFeePerGas", items[2], fields.priority)
	checkRPLEqual(t, "maxFeePerGas", items[3], fields.maxFee)
	checkRPLEqual(t, "gasLimit", items[4], new(big.Int).SetUint64(fields.gasLimit))
	if b, ok := items[5].([]byte); !ok || len(b) != 20 || hexString(b) != hexString(fields.to) {
		t.Errorf("to = %v, want %x", items[5], fields.to)
	}
	checkRPLEqual(t, "value", items[6], fields.value)
	if b, ok := items[7].([]byte); !ok || len(b) != 0 {
		t.Errorf("data = %v, want empty byte string", items[7])
	}
	if l, ok := items[8].([]any); !ok || len(l) != 0 {
		t.Errorf("accessList = %v, want empty list", items[8])
	}

	// Sign and serialize: must equal the golden signed transaction.
	raw, err := fields.sign(priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if raw[0] != 0x02 {
		t.Errorf("signed tx type byte = %#x, want 0x02", raw[0])
	}
	if got := hexString(raw); got != golden1559Signed {
		t.Errorf("signed tx =\n%s\nwant\n%s", got, golden1559Signed)
	}

	// The signed transaction decodes back to 12 fields; yParity, r, s must
	// match the golden values.
	sitems := rlpDecodeList(t, raw[1:])
	if len(sitems) != 12 {
		t.Fatalf("signed tx decodes to %d fields, want 12", len(sitems))
	}
	for i := 0; i < 8; i++ {
		if hexString(rlpBytes(t, sitems[i])) != hexString(rlpBytes(t, items[i])) {
			t.Errorf("signed field %d differs from signing payload field", i)
		}
	}
	if l, ok := sitems[8].([]any); !ok || len(l) != 0 {
		t.Errorf("signed accessList = %v, want empty list", sitems[8])
	}
	checkRPLEqual(t, "yParity", sitems[9], big.NewInt(1))
	wantR, _ := new(big.Int).SetString(golden1559R, 16)
	wantS, _ := new(big.Int).SetString(golden1559S, 16)
	checkRPLEqual(t, "r", sitems[10], wantR)
	checkRPLEqual(t, "s", sitems[11], wantS)

	// The transaction hash is keccak256 of the serialized typed transaction.
	if got := hexString(enc.Keccak256(raw)); got != golden1559TxHash {
		t.Errorf("tx hash =\n%s\nwant\n%s", got, golden1559TxHash)
	}

	// The signature must recover the signer's public key.
	compact := make([]byte, 65)
	compact[0] = 27 + 1 // uncompressed header + yParity 1
	copy(compact[1:33], pad32(wantR))
	copy(compact[33:65], pad32(wantS))
	recovered, _, err := ecdsa.RecoverCompact(compact, sighash)
	if err != nil {
		t.Fatalf("RecoverCompact: %v", err)
	}
	if !recovered.IsEqual(priv.PubKey()) {
		t.Errorf("recovered pubkey does not match the signer")
	}
}

// TestSendEndToEnd runs the full Send flow against a fake JSON-RPC endpoint
// that fixes nonce=9, priority=1 gwei and baseFee=7 wei, so the broadcast
// raw transaction must equal the golden vector and the returned hash must
// equal keccak256 of it. All request shapes are asserted.
func TestSendEndToEnd(t *testing.T) {
	const (
		to       = "0x3535353535353535353535353535353535353535"
		amount   = "1000000000000000000" // 1 ETH in wei
		wantRaw  = "0x" + golden1559Signed
		wantHash = "0x" + golden1559TxHash
	)
	var sentRaw string
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		p := paramsAs(t, params)
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil
		case "eth_getCode":
			if len(p) != 2 || p[0] != to || p[1] != "latest" {
				t.Errorf("eth_getCode params = %v, want [%s latest]", p, to)
			}
			return "0x", nil
		case "eth_getTransactionCount":
			if len(p) != 2 || p[0] != eip155Address || p[1] != "pending" {
				t.Errorf("eth_getTransactionCount params = %v, want [%s pending]", p, eip155Address)
			}
			return "0x9", nil
		case "eth_maxPriorityFeePerGas":
			if len(p) != 0 {
				t.Errorf("eth_maxPriorityFeePerGas params = %v, want []", p)
			}
			return "0x3b9aca00", nil // 1 gwei
		case "eth_getBlockByNumber":
			if len(p) != 2 || p[0] != "latest" || p[1] != false {
				t.Errorf("eth_getBlockByNumber params = %v, want [latest false]", p)
			}
			return map[string]any{"baseFeePerGas": "0x7"}, nil
		case "eth_getBalance":
			if len(p) != 2 || p[0] != eip155Address || p[1] != "latest" {
				t.Errorf("eth_getBalance params = %v, want [%s latest]", p, eip155Address)
			}
			return "0x1bc16d674ec80000", nil // 2 ETH
		case "eth_sendRawTransaction":
			if len(p) != 1 {
				t.Errorf("eth_sendRawTransaction params = %v, want [rawtx]", p)
				return nil, fmt.Errorf("bad params")
			}
			sentRaw, _ = p[0].(string)
			return wantHash, nil
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), "http://127.0.0.1:1")
	w := &chains.Wallet{
		Chain:         chains.IDETH,
		Address:       eip155Address,
		PrivateKeyHex: eip155PrivHex,
	}
	hash, err := c.Send(context.Background(), w, to, amount)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if hash != wantHash {
		t.Errorf("Send hash = %s, want %s", hash, wantHash)
	}
	if sentRaw != wantRaw {
		t.Errorf("broadcast raw tx =\n%s\nwant\n%s", sentRaw, wantRaw)
	}
}

func TestSendRejectsContractTarget(t *testing.T) {
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil
		case "eth_getCode":
			return "0x6080604052", nil // contract code
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), "http://127.0.0.1:1")
	w := &chains.Wallet{Chain: chains.IDETH, Address: eip155Address, PrivateKeyHex: eip155PrivHex}
	_, err := c.Send(context.Background(), w, "0x3535353535353535353535353535353535353535", "1000")
	if err == nil || !strings.Contains(err.Error(), "contract") {
		t.Errorf("Send err = %v, want contract rejection", err)
	}
	if n := fake.countCalls("eth_sendRawTransaction"); n != 0 {
		t.Errorf("eth_sendRawTransaction called %d times, want 0", n)
	}
}

func TestSendInsufficientFunds(t *testing.T) {
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil
		case "eth_getCode":
			return "0x", nil
		case "eth_getTransactionCount":
			return "0x9", nil
		case "eth_maxPriorityFeePerGas":
			return "0x3b9aca00", nil
		case "eth_getBlockByNumber":
			return map[string]any{"baseFeePerGas": "0x7"}, nil
		case "eth_getBalance":
			return "0x1", nil // 1 wei: far below amount + gas
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), "http://127.0.0.1:1")
	w := &chains.Wallet{Chain: chains.IDETH, Address: eip155Address, PrivateKeyHex: eip155PrivHex}
	_, err := c.Send(context.Background(), w, "0x3535353535353535353535353535353535353535", "1000000000000000000")
	if err == nil || !strings.Contains(err.Error(), "insufficient funds") {
		t.Errorf("Send err = %v, want insufficient funds", err)
	}
	if n := fake.countCalls("eth_sendRawTransaction"); n != 0 {
		t.Errorf("eth_sendRawTransaction called %d times, want 0", n)
	}
}

func TestSendRefusesWrongChainID(t *testing.T) {
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x1", nil // mainnet
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), "http://127.0.0.1:1")
	w := &chains.Wallet{Chain: chains.IDETH, Address: eip155Address, PrivateKeyHex: eip155PrivHex}
	_, err := c.Send(context.Background(), w, "0x3535353535353535353535353535353535353535", "1000")
	if err == nil || !strings.Contains(err.Error(), "ADR 0002") {
		t.Errorf("Send err = %v, want ADR 0002 chain-ID refusal", err)
	}
}

func TestSendRejectsBadInput(t *testing.T) {
	// The fake answers eth_chainId so input validation (which happens before
	// any other RPC call) is what rejects these requests.
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), "http://127.0.0.1:1")
	w := &chains.Wallet{Chain: chains.IDETH, Address: eip155Address, PrivateKeyHex: eip155PrivHex}
	ctx := context.Background()
	if _, err := c.Send(ctx, w, "not-an-address", "1000"); err == nil {
		t.Errorf("Send with invalid recipient succeeded")
	}
	if _, err := c.Send(ctx, w, "0x3535353535353535353535353535353535353535", "abc"); err == nil {
		t.Errorf("Send with non-decimal amount succeeded")
	}
	if _, err := c.Send(ctx, w, "0x3535353535353535353535353535353535353535", "-5"); err == nil {
		t.Errorf("Send with negative amount succeeded")
	}
	badKey := &chains.Wallet{Chain: chains.IDETH, Address: eip155Address, PrivateKeyHex: "zz"}
	if _, err := c.Send(ctx, badKey, "0x3535353535353535353535353535353535353535", "1000"); err == nil {
		t.Errorf("Send with undecodable private key succeeded")
	}
}

// --- minimal test-only RLP decoder (the encoding package is encode-only) ---

// rlpDecodeList decodes one RLP list item into its items; each item is
// []byte (byte string) or []any (nested list).
func rlpDecodeList(t *testing.T, b []byte) []any {
	t.Helper()
	item, rest := rlpDecodeItem(t, b)
	if len(rest) != 0 {
		t.Fatalf("rlp decode: %d trailing bytes", len(rest))
	}
	list, ok := item.([]any)
	if !ok {
		t.Fatalf("rlp decode: top-level item is %T, want list", item)
	}
	return list
}

func rlpDecodeSeq(t *testing.T, b []byte) ([]any, []byte) {
	t.Helper()
	var items []any
	for len(b) > 0 {
		item, rest := rlpDecodeItem(t, b)
		items = append(items, item)
		b = rest
	}
	return items, b
}

func rlpDecodeItem(t *testing.T, b []byte) (any, []byte) {
	t.Helper()
	if len(b) == 0 {
		t.Fatalf("rlp decode: unexpected end of input")
	}
	prefix := b[0]
	switch {
	case prefix < 0x80: // single byte
		return b[:1], b[1:]
	case prefix < 0xb8: // short byte string
		l := int(prefix) - 0x80
		if len(b) < 1+l {
			t.Fatalf("rlp decode: short string overruns input")
		}
		return b[1 : 1+l], b[1+l:]
	case prefix < 0xc0: // long byte string
		ll := int(prefix) - 0xb7
		if len(b) < 1+ll {
			t.Fatalf("rlp decode: string length overruns input")
		}
		l := int(new(big.Int).SetBytes(b[1 : 1+ll]).Int64())
		if len(b) < 1+ll+l {
			t.Fatalf("rlp decode: long string overruns input")
		}
		return b[1+ll : 1+ll+l], b[1+ll+l:]
	case prefix < 0xf8: // short list
		l := int(prefix) - 0xc0
		if len(b) < 1+l {
			t.Fatalf("rlp decode: short list overruns input")
		}
		items, rest := rlpDecodeSeq(t, b[1:1+l])
		if len(rest) != 0 {
			t.Fatalf("rlp decode: list payload not fully consumed")
		}
		return items, b[1+l:]
	default: // long list
		ll := int(prefix) - 0xf7
		if len(b) < 1+ll {
			t.Fatalf("rlp decode: list length overruns input")
		}
		l := int(new(big.Int).SetBytes(b[1 : 1+ll]).Int64())
		if len(b) < 1+ll+l {
			t.Fatalf("rlp decode: long list overruns input")
		}
		items, rest := rlpDecodeSeq(t, b[1+ll:1+ll+l])
		if len(rest) != 0 {
			t.Fatalf("rlp decode: list payload not fully consumed")
		}
		return items, b[1+ll+l:]
	}
}

// rlpBytes returns a decoded byte-string item.
func rlpBytes(t *testing.T, item any) []byte {
	t.Helper()
	b, ok := item.([]byte)
	if !ok {
		t.Fatalf("rlp item is %T, want []byte", item)
	}
	return b
}

// checkRPLEqual asserts a decoded byte-string item equals want as an integer.
func checkRPLEqual(t *testing.T, name string, item any, want *big.Int) {
	t.Helper()
	if got := new(big.Int).SetBytes(rlpBytes(t, item)); got.Cmp(want) != 0 {
		t.Errorf("%s = %s, want %s", name, got, want)
	}
}

// pad32 left-pads a big.Int to 32 bytes.
func pad32(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) >= 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}
