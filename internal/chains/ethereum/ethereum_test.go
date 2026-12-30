package ethereum

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	enc "github.com/giovdk21/testnet-wallet-mcp/internal/encoding"
)

// EIP-155 worked-example key (https://eips.ethereum.org/EIPS/eip-155) and
// its widely published address, reproduced here with an independent
// keccak256/secp256k1 implementation.
const (
	eip155PrivHex = "4646464646464646464646464646464646464646464646464646464646464646"
	eip155Address = "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F"
)

// recordedCall is one JSON-RPC request captured by fakeRPC.
type recordedCall struct {
	Method string
	Params json.RawMessage
}

// fakeRPC is an offline JSON-RPC 2.0 server. handler maps a request method
// to a result value or an error (encoded as a JSON-RPC error object).
type fakeRPC struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls []recordedCall
}

func newFakeRPC(t *testing.T, handler func(method string, params json.RawMessage) (any, error)) *fakeRPC {
	t.Helper()
	f := &fakeRPC{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      int             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.calls = append(f.calls, recordedCall{Method: req.Method, Params: req.Params})
		f.mu.Unlock()
		result, err := handler(req.Method, req.Params)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if err != nil {
			resp["error"] = map[string]any{"code": -32000, "message": err.Error()}
		} else {
			resp["result"] = result
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// URL returns the fake server's base URL.
func (f *fakeRPC) URL() string { return f.srv.URL }

// Calls returns a snapshot of the recorded requests.
func (f *fakeRPC) Calls() []recordedCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedCall(nil), f.calls...)
}

// countCalls returns how many times method was requested.
func (f *fakeRPC) countCalls(method string) int {
	n := 0
	for _, c := range f.Calls() {
		if c.Method == method {
			n++
		}
	}
	return n
}

// paramsAs decodes recorded JSON-RPC params into a []any. It uses Errorf
// (not Fatalf) so it is safe to call from the fake server's handler
// goroutine; callers must tolerate a nil result.
func paramsAs(t *testing.T, raw json.RawMessage) []any {
	t.Helper()
	var p []any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Errorf("decode params %s: %v", raw, err)
		return nil
	}
	return p
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := enc.HexDecode(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

// offlineChain returns a chain whose endpoints nothing can reach; only
// offline methods (NewWallet, ValidateAddress, ...) may be called on it.
func offlineChain() *chain {
	return newChain(Hoodi, "http://127.0.0.1:1", "http://127.0.0.1:1")
}

func TestDeriveAddressEIP155Key(t *testing.T) {
	// Key from the EIP-155 worked example
	// (https://eips.ethereum.org/EIPS/eip-155); the expected address is the
	// widely published address for this key, independently reproduced with
	// a from-scratch keccak256 + secp256k1 implementation.
	priv := secp256k1.PrivKeyFromBytes(mustHex(t, eip155PrivHex))
	addr, err := deriveAddress(priv)
	if err != nil {
		t.Fatalf("deriveAddress: %v", err)
	}
	if addr != eip155Address {
		t.Errorf("deriveAddress = %s, want %s", addr, eip155Address)
	}
}

func TestValidateAddress(t *testing.T) {
	c := offlineChain()
	valid := []string{
		eip155Address, // EIP-55 checksummed
		strings.ToLower(eip155Address),
		strings.ToUpper(eip155Address), // 0X prefix + all-caps hex
		// EIP-55 published test vectors (https://eips.ethereum.org/EIPS/eip-55).
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
		"0x0000000000000000000000000000000000000000",
	}
	for _, a := range valid {
		if err := c.ValidateAddress(a); err != nil {
			t.Errorf("ValidateAddress(%q) = %v, want nil", a, err)
		}
	}
	invalid := []string{
		"",
		"9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F",    // missing 0x prefix
		"0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4",   // 39 hex chars
		"0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F0", // 41 hex chars
		"0xZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",  // non-hex
		// Mixed case with a corrupted EIP-55 checksum (last char case
		// flipped): must be rejected.
		"0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4f",
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD",
	}
	for _, a := range invalid {
		if err := c.ValidateAddress(a); err == nil {
			t.Errorf("ValidateAddress(%q) = nil, want error", a)
		}
	}
}

func TestNewWalletRoundTrip(t *testing.T) {
	c := offlineChain()
	w, err := c.NewWallet("test")
	if err != nil {
		t.Fatalf("NewWallet: %v", err)
	}
	if w.Chain != chains.IDETH {
		t.Errorf("wallet chain = %q, want %q", w.Chain, chains.IDETH)
	}
	if w.Label != "test" {
		t.Errorf("wallet label = %q, want %q", w.Label, "test")
	}
	if w.ID != "" {
		t.Errorf("wallet ID = %q, want empty (store assigns it)", w.ID)
	}
	if w.CreatedAt.IsZero() {
		t.Errorf("wallet CreatedAt is zero")
	}
	// Round-trip: the generated address must validate...
	if err := c.ValidateAddress(w.Address); err != nil {
		t.Errorf("generated address %q does not validate: %v", w.Address, err)
	}
	// ...and must derive from the stored private key.
	keyBytes, err := enc.HexDecode(w.PrivateKeyHex)
	if err != nil {
		t.Fatalf("decode PrivateKeyHex: %v", err)
	}
	if len(keyBytes) != 32 {
		t.Fatalf("private key is %d bytes, want 32", len(keyBytes))
	}
	addr, err := deriveAddress(secp256k1.PrivKeyFromBytes(keyBytes))
	if err != nil {
		t.Fatalf("deriveAddress: %v", err)
	}
	if addr != w.Address {
		t.Errorf("address derived from stored key = %s, want %s", addr, w.Address)
	}
}

func TestMetadata(t *testing.T) {
	c := New(Hoodi, "", "")
	if c.ID() != chains.IDETH {
		t.Errorf("ID() = %q, want %q", c.ID(), chains.IDETH)
	}
	if c.DisplayName() != "Ethereum Hoodi" {
		t.Errorf("DisplayName() = %q", c.DisplayName())
	}
	if c.Decimals() != 18 {
		t.Errorf("Decimals() = %d, want 18", c.Decimals())
	}
	if got := c.ExplorerTxURL("0xabc"); got != "https://hoodi.etherscan.io/tx/0xabc" {
		t.Errorf("ExplorerTxURL = %q", got)
	}
}

func TestFactoryRegistration(t *testing.T) {
	c, err := chains.Get(chains.IDETH, chains.Config{})
	if err != nil {
		t.Fatalf("chains.Get(IDETH): %v", err)
	}
	if c.ID() != chains.IDETH {
		t.Errorf("factory-built chain ID = %q, want %q", c.ID(), chains.IDETH)
	}
	// Endpoint configuration flows through the factory (ADR 0006).
	c2, err := chains.Get(chains.IDETH, chains.Config{
		ETHRPCURL:      "http://example.invalid",
		ETHExplorerAPI: "http://example.invalid/api/v2",
	})
	if err != nil {
		t.Fatalf("chains.Get(IDETH, cfg): %v", err)
	}
	if c2.ID() != chains.IDETH {
		t.Errorf("configured chain ID = %q, want %q", c2.ID(), chains.IDETH)
	}
}

func TestChainIDEnforcementRejectsWrongChain(t *testing.T) {
	// A mainnet endpoint must be refused with an error mentioning ADR 0002,
	// and the check is cached per instance: repeated calls must not re-hit
	// the endpoint.
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x1", nil // mainnet
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), "http://127.0.0.1:1")
	for i := 0; i < 2; i++ {
		_, err := c.Balance(context.Background(), eip155Address)
		if err == nil {
			t.Fatal("Balance succeeded against a mainnet endpoint")
		}
		if !strings.Contains(err.Error(), "ADR 0002") {
			t.Errorf("error %q does not mention ADR 0002", err)
		}
	}
	if n := fake.countCalls("eth_chainId"); n != 1 {
		t.Errorf("eth_chainId called %d times, want 1 (result cached)", n)
	}
}

func TestBalance(t *testing.T) {
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil // Hoodi, 560048
		case "eth_getBalance":
			return "0xde0b6b3a7640000", nil // 1 ETH in wei
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Hoodi, fake.URL(), "http://127.0.0.1:1")
	bal, err := c.Balance(context.Background(), eip155Address)
	if err != nil {
		t.Fatalf("Balance: %v", err)
	}
	if bal != "1000000000000000000" {
		t.Errorf("Balance = %q, want %q", bal, "1000000000000000000")
	}

	// Request shapes: eth_chainId with empty params, then eth_getBalance
	// with [address, "latest"].
	calls := fake.Calls()
	if len(calls) != 2 {
		t.Fatalf("got %d RPC calls, want 2", len(calls))
	}
	if calls[0].Method != "eth_chainId" {
		t.Errorf("first call method = %q, want eth_chainId", calls[0].Method)
	}
	if p := paramsAs(t, calls[0].Params); len(p) != 0 {
		t.Errorf("eth_chainId params = %v, want []", p)
	}
	if calls[1].Method != "eth_getBalance" {
		t.Errorf("second call method = %q, want eth_getBalance", calls[1].Method)
	}
	p := paramsAs(t, calls[1].Params)
	if len(p) != 2 || p[0] != eip155Address || p[1] != "latest" {
		t.Errorf("eth_getBalance params = %v, want [%s latest]", p, eip155Address)
	}
}

// TestNetworkMetadata checks the per-network static metadata of all three
// EVM networks (ADR 0009): registry ID, EVM chain ID, display name, ADR 0007
// chain metadata, decimals, explorer tx URL, and history API flavor.
func TestNetworkMetadata(t *testing.T) {
	cases := []struct {
		n       Network
		id      chains.ID
		chainID uint64
		name    string
		info    chains.ChainInfo
		txBase  string
		flavor  HistoryAPI
	}{
		{Hoodi, chains.IDETH, 560048, "Ethereum Hoodi",
			chains.ChainInfo{Blockchain: "Ethereum", Network: "Hoodi", Currency: "ETH", CurrencyName: "Testnet ETH"},
			"https://hoodi.etherscan.io/tx/", HistoryBlockscout},
		{Sepolia, chains.IDETHSEP, 11155111, "Ethereum Sepolia",
			chains.ChainInfo{Blockchain: "Ethereum", Network: "Sepolia", Currency: "ETH", CurrencyName: "Sepolia testnet ETH"},
			"https://sepolia.etherscan.io/tx/", HistoryEtherscan},
		{BaseSepolia, chains.IDBASESEP, 84532, "Base Sepolia",
			chains.ChainInfo{Blockchain: "Base", Network: "Sepolia", Currency: "ETH", CurrencyName: "Base Sepolia testnet ETH"},
			"https://sepolia.basescan.org/tx/", HistoryBlockscout},
	}
	for _, tc := range cases {
		c := New(tc.n, "", "")
		if c.ID() != tc.id {
			t.Errorf("%s: ID() = %q, want %q", tc.name, c.ID(), tc.id)
		}
		if c.DisplayName() != tc.name {
			t.Errorf("%s: DisplayName() = %q", tc.name, c.DisplayName())
		}
		if c.Decimals() != 18 {
			t.Errorf("%s: Decimals() = %d, want 18", tc.name, c.Decimals())
		}
		if got := c.Info(); got != tc.info {
			t.Errorf("%s: Info() = %+v, want %+v", tc.name, got, tc.info)
		}
		if got := c.ExplorerTxURL("0xabc"); got != tc.txBase+"0xabc" {
			t.Errorf("%s: ExplorerTxURL = %q, want %q", tc.name, got, tc.txBase+"0xabc")
		}
		ch := newChain(tc.n, "http://127.0.0.1:1", "http://127.0.0.1:1")
		if ch.network.ChainID != tc.chainID {
			t.Errorf("%s: ChainID = %d, want %d", tc.name, ch.network.ChainID, tc.chainID)
		}
		if ch.network.HistoryFlavor != tc.flavor {
			t.Errorf("%s: HistoryFlavor = %d, want %d", tc.name, ch.network.HistoryFlavor, tc.flavor)
		}
	}
}

// TestFactoryRegistrationEVMNetworks checks that all three EVM chain IDs are
// registered and that per-network endpoint configuration flows through the
// factories (ADR 0006, ADR 0009).
func TestFactoryRegistrationEVMNetworks(t *testing.T) {
	for _, id := range []chains.ID{chains.IDETH, chains.IDETHSEP, chains.IDBASESEP} {
		c, err := chains.Get(id, chains.Config{})
		if err != nil {
			t.Fatalf("chains.Get(%q): %v", id, err)
		}
		if c.ID() != id {
			t.Errorf("factory-built chain ID = %q, want %q", c.ID(), id)
		}
	}

	c, err := chains.Get(chains.IDETHSEP, chains.Config{
		ETHSepoliaRPCURL:     "http://example.invalid",
		ETHSepoliaHistoryAPI: "http://example.invalid/history",
	})
	if err != nil {
		t.Fatalf("chains.Get(IDETHSEP, cfg): %v", err)
	}
	if got := c.(*chain).historyAPI; got != "http://example.invalid/history" {
		t.Errorf("Sepolia historyAPI = %q, want configured value", got)
	}

	c2, err := chains.Get(chains.IDBASESEP, chains.Config{
		BaseSepoliaRPCURL:      "http://example.invalid",
		BaseSepoliaExplorerAPI: "http://example.invalid/api/v2",
	})
	if err != nil {
		t.Fatalf("chains.Get(IDBASESEP, cfg): %v", err)
	}
	if got := c2.(*chain).historyAPI; got != "http://example.invalid/api/v2" {
		t.Errorf("Base Sepolia historyAPI = %q, want configured value", got)
	}
}

// TestChainIDEnforcementPerNetwork checks that each network verifies the
// endpoint against its OWN expected chain ID (ADR 0002, ADR 0009): a Sepolia
// chain pointed at a Hoodi endpoint must be refused.
func TestChainIDEnforcementPerNetwork(t *testing.T) {
	fake := newFakeRPC(t, func(method string, params json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x88bb0", nil // Hoodi 560048, not Sepolia
		default:
			return nil, fmt.Errorf("unexpected method %s", method)
		}
	})
	c := newChain(Sepolia, fake.URL(), "http://127.0.0.1:1")
	_, err := c.Balance(context.Background(), eip155Address)
	if err == nil {
		t.Fatal("Balance succeeded against a wrong-network endpoint")
	}
	if !strings.Contains(err.Error(), "ADR 0002") {
		t.Errorf("error %q does not mention ADR 0002", err)
	}
	if !strings.Contains(err.Error(), "Sepolia") {
		t.Errorf("error %q does not name the expected network", err)
	}
}
