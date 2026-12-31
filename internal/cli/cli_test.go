package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/wallet"
	"github.com/giovdk21/testnet-wallet-mcp/internal/walletops"
)

// fakePrivateKey is the key material every fake wallet carries; tests
// assert it never appears in any CLI output (stdout or stderr).
const fakePrivateKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeChain is a fully offline chains.Chain stub. Addresses starting with
// "good" are valid; everything else fails ValidateAddress.
type fakeChain struct {
	id          chains.ID
	name        string
	decimals    int
	info        chains.ChainInfo
	balanceBase string
	balanceErr  error
	txs         []chains.Tx
	txsErr      error
	sendHash    string
	sendErr     error

	lastSendTo     string
	lastSendAmount string
}

func (f *fakeChain) ID() chains.ID       { return f.id }
func (f *fakeChain) DisplayName() string { return f.name }
func (f *fakeChain) Decimals() int       { return f.decimals }

func (f *fakeChain) Info() chains.ChainInfo {
	if f.info != (chains.ChainInfo{}) {
		return f.info
	}
	return chains.ChainInfo{Blockchain: "Fake", Network: f.name, Currency: "FAKE", CurrencyName: "Fake coin"}
}

func (f *fakeChain) NewWallet(label string) (*chains.Wallet, error) {
	return &chains.Wallet{
		Chain:         f.id,
		Label:         label,
		Address:       "addr-" + string(f.id),
		PrivateKeyHex: fakePrivateKey,
	}, nil
}

func (f *fakeChain) ValidateAddress(address string) error {
	if !strings.HasPrefix(address, "good") {
		return fmt.Errorf("invalid address %q", address)
	}
	return nil
}

func (f *fakeChain) Balance(ctx context.Context, address string) (string, error) {
	if f.balanceErr != nil {
		return "", f.balanceErr
	}
	return f.balanceBase, nil
}

func (f *fakeChain) ListTransactions(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	if f.txsErr != nil {
		return nil, f.txsErr
	}
	if len(f.txs) > limit {
		return f.txs[:limit], nil
	}
	return f.txs, nil
}

func (f *fakeChain) Send(ctx context.Context, w *chains.Wallet, to string, amountBase string) (string, error) {
	f.lastSendTo = to
	f.lastSendAmount = amountBase
	if f.sendErr != nil {
		return "", f.sendErr
	}
	return f.sendHash, nil
}

func (f *fakeChain) ExplorerTxURL(txHash string) string {
	return "https://explorer.example/tx/" + txHash
}

// testEnv bundles the CLI deps with the buffers the test asserts on.
type testEnv struct {
	deps   *Deps
	stdout *bytes.Buffer
	stderr *bytes.Buffer
}

func newTestEnv(t *testing.T, fakes map[chains.ID]*fakeChain, stdin string) *testEnv {
	t.Helper()
	store, err := wallet.Open(filepath.Join(t.TempDir(), "wallets.json"))
	if err != nil {
		t.Fatalf("wallet.Open: %v", err)
	}
	env := &testEnv{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	env.deps = &Deps{
		Ops: &walletops.Deps{
			Store: store,
			ChainGetter: func(id chains.ID) (chains.Chain, error) {
				if c, ok := fakes[id]; ok {
					return c, nil
				}
				return nil, fmt.Errorf("unknown chain %q", string(id))
			},
		},
		Stdout: env.stdout,
		Stderr: env.stderr,
		Stdin:  strings.NewReader(stdin),
	}
	return env
}

// assertNoPrivateKey fails if key material or a private-key field name
// appears in anything the CLI printed.
func assertNoPrivateKey(t *testing.T, env *testEnv) {
	t.Helper()
	for name, s := range map[string]string{"stdout": env.stdout.String(), "stderr": env.stderr.String()} {
		if strings.Contains(s, fakePrivateKey) {
			t.Errorf("%s contains private key material: %s", name, s)
		}
		if strings.Contains(s, "private_key") || strings.Contains(s, "PrivateKey") {
			t.Errorf("%s contains a private-key field name: %s", name, s)
		}
	}
}

func TestCreateListDepositFlow(t *testing.T) {
	btc := &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8, balanceBase: "100000"}
	env := newTestEnv(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc}, "")
	ctx := context.Background()

	// create, text output.
	if err := Create(ctx, env.deps, "tbtc", "first", false); err != nil {
		t.Fatalf("Create: %v", err)
	}
	out := env.stdout.String()
	for _, want := range []string{"created wallet tbtc-1", "Bitcoin testnet3", "Fake / Bitcoin testnet3 / FAKE", "label:   first", "address: addr-tbtc"} {
		if !strings.Contains(out, want) {
			t.Errorf("create output missing %q:\n%s", want, out)
		}
	}

	// list, text output with balance.
	env.stdout.Reset()
	if err := List(ctx, env.deps, "", true, false); err != nil {
		t.Fatalf("List: %v", err)
	}
	out = env.stdout.String()
	for _, want := range []string{"1 wallet(s):", "tbtc-1", "address=addr-tbtc", "balance=0.001 FAKE (100000 base units)"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q:\n%s", want, out)
		}
	}

	// list, --json emits the walletops output struct.
	env.stdout.Reset()
	if err := List(ctx, env.deps, "", false, true); err != nil {
		t.Fatalf("List --json: %v", err)
	}
	var decoded struct {
		Wallets []struct {
			ID      string `json:"id"`
			Address string `json:"address"`
		} `json:"wallets"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal(env.stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("list --json is not valid JSON: %v\n%s", err, env.stdout.String())
	}
	if decoded.Count != 1 || decoded.Wallets[0].ID != "tbtc-1" || decoded.Wallets[0].Address != "addr-tbtc" {
		t.Errorf("list --json decoded = %+v", decoded)
	}

	// list filtered by an unknown chain fails.
	if err := List(ctx, env.deps, "doge", false, false); err == nil {
		t.Error("List with unknown chain: want error, got nil")
	}

	// deposit, text output with URI and instructions.
	env.stdout.Reset()
	if err := Deposit(ctx, env.deps, "tbtc-1", false); err != nil {
		t.Fatalf("Deposit: %v", err)
	}
	out = env.stdout.String()
	for _, want := range []string{"deposit address for tbtc-1", "address: addr-tbtc", "uri:     addr-tbtc", "send:"} {
		// The fake chain ID is tbtc, so the URI scheme is bitcoin:.
		if want == "uri:     addr-tbtc" {
			want = "uri:     bitcoin:addr-tbtc"
		}
		if !strings.Contains(out, want) {
			t.Errorf("deposit output missing %q:\n%s", want, out)
		}
	}
	if err := Deposit(ctx, env.deps, "tbtc-99", false); err == nil {
		t.Error("Deposit with missing wallet: want error, got nil")
	}

	assertNoPrivateKey(t, env)
}

func TestBalanceAndTransactions(t *testing.T) {
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	btc := &fakeChain{
		id:          chains.IDTBTC,
		name:        "Bitcoin testnet3",
		decimals:    8,
		balanceBase: "12345678",
		txs: []chains.Tx{
			{Hash: "h1", From: "addr-tbtc", To: "good-b", AmountBase: "100000", FeeBase: "100", Time: when, Incoming: false, Confirmations: 3, Status: "confirmed"},
			{Hash: "h2", From: "good-a", To: "addr-tbtc", AmountBase: "50000", FeeBase: "100", Time: when, Incoming: true, Confirmations: 0, Status: "pending"},
		},
	}
	env := newTestEnv(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc}, "")
	ctx := context.Background()
	if err := Create(ctx, env.deps, "tbtc", "", false); err != nil {
		t.Fatalf("Create: %v", err)
	}

	env.stdout.Reset()
	if err := Balance(ctx, env.deps, "tbtc-1", false); err != nil {
		t.Fatalf("Balance: %v", err)
	}
	out := env.stdout.String()
	for _, want := range []string{"tbtc-1", "Fake / Bitcoin testnet3 / FAKE", "address: addr-tbtc", "balance: 0.12345678 FAKE (12345678 base units)"} {
		if !strings.Contains(out, want) {
			t.Errorf("balance output missing %q:\n%s", want, out)
		}
	}
	if err := Balance(ctx, env.deps, "tbtc-99", false); err == nil {
		t.Error("Balance with missing wallet: want error, got nil")
	}

	env.stdout.Reset()
	if err := Transactions(ctx, env.deps, "tbtc-1", 10, false); err != nil {
		t.Fatalf("Transactions: %v", err)
	}
	out = env.stdout.String()
	for _, want := range []string{"2 transaction(s), newest first:", "h1", "outgoing", "0.001 FAKE (100000 base)", "fee 0.000001 (100 base)", "conf=3", "confirmed", "h2", "incoming", "pending", "from=addr-tbtc  to=good-b"} {
		if !strings.Contains(out, want) {
			t.Errorf("txs output missing %q:\n%s", want, out)
		}
	}

	// --json round-trip.
	env.stdout.Reset()
	if err := Transactions(ctx, env.deps, "tbtc-1", 10, true); err != nil {
		t.Fatalf("Transactions --json: %v", err)
	}
	var decoded struct {
		Transactions []struct {
			Hash   string `json:"hash"`
			Amount string `json:"amount"`
		} `json:"transactions"`
	}
	if err := json.Unmarshal(env.stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("txs --json is not valid JSON: %v", err)
	}
	if len(decoded.Transactions) != 2 || decoded.Transactions[0].Hash != "h1" || decoded.Transactions[0].Amount != "0.001" {
		t.Errorf("txs --json decoded = %+v", decoded)
	}

	assertNoPrivateKey(t, env)
}

func TestWithdrawConfirmation(t *testing.T) {
	newEnv := func(stdin string) (*testEnv, *fakeChain) {
		btc := &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8, sendHash: "deadbeefhash"}
		env := newTestEnv(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc}, stdin)
		if err := Create(context.Background(), env.deps, "tbtc", "", false); err != nil {
			t.Fatalf("Create: %v", err)
		}
		env.stdout.Reset()
		env.stderr.Reset()
		return env, btc
	}
	ctx := context.Background()

	// Typing "yes" confirms: the echo goes to stderr, the result to stdout.
	env, btc := newEnv("yes\n")
	if err := Withdraw(ctx, env.deps, "tbtc-1", "good-b", "0.001", false, false); err != nil {
		t.Fatalf("Withdraw with confirmation: %v", err)
	}
	if btc.lastSendTo != "good-b" || btc.lastSendAmount != "100000" {
		t.Errorf("Send called with to=%q amount=%q, want good-b/100000", btc.lastSendTo, btc.lastSendAmount)
	}
	errOut := env.stderr.String()
	for _, want := range []string{"confirm withdraw:", "wallet:  tbtc-1 (addr-tbtc)", "to:      good-b", "amount:  0.001 FAKE (100000 base units)", "type 'yes' to confirm:"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("confirmation echo missing %q:\n%s", want, errOut)
		}
	}
	out := env.stdout.String()
	for _, want := range []string{"withdrawn 0.001 FAKE (100000 base units)", "tx hash:  deadbeefhash", "explorer: https://explorer.example/tx/deadbeefhash"} {
		if !strings.Contains(out, want) {
			t.Errorf("withdraw output missing %q:\n%s", want, out)
		}
	}
	assertNoPrivateKey(t, env)

	// Anything else aborts before anything is signed or broadcast.
	env, btc = newEnv("no\n")
	if err := Withdraw(ctx, env.deps, "tbtc-1", "good-b", "0.001", false, false); err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Errorf("Withdraw with 'no': want aborted error, got %v", err)
	}
	if btc.lastSendTo != "" {
		t.Errorf("Send was called despite aborted confirmation (to=%q)", btc.lastSendTo)
	}
	if strings.Contains(env.stdout.String(), "withdrawn") {
		t.Errorf("stdout shows a result despite abort:\n%s", env.stdout.String())
	}

	// --yes skips the prompt entirely (empty stdin still succeeds).
	env, btc = newEnv("")
	if err := Withdraw(ctx, env.deps, "tbtc-1", "good-b", "0.001", true, false); err != nil {
		t.Fatalf("Withdraw --yes: %v", err)
	}
	if btc.lastSendTo != "good-b" {
		t.Errorf("Send not called with --yes")
	}
	if strings.Contains(env.stderr.String(), "confirm withdraw") {
		t.Errorf("--yes still prompted:\n%s", env.stderr.String())
	}

	// Validation failures happen before any prompt.
	env, btc = newEnv("yes\n")
	if err := Withdraw(ctx, env.deps, "tbtc-1", "good-b", "abc", false, false); err == nil {
		t.Error("Withdraw with invalid amount: want error, got nil")
	}
	if err := Withdraw(ctx, env.deps, "tbtc-1", "bad-b", "0.001", false, false); err == nil {
		t.Error("Withdraw with invalid address: want error, got nil")
	}
	if err := Withdraw(ctx, env.deps, "tbtc-99", "good-b", "0.001", false, false); err == nil {
		t.Error("Withdraw with missing wallet: want error, got nil")
	}
	if strings.Contains(env.stderr.String(), "confirm withdraw") {
		t.Errorf("prompt shown despite validation failure:\n%s", env.stderr.String())
	}
	if btc.lastSendTo != "" {
		t.Errorf("Send called despite validation failures")
	}

	// Send failure propagates.
	env, btc = newEnv("yes\n")
	btc.sendErr = fmt.Errorf("broadcast failed")
	if err := Withdraw(ctx, env.deps, "tbtc-1", "good-b", "0.001", false, false); err == nil || !strings.Contains(err.Error(), "broadcast failed") {
		t.Errorf("Withdraw with send failure: want error, got %v", err)
	}

	// --json withdraw keeps stdout machine-clean: the prompt is on stderr.
	env, btc = newEnv("yes\n")
	if err := Withdraw(ctx, env.deps, "tbtc-1", "good-b", "0.001", false, true); err != nil {
		t.Fatalf("Withdraw --json: %v", err)
	}
	var decoded struct {
		TxHash string `json:"tx_hash"`
		Amount string `json:"amount"`
	}
	if err := json.Unmarshal(env.stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("withdraw --json stdout is not pure JSON: %v\n%s", err, env.stdout.String())
	}
	if decoded.TxHash != "deadbeefhash" || decoded.Amount != "0.001" {
		t.Errorf("withdraw --json decoded = %+v", decoded)
	}
	if !strings.Contains(env.stderr.String(), "confirm withdraw") {
		t.Errorf("withdraw --json: prompt missing from stderr:\n%s", env.stderr.String())
	}
	assertNoPrivateKey(t, env)
}
