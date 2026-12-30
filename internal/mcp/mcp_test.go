package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/wallet"
)

// fakePrivateKey is the key material every fake wallet carries; tests
// assert it never appears in any tool output.
const fakePrivateKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeChain is a fully offline chains.Chain stub. Addresses starting with
// "good" are valid; everything else fails ValidateAddress.
type fakeChain struct {
	id          chains.ID
	name        string
	decimals    int
	info        chains.ChainInfo // optional; Info() derives a default when zero
	balanceBase string
	balanceErr  error
	txs         []chains.Tx
	txsErr      error
	sendHash    string
	sendErr     error
	newErr      error

	lastSendTo     string
	lastSendAmount string
	lastSendWallet *chains.Wallet
}

func (f *fakeChain) ID() chains.ID       { return f.id }
func (f *fakeChain) DisplayName() string { return f.name }
func (f *fakeChain) Decimals() int       { return f.decimals }

// Info returns the fake's metadata (ADR 0007). When f.info is unset, a
// default is derived from the fake's id/name so existing tests keep working.
func (f *fakeChain) Info() chains.ChainInfo {
	if f.info != (chains.ChainInfo{}) {
		return f.info
	}
	return chains.ChainInfo{Blockchain: "Fake", Network: f.name, Currency: "FAKE", CurrencyName: "Fake coin"}
}

func (f *fakeChain) NewWallet(label string) (*chains.Wallet, error) {
	if f.newErr != nil {
		return nil, f.newErr
	}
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
	f.lastSendWallet = w
	if f.sendErr != nil {
		return "", f.sendErr
	}
	return f.sendHash, nil
}

func (f *fakeChain) ExplorerTxURL(txHash string) string {
	return "https://explorer.example/tx/" + txHash
}

// newTestDeps builds Deps with a real store in a temp dir and a
// ChainGetter that resolves only the given fake chains.
func newTestDeps(t *testing.T, fakes map[chains.ID]*fakeChain) *Deps {
	t.Helper()
	store, err := wallet.Open(filepath.Join(t.TempDir(), "wallets.json"))
	if err != nil {
		t.Fatalf("wallet.Open: %v", err)
	}
	return &Deps{
		Store:   store,
		Config:  chains.Config{},
		Version: "test",
		ChainGetter: func(id chains.ID) (chains.Chain, error) {
			if c, ok := fakes[id]; ok {
				return c, nil
			}
			return nil, fmt.Errorf("unknown chain %q", string(id))
		},
	}
}

// assertNoPrivateKey marshals each output and fails if key material or a
// private_key field appears anywhere.
func assertNoPrivateKey(t *testing.T, outs ...any) {
	t.Helper()
	for _, o := range outs {
		b, err := json.Marshal(o)
		if err != nil {
			t.Fatalf("marshal output: %v", err)
		}
		s := string(b)
		if strings.Contains(s, fakePrivateKey) {
			t.Errorf("output contains private key material: %s", s)
		}
		if strings.Contains(s, "private_key") || strings.Contains(s, "PrivateKey") {
			t.Errorf("output contains a private-key field: %s", s)
		}
	}
}

func TestNewServer(t *testing.T) {
	d := newTestDeps(t, map[chains.ID]*fakeChain{
		chains.IDTBTC: &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8},
	})
	if srv := NewServer(d); srv == nil {
		t.Fatal("NewServer returned nil")
	}
}

func TestCreateAndListFlow(t *testing.T) {
	btc := &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8, balanceBase: "100000"}
	eth := &fakeChain{id: chains.IDETH, name: "Ethereum Hoodi", decimals: 18, balanceBase: "0"}
	d := newTestDeps(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc, chains.IDETH: eth})
	ctx := context.Background()

	create := CreateWallet(d)
	res, out, err := create(ctx, nil, CreateWalletInput{Chain: "tbtc", Label: "first"})
	if err != nil {
		t.Fatalf("create_wallet: %v", err)
	}
	if res != nil {
		t.Fatalf("expected nil CallToolResult on success, got %+v", res)
	}
	if out.Wallet.ID != "tbtc-1" {
		t.Errorf("wallet id = %q, want tbtc-1", out.Wallet.ID)
	}
	if out.Wallet.Chain != "tbtc" || out.Wallet.ChainName != "Bitcoin testnet3" {
		t.Errorf("chain = %q/%q", out.Wallet.Chain, out.Wallet.ChainName)
	}
	if out.Wallet.Label != "first" || out.Wallet.Address != "addr-tbtc" {
		t.Errorf("label/address = %q/%q", out.Wallet.Label, out.Wallet.Address)
	}

	if _, out2, err := create(ctx, nil, CreateWalletInput{Chain: "tbtc"}); err != nil {
		t.Fatalf("second create: %v", err)
	} else if out2.Wallet.ID != "tbtc-2" {
		t.Errorf("second wallet id = %q, want tbtc-2", out2.Wallet.ID)
	}
	if _, out3, err := create(ctx, nil, CreateWalletInput{Chain: "eth-hoodi"}); err != nil {
		t.Fatalf("eth create: %v", err)
	} else if out3.Wallet.ID != "eth-hoodi-1" {
		t.Errorf("eth wallet id = %q, want eth-hoodi-1", out3.Wallet.ID)
	}

	list := ListWallets(d)
	_, lout, err := list(ctx, nil, ListWalletsInput{})
	if err != nil {
		t.Fatalf("list_wallets: %v", err)
	}
	if lout.Count != 3 || len(lout.Wallets) != 3 {
		t.Fatalf("count = %d, len = %d, want 3", lout.Count, len(lout.Wallets))
	}

	_, fout, err := list(ctx, nil, ListWalletsInput{Chain: "eth-hoodi"})
	if err != nil {
		t.Fatalf("list_wallets filtered: %v", err)
	}
	if fout.Count != 1 || fout.Wallets[0].ID != "eth-hoodi-1" {
		t.Fatalf("filtered list = %+v", fout)
	}

	// Balances only when asked; display conversion via Decimals().
	_, nout, err := list(ctx, nil, ListWalletsInput{IncludeBalance: false})
	if err != nil {
		t.Fatalf("list_wallets no-balance: %v", err)
	}
	for _, w := range nout.Wallets {
		if w.Balance != "" || w.BalanceBase != "" || w.BalanceError != "" {
			t.Errorf("balance fields set without include_balance: %+v", w)
		}
	}
	_, bout, err := list(ctx, nil, ListWalletsInput{IncludeBalance: true})
	if err != nil {
		t.Fatalf("list_wallets with balance: %v", err)
	}
	for _, w := range bout.Wallets {
		if w.Chain == "tbtc" && (w.Balance != "0.001" || w.BalanceBase != "100000") {
			t.Errorf("tbtc balance = %q (%q), want 0.001 (100000)", w.Balance, w.BalanceBase)
		}
		if w.Chain == "eth-hoodi" && (w.Balance != "0" || w.BalanceBase != "0") {
			t.Errorf("eth balance = %q (%q), want 0 (0)", w.Balance, w.BalanceBase)
		}
	}

	assertNoPrivateKey(t, out, lout, fout, nout, bout)
}

func TestUnknownChain(t *testing.T) {
	d := newTestDeps(t, map[chains.ID]*fakeChain{
		chains.IDTBTC: &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8},
	})
	ctx := context.Background()
	if _, _, err := CreateWallet(d)(ctx, nil, CreateWalletInput{Chain: "doge"}); err == nil {
		t.Error("create_wallet with unknown chain: want error, got nil")
	}
	if _, _, err := ListWallets(d)(ctx, nil, ListWalletsInput{Chain: "doge"}); err == nil {
		t.Error("list_wallets with unknown chain: want error, got nil")
	}
}

func TestListWalletsBalanceError(t *testing.T) {
	btc := &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8, balanceErr: fmt.Errorf("node unreachable")}
	d := newTestDeps(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc})
	ctx := context.Background()
	if _, _, err := CreateWallet(d)(ctx, nil, CreateWalletInput{Chain: "tbtc"}); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, out, err := ListWallets(d)(ctx, nil, ListWalletsInput{IncludeBalance: true})
	if err != nil {
		t.Fatalf("list_wallets: %v", err)
	}
	if out.Count != 1 {
		t.Fatalf("count = %d, want 1 (balance failure must not fail the list)", out.Count)
	}
	w := out.Wallets[0]
	if w.BalanceError == "" {
		t.Error("want balance_error set on fetch failure")
	}
	if w.Balance != "" || w.BalanceBase != "" {
		t.Errorf("balance fields must be empty on failure: %+v", w)
	}
	assertNoPrivateKey(t, out)
}

func TestGetBalance(t *testing.T) {
	btc := &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8, balanceBase: "12345678"}
	d := newTestDeps(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc})
	ctx := context.Background()
	_, cout, err := CreateWallet(d)(ctx, nil, CreateWalletInput{Chain: "tbtc"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	_, out, err := GetBalance(d)(ctx, nil, GetBalanceInput{WalletID: cout.Wallet.ID})
	if err != nil {
		t.Fatalf("get_balance: %v", err)
	}
	if out.Balance != "0.12345678" || out.BalanceBase != "12345678" {
		t.Errorf("balance = %q (%q), want 0.12345678 (12345678)", out.Balance, out.BalanceBase)
	}
	if out.WalletID != "tbtc-1" || out.Chain != "tbtc" || out.Address != "addr-tbtc" {
		t.Errorf("unexpected output: %+v", out)
	}
	if _, _, err := GetBalance(d)(ctx, nil, GetBalanceInput{WalletID: "tbtc-99"}); err == nil {
		t.Error("get_balance with missing wallet: want error, got nil")
	}
	assertNoPrivateKey(t, out)
}

func TestListTransactions(t *testing.T) {
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	many := make([]chains.Tx, 60)
	for i := range many {
		many[i] = chains.Tx{Hash: fmt.Sprintf("h%02d", i), From: "good-a", To: "addr-tbtc", AmountBase: "100000", FeeBase: "100", Time: when, Incoming: true, Confirmations: 1, Status: "confirmed"}
	}
	btc := &fakeChain{
		id:       chains.IDTBTC,
		name:     "Bitcoin testnet3",
		decimals: 8,
		txs: []chains.Tx{
			{Hash: "h1", From: "addr-tbtc", To: "good-b", AmountBase: "100000", FeeBase: "100", Time: when, Incoming: false, Confirmations: 3, Status: "confirmed"},
			{Hash: "h2", From: "good-a", To: "addr-tbtc", AmountBase: "50000", FeeBase: "100", Time: when, Incoming: true, Confirmations: 0, Status: "pending"},
		},
	}
	d := newTestDeps(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc})
	ctx := context.Background()
	_, cout, err := CreateWallet(d)(ctx, nil, CreateWalletInput{Chain: "tbtc"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	list := ListTransactions(d)

	_, out, err := list(ctx, nil, ListTransactionsInput{WalletID: cout.Wallet.ID})
	if err != nil {
		t.Fatalf("list_transactions: %v", err)
	}
	if out.WalletID != "tbtc-1" || len(out.Transactions) != 2 {
		t.Fatalf("unexpected output: %+v", out)
	}
	tx0 := out.Transactions[0]
	if tx0.Hash != "h1" || tx0.From != "addr-tbtc" || tx0.To != "good-b" {
		t.Errorf("tx0 identity fields: %+v", tx0)
	}
	if tx0.Amount != "0.001" || tx0.AmountBase != "100000" {
		t.Errorf("tx0 amount = %q (%q), want 0.001 (100000)", tx0.Amount, tx0.AmountBase)
	}
	if tx0.Fee != "0.000001" || tx0.FeeBase != "100" {
		t.Errorf("tx0 fee = %q (%q), want 0.000001 (100)", tx0.Fee, tx0.FeeBase)
	}
	if tx0.Time != when.Format(time.RFC3339) {
		t.Errorf("tx0 time = %q, want %q", tx0.Time, when.Format(time.RFC3339))
	}
	if tx0.Incoming || tx0.Confirmations != 3 || tx0.Status != "confirmed" {
		t.Errorf("tx0 flags: %+v", tx0)
	}
	if !out.Transactions[1].Incoming || out.Transactions[1].Status != "pending" {
		t.Errorf("tx1 flags: %+v", out.Transactions[1])
	}

	// Default limit 10 and cap 50 against a 60-tx fake.
	btc.txs = many
	_, def, err := list(ctx, nil, ListTransactionsInput{WalletID: cout.Wallet.ID})
	if err != nil {
		t.Fatalf("list_transactions default limit: %v", err)
	}
	if len(def.Transactions) != 10 {
		t.Errorf("default limit returned %d txs, want 10", len(def.Transactions))
	}
	_, capped, err := list(ctx, nil, ListTransactionsInput{WalletID: cout.Wallet.ID, Limit: 500})
	if err != nil {
		t.Fatalf("list_transactions cap: %v", err)
	}
	if len(capped.Transactions) != 50 {
		t.Errorf("limit 500 returned %d txs, want cap 50", len(capped.Transactions))
	}

	if _, _, err := list(ctx, nil, ListTransactionsInput{WalletID: "tbtc-99"}); err == nil {
		t.Error("list_transactions with missing wallet: want error, got nil")
	}
	assertNoPrivateKey(t, out, def, capped)
}

func TestDeposit(t *testing.T) {
	fakes := map[chains.ID]*fakeChain{
		chains.IDTBTC:  &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8},
		chains.IDTBTC4: &fakeChain{id: chains.IDTBTC4, name: "Bitcoin testnet4", decimals: 8},
		chains.IDETH:   &fakeChain{id: chains.IDETH, name: "Ethereum Hoodi", decimals: 18},
		chains.IDSOL:   &fakeChain{id: chains.IDSOL, name: "Solana testnet", decimals: 9},
	}
	wantURI := map[chains.ID]string{
		chains.IDTBTC:  "bitcoin:addr-tbtc",
		chains.IDTBTC4: "bitcoin:addr-tbtc4",
		chains.IDETH:   "ethereum:addr-eth-hoodi",
		chains.IDSOL:   "addr-sol-testnet",
	}
	d := newTestDeps(t, fakes)
	ctx := context.Background()
	for id, f := range fakes {
		_, cout, err := CreateWallet(d)(ctx, nil, CreateWalletInput{Chain: string(id)})
		if err != nil {
			t.Fatalf("create %s: %v", id, err)
		}
		_, out, err := Deposit(d)(ctx, nil, DepositInput{WalletID: cout.Wallet.ID})
		if err != nil {
			t.Fatalf("deposit %s: %v", id, err)
		}
		if out.URI != wantURI[id] {
			t.Errorf("%s: uri = %q, want %q", id, out.URI, wantURI[id])
		}
		if out.Address != "addr-"+string(id) {
			t.Errorf("%s: address = %q", id, out.Address)
		}
		if out.Chain != string(id) || out.ChainName != f.name {
			t.Errorf("%s: chain = %q/%q", id, out.Chain, out.ChainName)
		}
		if out.Instructions == "" {
			t.Errorf("%s: empty instructions", id)
		}
		assertNoPrivateKey(t, out)
	}
	if _, _, err := Deposit(d)(ctx, nil, DepositInput{WalletID: "tbtc-99"}); err == nil {
		t.Error("deposit with missing wallet: want error, got nil")
	}
}

func TestWithdraw(t *testing.T) {
	btc := &fakeChain{id: chains.IDTBTC, name: "Bitcoin testnet3", decimals: 8, sendHash: "deadbeefhash"}
	d := newTestDeps(t, map[chains.ID]*fakeChain{chains.IDTBTC: btc})
	ctx := context.Background()
	_, cout, err := CreateWallet(d)(ctx, nil, CreateWalletInput{Chain: "tbtc"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	wd := Withdraw(d)
	wid := cout.Wallet.ID

	// Amount validation.
	for name, amount := range map[string]string{
		"non-numeric":       "abc",
		"zero":              "0",
		"zero with frac":    "0.000",
		"negative":          "-0.5",
		"too many decimals": "0.000000001",
		"empty":             "",
	} {
		if _, _, err := wd(ctx, nil, WithdrawInput{WalletID: wid, To: "good-b", Amount: amount}); err == nil {
			t.Errorf("%s amount %q: want error, got nil", name, amount)
		}
	}
	// Invalid recipient address.
	if _, _, err := wd(ctx, nil, WithdrawInput{WalletID: wid, To: "bad-b", Amount: "0.001"}); err == nil {
		t.Error("invalid address: want error, got nil")
	}
	// Missing wallet.
	if _, _, err := wd(ctx, nil, WithdrawInput{WalletID: "tbtc-99", To: "good-b", Amount: "0.001"}); err == nil {
		t.Error("missing wallet: want error, got nil")
	}

	// Success: display -> base conversion and explorer URL.
	_, out, err := wd(ctx, nil, WithdrawInput{WalletID: wid, To: "good-b", Amount: "0.001"})
	if err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if out.TxHash != "deadbeefhash" {
		t.Errorf("tx_hash = %q", out.TxHash)
	}
	if out.Amount != "0.001" || out.AmountBase != "100000" {
		t.Errorf("amount = %q (%q), want 0.001 (100000)", out.Amount, out.AmountBase)
	}
	if out.From != "addr-tbtc" || out.To != "good-b" || out.Chain != "tbtc" {
		t.Errorf("unexpected output: %+v", out)
	}
	if out.ExplorerURL != "https://explorer.example/tx/deadbeefhash" {
		t.Errorf("explorer_url = %q", out.ExplorerURL)
	}
	if btc.lastSendTo != "good-b" || btc.lastSendAmount != "100000" {
		t.Errorf("Send called with to=%q amount=%q, want good-b/100000", btc.lastSendTo, btc.lastSendAmount)
	}
	if btc.lastSendWallet == nil || btc.lastSendWallet.PrivateKeyHex != fakePrivateKey {
		t.Error("Send did not receive the stored wallet (with its key)")
	}
	assertNoPrivateKey(t, out)

	// Send failure propagates as a tool error.
	btc.sendErr = fmt.Errorf("broadcast failed")
	if _, _, err := wd(ctx, nil, WithdrawInput{WalletID: wid, To: "good-b", Amount: "0.001"}); err == nil {
		t.Error("send failure: want error, got nil")
	}
}

// TestChainMetadata verifies ADR 0007: wallet-bearing outputs carry
// blockchain, network, and cryptocurrency explicitly, and deposit
// instructions name them.
func TestChainMetadata(t *testing.T) {
	info := chains.ChainInfo{
		Blockchain:   "Zcash",
		Network:      "testnet",
		Currency:     "TAZ",
		CurrencyName: "Testnet Zcash",
	}
	fake := &fakeChain{id: "zec-testnet", name: "Zcash testnet", decimals: 8, info: info}
	d := newTestDeps(t, map[chains.ID]*fakeChain{"zec-testnet": fake})
	ctx := context.Background()

	_, cout, err := CreateWallet(d)(ctx, nil, CreateWalletInput{Chain: "zec-testnet"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	w := cout.Wallet
	if w.Blockchain != "Zcash" || w.Network != "testnet" || w.Currency != "TAZ" || w.CurrencyName != "Testnet Zcash" {
		t.Errorf("create_wallet metadata = %+v, want %+v", w, info)
	}

	_, dout, err := Deposit(d)(ctx, nil, DepositInput{WalletID: w.ID})
	if err != nil {
		t.Fatalf("deposit: %v", err)
	}
	if dout.Blockchain != "Zcash" || dout.Currency != "TAZ" {
		t.Errorf("deposit metadata = %+v", dout)
	}
	for _, want := range []string{"Testnet Zcash", "TAZ", "Zcash", "testnet"} {
		if !strings.Contains(dout.Instructions, want) {
			t.Errorf("instructions %q missing %q", dout.Instructions, want)
		}
	}

	_, lout, err := ListWallets(d)(ctx, nil, ListWalletsInput{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(lout.Wallets) != 1 || lout.Wallets[0].Currency != "TAZ" || lout.Wallets[0].Blockchain != "Zcash" {
		t.Errorf("list_wallets metadata = %+v", lout.Wallets)
	}
}
