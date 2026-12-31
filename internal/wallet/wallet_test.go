package wallet

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
)

// testWallet builds a wallet as a chain package would return it from
// NewWallet: no ID, no CreatedAt — the store assigns both.
func testWallet(chain chains.ID, label string) *chains.Wallet {
	return &chains.Wallet{
		Chain:         chain,
		Label:         label,
		Address:       "addr-" + string(chain) + "-" + label,
		PrivateKeyHex: strings.Repeat("ab", 32),
	}
}

func TestOpenCreateReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data", "wallets.json") // "data" does not exist yet
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("store file not created by Open: %v", err)
	}

	w1 := testWallet(chains.IDTBTC, "one")
	w2 := testWallet(chains.IDTBTC, "two")
	w3 := testWallet(chains.IDETH, "three")
	for _, w := range []*chains.Wallet{w1, w2, w3} {
		if err := s.Add(w); err != nil {
			t.Fatalf("Add: %v", err)
		}
	}
	if w1.ID != "tbtc-1" || w2.ID != "tbtc-2" || w3.ID != "eth-hoodi-1" {
		t.Fatalf("unexpected IDs: %q %q %q", w1.ID, w2.ID, w3.ID)
	}
	if w1.CreatedAt.IsZero() {
		t.Fatal("CreatedAt not set by Add")
	}

	// No tmp files left behind by the atomic writes. The persistent lock
	// sidecar (wallets.json.lock) is expected next to the store file.
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	if !names["wallets.json"] {
		t.Errorf("wallets.json missing after Adds: %v", entries)
	}
	if !names["wallets.json.lock"] {
		t.Errorf("lock sidecar missing after Adds: %v", entries)
	}
	for n := range names {
		if strings.HasPrefix(n, ".wallets-") && strings.HasSuffix(n, ".tmp") {
			t.Errorf("tmp file left behind: %s", n)
		}
	}

	// Reload: full round-trip.
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	all := s2.List("")
	if len(all) != 3 {
		t.Fatalf("want 3 wallets after reload, got %d", len(all))
	}
	got := all[0]
	if got.ID != w1.ID || got.Chain != w1.Chain || got.Label != w1.Label ||
		got.Address != w1.Address || got.PrivateKeyHex != w1.PrivateKeyHex ||
		!got.CreatedAt.Equal(w1.CreatedAt) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, w1)
	}

	// Chain filter.
	if n := len(s2.List(chains.IDTBTC)); n != 2 {
		t.Errorf("List(tbtc) = %d wallets, want 2", n)
	}
	if n := len(s2.List(chains.IDSOL)); n != 0 {
		t.Errorf("List(sol-testnet) = %d wallets, want 0", n)
	}

	// ID sequence continues after reload (max suffix + 1).
	w4 := testWallet(chains.IDTBTC, "four")
	if err := s2.Add(w4); err != nil {
		t.Fatalf("Add after reload: %v", err)
	}
	if w4.ID != "tbtc-3" {
		t.Errorf("ID after reload = %q, want tbtc-3", w4.ID)
	}

	// Get round-trip.
	g, err := s2.Get("eth-hoodi-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if g.Address != w3.Address || g.PrivateKeyHex != w3.PrivateKeyHex {
		t.Errorf("Get returned wrong wallet: %+v", g)
	}
}

func TestPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode bits are not meaningful on windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "data", "wallets.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.Add(testWallet(chains.IDTBTC, "one")); err != nil {
		t.Fatalf("Add: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0600 {
		t.Errorf("store file mode = %o, want 600", got)
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if got := di.Mode().Perm(); got != 0700 {
		t.Errorf("data dir mode = %o, want 700", got)
	}
}

func TestOpenCorruptJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallets.json")
	if err := os.WriteFile(path, []byte("{not json"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("want error for corrupt JSON, got nil")
	}
}

func TestOpenUnsupportedVersion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wallets.json")
	if err := os.WriteFile(path, []byte(`{"version":99,"wallets":[]}`), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("want error for unsupported version, got nil")
	}
}

func TestGetMissing(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "wallets.json"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.Get("tbtc-99"); err == nil {
		t.Fatal("want error for missing wallet, got nil")
	}
}

func TestListReturnsCopies(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "wallets.json"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	w := testWallet(chains.IDTBTC, "one")
	if err := s.Add(w); err != nil {
		t.Fatalf("Add: %v", err)
	}
	listed := s.List("")
	if len(listed) != 1 {
		t.Fatalf("List returned %d wallets, want 1", len(listed))
	}
	// Mutating a listed copy must not affect the store.
	listed[0].Label = "mutated"
	listed[0].PrivateKeyHex = "mutated"
	again, err := s.Get(w.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if again.Label == "mutated" || again.PrivateKeyHex == "mutated" {
		t.Error("List/Get returned shared pointers: mutation leaked into the store")
	}
}
