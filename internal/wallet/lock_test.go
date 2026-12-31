package wallet

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
)

// TestAddMergesExternalWrites verifies the write-path lock + reload: a
// wallet added by another store instance (another process in production)
// between this instance's Open and its Add is merged in, not overwritten,
// and the ID sequence continues from the merged state.
func TestAddMergesExternalWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallets.json")
	s1, err := Open(path)
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("Open s2: %v", err)
	}

	w1 := testWallet(chains.IDTBTC, "one")
	if err := s1.Add(w1); err != nil {
		t.Fatalf("s1.Add: %v", err)
	}
	// s2 still holds its Open-time snapshot (only w1 is missing from it);
	// its Add must reload under the lock and see w1.
	w2 := testWallet(chains.IDTBTC, "two")
	if err := s2.Add(w2); err != nil {
		t.Fatalf("s2.Add: %v", err)
	}
	if w2.ID != "tbtc-2" {
		t.Errorf("w2.ID = %q, want tbtc-2 (reload must see w1)", w2.ID)
	}

	// The file must contain both wallets.
	s3, err := Open(path)
	if err != nil {
		t.Fatalf("Open s3: %v", err)
	}
	all := s3.List("")
	if len(all) != 2 {
		t.Fatalf("file holds %d wallets, want 2 (lost update?)", len(all))
	}
	ids := map[string]bool{}
	for _, w := range all {
		ids[w.ID] = true
	}
	if !ids["tbtc-1"] || !ids["tbtc-2"] {
		t.Errorf("file IDs = %v, want tbtc-1 and tbtc-2", ids)
	}

	// s2's own memory was refreshed by its Add (reload), so it sees both.
	if n := len(s2.List("")); n != 2 {
		t.Errorf("s2.List after its Add = %d wallets, want 2", n)
	}
	// s1's read snapshot is unchanged (reads never lock/reload): documented
	// behavior, asserted here so it stays deliberate.
	if n := len(s1.List("")); n != 1 {
		t.Errorf("s1.List = %d wallets, want 1 (read snapshot is from Open)", n)
	}
}

// TestConcurrentAddsNoLostUpdates hammers one store file from several
// independent store instances (separate lock file descriptors, like
// separate processes) and verifies no wallet is lost and all IDs are
// unique. Run with -race in CI.
func TestConcurrentAddsNoLostUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wallets.json")
	const stores = 4
	const addsPerStore = 5

	sts := make([]*Store, stores)
	for i := range sts {
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
		sts[i] = s
	}

	var wg sync.WaitGroup
	errs := make(chan error, stores*addsPerStore)
	for i, s := range sts {
		for j := 0; j < addsPerStore; j++ {
			wg.Add(1)
			go func(i, j int, s *Store) {
				defer wg.Done()
				w := testWallet(chains.IDTBTC, fmt.Sprintf("s%d-w%d", i, j))
				if err := s.Add(w); err != nil {
					errs <- fmt.Errorf("store %d add %d: %w", i, j, err)
				}
			}(i, j, s)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	fresh, err := Open(path)
	if err != nil {
		t.Fatalf("Open fresh: %v", err)
	}
	all := fresh.List(chains.IDTBTC)
	if len(all) != stores*addsPerStore {
		t.Fatalf("file holds %d wallets, want %d (lost updates under concurrency)", len(all), stores*addsPerStore)
	}
	ids := map[string]int{}
	for _, w := range all {
		ids[w.ID]++
	}
	if len(ids) != stores*addsPerStore {
		t.Errorf("unique IDs = %d, want %d (duplicate ID assignment)", len(ids), stores*addsPerStore)
	}
	for id, n := range ids {
		if n != 1 {
			t.Errorf("ID %q appears %d times", id, n)
		}
	}
}
