// Package wallet implements the local wallet store (ADR 0003, ADR 0005): a
// single JSON file (wallets.json) inside a 0700 data directory, with atomic
// writes (tmp file + rename) and 0600 file permissions. The store never
// logs key material.
package wallet

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
)

// fileVersion is the wallets.json schema version written by this package.
const fileVersion = 1

// Store is the local wallet store: all wallets live in one JSON file.
// Methods are safe for concurrent use.
type Store struct {
	mu      sync.Mutex
	path    string
	wallets []*chains.Wallet
}

// fileFormat is the on-disk JSON schema of wallets.json.
type fileFormat struct {
	Version int              `json:"version"`
	Wallets []*chains.Wallet `json:"wallets"`
}

// Open loads (or creates) the store at path — a FILE path, e.g.
// <data-dir>/wallets.json. The parent directory is created with mode 0700
// and the file with mode 0600 when missing. A corrupt or unsupported file
// is an error, never silently overwritten.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("wallet: create data dir: %w", err)
	}
	s := &Store{path: path, wallets: []*chains.Wallet{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("wallet: read %s: %w", path, err)
		}
		// Fresh store: create the file immediately (0600, atomic write).
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return s, nil
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("wallet: parse %s: %w", path, err)
	}
	if f.Version != fileVersion {
		return nil, fmt.Errorf("wallet: %s: unsupported version %d (want %d)", path, f.Version, fileVersion)
	}
	if f.Wallets != nil {
		s.wallets = f.Wallets
	}
	return s, nil
}

// Add assigns w.ID = "<chain>-<n>" (n = max existing suffix for that chain
// + 1), sets CreatedAt when zero, appends w, and saves atomically (tmp file
// in the same directory with mode 0600, then rename). On a save failure the
// wallet is not kept in memory either.
func (s *Store) Add(w *chains.Wallet) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.ID = s.nextIDLocked(w.Chain)
	if w.CreatedAt.IsZero() {
		w.CreatedAt = time.Now().UTC()
	}
	s.wallets = append(s.wallets, w)
	if err := s.saveLocked(); err != nil {
		s.wallets = s.wallets[:len(s.wallets)-1]
		return err
	}
	return nil
}

// List returns all wallets, or only those of the given chain when
// chain != "". The returned wallets are copies: mutating them does not
// affect the store.
func (s *Store) List(chain chains.ID) []*chains.Wallet {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*chains.Wallet, 0, len(s.wallets))
	for _, w := range s.wallets {
		if chain != "" && w.Chain != chain {
			continue
		}
		cp := *w
		out = append(out, &cp)
	}
	return out
}

// Get returns a copy of the wallet with the given ID, or an error when no
// such wallet exists.
func (s *Store) Get(id string) (*chains.Wallet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.wallets {
		if w.ID == id {
			cp := *w
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("wallet: no wallet with id %q", id)
}

// nextIDLocked returns "<chain>-<n>" with n = max existing suffix for that
// chain + 1. Caller must hold s.mu.
func (s *Store) nextIDLocked(chain chains.ID) string {
	prefix := string(chain) + "-"
	max := 0
	for _, w := range s.wallets {
		if w.Chain != chain || !strings.HasPrefix(w.ID, prefix) {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(w.ID, prefix)); err == nil && n > max {
			max = n
		}
	}
	return prefix + strconv.Itoa(max+1)
}

// saveLocked writes the store file atomically: a tmp file in the same
// directory (mode 0600) renamed over the target, so a crash never leaves a
// half-written wallets.json. Caller must hold s.mu.
func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(fileFormat{Version: fileVersion, Wallets: s.wallets}, "", "  ")
	if err != nil {
		return fmt.Errorf("wallet: encode store: %w", err)
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".wallets-*.tmp")
	if err != nil {
		return fmt.Errorf("wallet: create tmp file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return fmt.Errorf("wallet: chmod tmp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("wallet: write tmp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("wallet: close tmp file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("wallet: replace store file: %w", err)
	}
	return nil
}
