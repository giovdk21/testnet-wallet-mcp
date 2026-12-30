package chains

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

var (
	registryMu sync.RWMutex
	registry   = map[ID]Chain{}
)

// Register adds a chain to the default registry. It is called from chain
// package init() functions and panics on duplicate IDs (a programming error).
func Register(c Chain) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := registry[c.ID()]; dup {
		panic("chains: duplicate registration of chain " + string(c.ID()))
	}
	registry[c.ID()] = c
}

// Get returns the registered chain for id, or an error listing the
// supported IDs.
func Get(id ID) (Chain, error) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	c, ok := registry[id]
	if !ok {
		return nil, fmt.Errorf("unknown chain %q (supported: %s)", string(id), knownIDsLocked())
	}
	return c, nil
}

// All returns all registered chains, sorted by ID.
func All() []Chain {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]Chain, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// knownIDsLocked returns the sorted, comma-separated registered IDs.
// Callers must hold registryMu.
func knownIDsLocked() string {
	ids := make([]string, 0, len(registry))
	for id := range registry {
		ids = append(ids, string(id))
	}
	sort.Strings(ids)
	return strings.Join(ids, ", ")
}
