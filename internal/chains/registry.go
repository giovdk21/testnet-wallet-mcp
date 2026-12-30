package chains

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Config carries endpoint configuration used when building chains
// (ADR 0006). Empty fields mean "use the chain package default".
type Config struct {
	MempoolBaseURL         string // Bitcoin testnet3/4 REST API base, e.g. https://mempool.space
	ETHRPCURL              string // Ethereum Hoodi JSON-RPC endpoint
	ETHExplorerAPI         string // Ethereum Hoodi explorer API base (Blockscout v2)
	SOLRPCURL              string // Solana cluster JSON-RPC endpoint
	ZECAPIURL              string // Zcash testnet explorer API base (ADR 0008)
	ETHSepoliaRPCURL       string // Ethereum Sepolia JSON-RPC endpoint (ADR 0009)
	ETHSepoliaHistoryAPI   string // Ethereum Sepolia history API base (ADR 0009)
	BaseSepoliaRPCURL      string // Base Sepolia JSON-RPC endpoint (ADR 0009)
	BaseSepoliaExplorerAPI string // Base Sepolia explorer API base (ADR 0009)
	LTCAPIURL              string // Litecoin testnet API base (ADR 0011)
	DOGEAPIURL             string // Dogecoin testnet API base (ADR 0012)
}

// Factory builds a Chain from endpoint configuration.
type Factory func(cfg Config) Chain

var (
	registryMu sync.RWMutex
	factories  = map[ID]Factory{}
)

// RegisterFactory adds a chain factory to the default registry. It is called
// from chain package init() functions and panics on duplicate IDs (a
// programming error).
func RegisterFactory(id ID, f Factory) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, dup := factories[id]; dup {
		panic("chains: duplicate registration of chain " + string(id))
	}
	factories[id] = f
}

// Get builds the chain for id with the given endpoint configuration, or
// returns an error listing the supported IDs.
func Get(id ID, cfg Config) (Chain, error) {
	registryMu.RLock()
	f, ok := factories[id]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown chain %q (supported: %s)", string(id), strings.Join(IDStrings(), ", "))
	}
	return f(cfg), nil
}

// All builds every registered chain with the given configuration, sorted by
// chain ID.
func All(cfg Config) []Chain {
	var out []Chain
	for _, idStr := range IDStrings() {
		c, err := Get(ID(idStr), cfg)
		if err != nil {
			continue // cannot happen: IDs come from the registry itself
		}
		out = append(out, c)
	}
	return out
}

// IDStrings returns the registered chain IDs as sorted strings.
func IDStrings() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	ids := make([]string, 0, len(factories))
	for id := range factories {
		ids = append(ids, string(id))
	}
	sort.Strings(ids)
	return ids
}
