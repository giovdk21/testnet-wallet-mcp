# Design — testnet-wallet-mcp

Architecture and the package-level contracts every implementation task works
against. Decisions are recorded in [docs/adr/](adr/README.md); this document
is the *what*, the ADRs are the *why*.

## Terminology

- **Chain data access layer** — this project's outbound, unauthenticated
  HTTPS calls to public blockchain APIs (balance, history, broadcast;
  ADR 0006). Implemented in `internal/rpc` + the per-chain clients.
- **Data plane / capability URL** — a git-broker-mcp concept (single-use
  credential URLs for bulk git transfers between agent client and broker
  host). *Not used in this project*; the term is avoided here to prevent
  confusion.
- **Dual-history sync** — the broker linking model: host and client commit
  SHAs never match; sync is verified at the tree-hash level.

## Scope

A local MCP server (stdio transport) exposing a simple testnet-only crypto
wallet to an AI agent. Supported chains (hard-coded registry, ADR 0002):

| Chain ID      | Network                | Key curve  | Address format        | Decimals | Chain data access (ADR 0006) |
|---------------|------------------------|------------|-----------------------|----------|------------------------------|
| `tbtc`        | Bitcoin testnet3       | secp256k1  | bech32 P2WPKH `tb1…`  | 8 (sat)  | mempool.space `/testnet/api` |
| `tbtc4`       | Bitcoin testnet4 (BIP-94) | secp256k1 | bech32 P2WPKH `tb1…`  | 8 (sat)  | mempool.space `/testnet4/api` |
| `btc-signet`  | Bitcoin signet (BIP-325) | secp256k1 | bech32 P2WPKH `tb1…`  | 8 (sat)  | mempool.space `/signet/api` |
| `eth-hoodi`   | Ethereum Hoodi (chain ID 560048) | secp256k1 | EIP-55 hex `0x…` | 18 (wei) | public JSON-RPC + Blockscout v2 |
| `eth-sepolia` | Ethereum Sepolia (chain ID 11155111) | secp256k1 | EIP-55 hex `0x…` | 18 (wei) | public JSON-RPC + Routescan (Etherscan-compatible) |
| `base-sepolia` | Base Sepolia (chain ID 84532) | secp256k1 | EIP-55 hex `0x…` | 18 (wei) | public JSON-RPC + Blockscout v2 |
| `sol-testnet` | Solana testnet (devnet selectable) | ed25519 | base58 pubkey | 9 (lamport) | Solana JSON-RPC |
| `zec-testnet` | Zcash testnet (transparent-only, ADR 0008) | secp256k1 | base58check P2PKH `tm…` | 8 (zat) | zecblock testnet API |
| `ltc-testnet` | Litecoin testnet (ADR 0011) | secp256k1 | bech32 P2WPKH `tltc1…` | 8 (litoshi) | SoChain v3 LTCTEST |
| `doge-testnet` | Dogecoin testnet (ADR 0012) | secp256k1 | base58check P2PKH `n…` | 8 (koinu) | electrs-doge (Esplora shape) |

Wallet model (ADR 0005): one random 32-byte private key per wallet, one
address per wallet. Key storage (ADR 0003): plaintext `wallets.json` in a
`0700` data dir, file mode `0600`, default `~/.testnet-wallet-mcp/`.
Dependencies (ADR 0004): go-sdk, decred secp256k1, x/crypto — nothing else
outside the stdlib.

## Package layout

```
cmd/testnet-wallet-mcp/main.go     entrypoint: stdio MCP server (no subcommand), cli, --version, help
cmd/testnet-wallet-mcp/flags.go    endpoint/data-dir flags shared by the server and cli
cmd/testnet-wallet-mcp/cli.go      cli subcommand dispatch and flag parsing
cmd/dep-age-gate/                  supply-chain gate (copied from git-broker-mcp)
internal/chains/                   Chain interface, registry, Wallet/Tx types, amount math
internal/chains/bitcoin/           testnet3 + testnet4 + signet (one implementation, network parameter)
internal/chains/ethereum/          Hoodi + Sepolia + Base Sepolia (one implementation, network parameter, ADR 0009)
internal/chains/solana/            testnet (devnet via config)
internal/chains/zcash/             testnet, transparent-only (ADR 0008)
internal/chains/litecoin/           testnet, P2WPKH bech32 tltc (ADR 0011)
internal/chains/dogecoin/           testnet, legacy P2PKH (ADR 0012)
internal/encoding/                 base58/check, bech32/m, WIF, hash160, EIP-55, RLP, hex
internal/rpc/                      minimal JSON-RPC 2.0 + GET-JSON HTTPS helpers (stdlib only)
internal/wallet/                   store: load/save wallets.json, CRUD, atomic writes, write-path file lock
internal/walletops/                the six wallet use cases shared by both front ends (validation + output shaping)
internal/mcp/                      MCP server construction + thin tool handlers over walletops
internal/cli/                      human-facing CLI front end over walletops (text/--json output, withdraw confirmation)
```

Dependency direction: `cmd` → `internal/mcp` + `internal/cli` →
`internal/walletops` → `internal/wallet` + `internal/chains`
(+ chain packages registered via `init`) → `internal/rpc`,
`internal/encoding`. Chain packages import `internal/chains` and register
themselves; `internal/chains` never imports chain packages. Both front ends
(MCP tools and CLI) delegate all validation and output shaping to
`internal/walletops`, so they cannot diverge.

## Core contract — `internal/chains`

```go
package chains

type ID string

const (
    IDTBTC  ID = "tbtc"        // Bitcoin testnet3
    IDTBTC4 ID = "tbtc4"       // Bitcoin testnet4 (BIP-94)
    IDETH   ID = "eth-hoodi"   // Ethereum Hoodi, chain ID 560048
    IDSOL   ID = "sol-testnet" // Solana testnet
    IDZEC   ID = "zec-testnet" // Zcash testnet, transparent-only (ADR 0008)
    IDETHSEP ID = "eth-sepolia"   // Ethereum Sepolia, chain ID 11155111 (ADR 0009)
    IDBASESEP ID = "base-sepolia" // Base Sepolia, chain ID 84532 (ADR 0009)
    IDBTCSIGNET ID = "btc-signet" // Bitcoin signet (ADR 0010)
    IDLTC       ID = "ltc-testnet"  // Litecoin testnet (ADR 0011)
    IDDOGE      ID = "doge-testnet" // Dogecoin testnet (ADR 0012)
)

// Wallet is one stored wallet: a single random private key + its address.
// PrivateKeyHex is the raw 32-byte key, hex-encoded (ADR 0005).
type Wallet struct {
    ID           string    `json:"id"`             // "<chain>-<n>", assigned by the store
    Chain        ID        `json:"chain"`
    Label        string    `json:"label,omitempty"`
    Address      string    `json:"address"`
    PrivateKeyHex string   `json:"private_key_hex"`
    CreatedAt    time.Time `json:"created_at"`
}

// Tx is one transaction involving a wallet address. Amounts are decimal
// strings in BASE units (sat / wei / lamport) to avoid float precision loss.
type Tx struct {
    Hash          string    `json:"hash"`
    From          string    `json:"from"`
    To            string    `json:"to"`
    AmountBase    string    `json:"amount_base"`
    FeeBase       string    `json:"fee_base"`
    Time          time.Time `json:"time"`
    Incoming      bool      `json:"incoming"`
    Confirmations int64     `json:"confirmations"` // 0 when unknown (e.g. Solana)
    Status        string    `json:"status,omitempty"` // "confirmed"/"finalized"/"pending"/"failed"
}

// Chain is the contract every chain package implements.
type Chain interface {
    ID() ID
    DisplayName() string
    // Decimals is the number of decimal places of the display unit
    // (8 for BTC, 18 for ETH, 9 for SOL).
    Decimals() int
    // NewWallet generates a fresh random private key and derives the address.
    // The store assigns Wallet.ID afterwards; chain packages leave it empty.
    NewWallet(label string) (*Wallet, error)
    // ValidateAddress returns an error if address is not valid for this network.
    ValidateAddress(address string) error
    // Balance returns the confirmed balance in base units, decimal string.
    Balance(ctx context.Context, address string) (string, error)
    // ListTransactions returns recent txs involving address, newest first.
    ListTransactions(ctx context.Context, address string, limit int) ([]Tx, error)
    // Send builds, signs (locally) and broadcasts a transfer of amountBase
    // (base units, decimal string) from w to address `to`; returns the tx hash.
    Send(ctx context.Context, w *Wallet, to string, amountBase string) (string, error)
    // ExplorerTxURL returns the human-facing explorer URL for a tx hash.
    ExplorerTxURL(txHash string) string
}

// Config carries endpoint configuration used when building chains (ADR 0006).
// Empty fields mean "use the chain package default".
type Config struct {
    MempoolBaseURL string // e.g. https://mempool.space
    ETHRPCURL      string
    ETHExplorerAPI string
    SOLRPCURL      string
}

// Factory builds a Chain from endpoint configuration.
type Factory func(cfg Config) Chain

// RegisterFactory adds a chain factory to the default registry (called from
// chain package init()).
func RegisterFactory(id ID, f Factory)
// Get builds the chain for id with the given endpoint configuration.
func Get(id ID, cfg Config) (Chain, error)
// All builds every registered chain with the given configuration, sorted by ID.
func All(cfg Config) []Chain
// IDStrings returns the registered chain IDs as sorted strings.
func IDStrings() []string

// Amount helpers (decimal strings, big.Int based — never floats):
// ParseAmount converts a display-unit decimal string ("0.001") to base units.
func ParseAmount(display string, decimals int) (base string, err error)
// FormatAmount converts base units to a display-unit decimal string.
func FormatAmount(base string, decimals int) string
```

## MCP tools — `internal/mcp`

Server name `testnet-wallet-mcp`, stdio transport (go-sdk). Six tools:

| Tool | Input | Output (summary) |
|---|---|---|
| `list_wallets` | `{chain?: string, include_balance?: bool}` | wallets with id/chain/label/address + blockchain/network/currency metadata (ADR 0007) (+balance when asked) |
| `create_wallet` | `{chain: string (registry enum, described with blockchain+currency in the tool description), label?: string}` | the new wallet incl. address + metadata (ADR 0007) |
| `get_balance` | `{wallet_id: string}` | balance in display + base units + chain metadata (ADR 0007) |
| `list_transactions` | `{wallet_id: string, limit?: int (default 10, max 50)}` | txs newest first, amounts in display + base units + chain metadata (ADR 0007) |
| `deposit` | `{wallet_id: string}` | deposit address, payment URI, instructions naming blockchain+network+currency (ADR 0007) |
| `withdraw` | `{wallet_id: string, to: string, amount: string (display units of the wallet's currency)}` | tx hash + explorer URL + chain metadata (ADR 0007) |

Rules for tool handlers:

- Amounts cross the MCP boundary in **display units** (decimal strings, e.g.
  `"0.005"`); handlers convert with `chains.ParseAmount`/`FormatAmount`.
- `withdraw` validates `to` with `Chain.ValidateAddress` before building.
- Errors are returned as MCP tool errors with a short human-readable message;
  never include private key material in any output or error.
- Wallet-bearing outputs carry `blockchain`, `network`, `currency`,
  `currency_name` from `Chain.Info()` (ADR 0007); `deposit` instructions
  name all three explicitly.
- `deposit` returns: address, a payment URI (`bitcoin:<addr>`,
  `ethereum:<addr>`, `<addr>` for solana) and a one-line instruction string.

The handlers in `internal/mcp/tools.go` are thin wrappers: all validation
and output shaping lives in `internal/walletops` (the six use cases —
list, create, balance, transactions, deposit, withdraw — plus
`PreviewWithdraw` for confirmation echoes), which the CLI front end calls
too. The MCP input structs and tool descriptions stay in `internal/mcp`;
the output structs live in `internal/walletops` (aliased in `internal/mcp`).

## CLI — `internal/cli` + `cmd/testnet-wallet-mcp/cli.go`

`testnet-wallet-mcp cli <list|create|balance|txs|deposit|withdraw>` drives
the same wallet directly as a human, with no LLM involved. It reuses
`internal/walletops` unchanged, so CLI and MCP behavior cannot diverge.

- Output: human-readable text by default; `--json` emits the same output
  structs as the MCP tools (ADR 0007 metadata included). Results go to
  stdout; prompts and errors go to stderr, so `--json` keeps stdout
  machine-clean.
- Amounts are entered in display units (like the MCP boundary) and shown
  with base units alongside.
- The chain ID / wallet ID may be a leading positional argument or a flag
  (`--chain` / `--wallet`); endpoint flags are the same as the server's
  (registered once in `cmd/testnet-wallet-mcp/flags.go`).
- `cli withdraw` echoes the validated operation (from, to, amount in
  display and base units, chain metadata) to stderr and requires typing
  `yes` on stdin before anything is signed or broadcast, unless `--yes`
  is passed. The echo uses `walletops.PreviewWithdraw`, the same
  validation path as the send itself. ADR 0003's no-confirmation stance
  was for the trusted MCP client; a human CLI has typo/copy-paste risks.
- Private keys are never printed: every printed struct comes from
  `internal/walletops` and has no key field by construction (ADR 0003).
- Exit codes: 0 success, 1 operation error, 2 usage error.

## Store — `internal/wallet`

```go
type Store struct { /* mu sync.Mutex; path string; wallets []*chains.Wallet */ }
func Open(path string) (*Store, error)      // creates dir 0700 + file 0600 if missing
func (s *Store) Add(w *chains.Wallet) error  // assigns ID "<chain>-<n>", atomic save (tmp+rename)
func (s *Store) List(chain chains.ID) []*chains.Wallet
func (s *Store) Get(id string) (*chains.Wallet, error)
```

File format: `{"version": 1, "wallets": [...]}`. Writes are atomic
(write tmp in same dir, rename). The store never logs key material.

Cross-process writes: `Add` (the only write path) takes an exclusive lock
on a persistent sidecar file (`wallets.json.lock`) and re-reads the store
file under the lock before merging and writing, so the MCP server and CLI
processes can share one data directory without losing each other's
wallets. The lock is stdlib-only and build-tagged per platform
(`syscall.Flock` on linux/darwin/BSD/illumos, `LockFileEx` via kernel32
lazy DLL on Windows; see `internal/wallet/lock*.go`) — no new dependencies
(ADR 0004). The lock is kernel-held and released on process death, so a
crash leaves no stale lock; the sidecar file itself is never deleted
(unlinking a lock file breaks mutual exclusion). Reads (`List`/`Get`)
never lock: they serve the in-memory snapshot loaded at `Open`, so a
long-running process sees wallets added by other processes only after a
restart (short-lived CLI invocations always read fresh state).

## HTTP helpers — `internal/rpc`

```go
package rpc

type Client struct{ /* baseURL, *http.Client */ }
func New(baseURL string) *Client
// Call performs a JSON-RPC 2.0 call; result is decoded into out.
func (c *Client) Call(ctx context.Context, method string, params any, out any) error
// RPCError is a JSON-RPC error object.
type RPCError struct{ Code int; Message string }
// GetJSON performs an HTTPS GET and decodes the JSON body into out.
func GetJSON(ctx context.Context, url string, out any) error
// PostJSON performs an HTTPS POST with a JSON body and decodes the response.
func PostJSON(ctx context.Context, url string, body any, out any) error
```

Timeouts: 30s per call. Chain packages build their endpoint URLs from
configurable base URLs (flags/env, see ADR 0006).

## Configuration

Flags on the bare binary (the MCP server) and on every `cli` subcommand
(env fallbacks in parentheses; registered once in
`cmd/testnet-wallet-mcp/flags.go`):

- `--data-dir` (`TESTNET_WALLET_DATA_DIR`, default `~/.testnet-wallet-mcp`)
- `--mempool-url` (`MEMPOOL_URL`, default `https://mempool.space`) — testnet3
  uses `<base>/testnet/api`, testnet4 `<base>/testnet4/api`
- `--eth-rpc-url` (`ETH_RPC_URL`, default `https://ethereum-hoodi-rpc.publicnode.com`)
- `--eth-explorer-api` (`ETH_EXPLORER_API`, default `https://eth-hoodi.blockscout.com/api/v2`)
- `--eth-sepolia-rpc-url` (`ETH_SEPOLIA_RPC_URL`, default `https://ethereum-sepolia.publicnode.com`)
- `--eth-sepolia-history-api` (`ETH_SEPOLIA_HISTORY_API`, default `https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api`)
- `--base-sepolia-rpc-url` (`BASE_SEPOLIA_RPC_URL`, default `https://sepolia.base.org`)
- `--base-sepolia-explorer-api` (`BASE_SEPOLIA_EXPLORER_API`, default `https://base-sepolia.blockscout.com/api/v2`)
- `--sol-rpc-url` (`SOL_RPC_URL`, default `https://api.testnet.solana.com`;
  use `https://api.devnet.solana.com` for devnet)

## Testing strategy

- Every hand-rolled encoding/serialization function has unit tests against
  **published test vectors** (BIP-173, BIP-350, BIP-143, EIP-55, EIP-155,
  EIP-1559, RFC 8032, Solana documentation examples).
- Chain packages: key→address derivation tested against known vectors;
  API clients tested against `httptest` servers (fully offline, like the
  reference project's CI strategy).
- `go test ./...` must pass offline; no test hits a real network.
- CI (copied from the reference): gofmt check, `go vet`, `go test`, race
  detector on ubuntu, dep-age-gate, build.

## Implementation order

1. `internal/encoding` (no deps) — foundation for all chains.
2. Chain packages (depend on encoding + rpc + chains contract).
3. `internal/wallet` + `internal/mcp` + `cmd/testnet-wallet-mcp` (depend on
   the chains contract only, so they can be written in parallel with 1–2).
