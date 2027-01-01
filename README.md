# testnet-wallet-mcp

A local [MCP](https://modelcontextprotocol.io) server that gives an AI agent a
simple crypto wallet — **exclusively for testnet blockchains**. The agent can
create wallets, see addresses and balances, list transactions, get deposit
addresses, and withdraw (build, sign locally, and broadcast a transfer).

> **TESTNET ONLY — read before use.**
> - Supported networks are test networks only (see the table below); there is
>   no mainnet code path (ADR 0002). Testnet coins have no monetary value.
> - Private keys are stored **in plaintext** in `wallets.json` (mode `0600`)
>   in the data directory (default `~/.testnet-wallet-mcp/`). There is **no
>   MFA, no passphrase, no spending confirmation** (ADR 0003) — the MCP client
>   is trusted software running as you.
> - Threat model: this protects against accidental commits and casual file
>   reads. It does **not** protect against malware on this machine or a
>   compromised MCP client. Do not reuse these keys anywhere else.

## Supported chains

| Chain ID      | Network                            | Address format       | Decimals |
|---------------|------------------------------------|----------------------|----------|
| `tbtc`        | Bitcoin testnet3                   | bech32 `tb1…` (P2WPKH) | 8 (sat)  |
| `tbtc4`       | Bitcoin testnet4 (BIP-94)          | bech32 `tb1…` (P2WPKH) | 8 (sat)  |
| `btc-signet`  | Bitcoin signet (BIP-325)           | bech32 `tb1…` (P2WPKH) | 8 (sat)  |
| `eth-hoodi`   | Ethereum Hoodi (chain ID 560048)   | EIP-55 hex `0x…`     | 18 (wei) |
| `eth-sepolia` | Ethereum Sepolia (chain ID 11155111) | EIP-55 hex `0x…`   | 18 (wei) |
| `base-sepolia` | Base Sepolia (chain ID 84532)     | EIP-55 hex `0x…`     | 18 (wei) |
| `sol-testnet` | Solana testnet (devnet selectable) | base58               | 9 (lamport) |
| `zec-testnet` | Zcash testnet (transparent-only) | base58check `tm…` (P2PKH) | 8 (zat) |
| `ltc-testnet` | Litecoin testnet | bech32 `tltc1…` (P2WPKH) | 8 (litoshi) |
| `doge-testnet` | Dogecoin testnet | base58check `n…` (P2PKH) | 8 (koinu) |

Chain data comes from public HTTPS APIs (mempool.space, public Ethereum RPC +
Blockscout/Routescan, Solana RPC) — no local nodes required (ADR 0006). All
endpoints are configurable; see `docs/design.md`.

Note: Solana *testnet* is periodically reset by the Solana Foundation (it is a
validator stress-test network) — keys stay valid but balances/history reset.
Use `--sol-rpc-url https://api.devnet.solana.com` for the stable devnet
sandbox.

## Tools

| Tool | Purpose |
|---|---|
| `list_wallets` | List wallets and their addresses (optionally with balances) |
| `create_wallet` | Create a new wallet for a given chain |
| `get_balance` | Balance of one wallet, display + base units |
| `list_transactions` | Transaction history for a wallet |
| `deposit` | Deposit address + payment URI + instructions for a wallet |
| `withdraw` | Send an amount to an address (signed locally, then broadcast) |

Amounts cross the tool boundary in display units (e.g. `"0.005"` BTC);
internally everything is integer base units (ADR 0004 / `docs/design.md`).

## Requirements

- [Go](https://go.dev/dl/) **1.27+** (matches CI).

## Build and test

```sh
go mod tidy                      # first time only: generates go.sum
go build ./cmd/testnet-wallet-mcp
go test ./...                    # fully offline; no test hits a real network
go run ./cmd/dep-age-gate        # supply-chain gate: deps must be >= 14 days old
```

## Usage

The server speaks MCP over **stdio**; the binary is the server itself — no
subcommand (flags, when needed, go in `args`). Example client configuration:

```json
{
  "mcpServers": {
    "testnet-wallet": {
      "command": "/absolute/path/to/testnet-wallet-mcp"
    }
  }
}
```

Server flags (env fallbacks):

| Flag | Env | Default |
|---|---|---|
| `--data-dir` | `TESTNET_WALLET_DATA_DIR` | `~/.testnet-wallet-mcp` |
| `--mempool-url` | `MEMPOOL_URL` | `https://mempool.space` |
| `--eth-rpc-url` | `ETH_RPC_URL` | `https://ethereum-hoodi-rpc.publicnode.com` |
| `--eth-explorer-api` | `ETH_EXPLORER_API` | `https://eth-hoodi.blockscout.com/api/v2` |
| `--eth-sepolia-rpc-url` | `ETH_SEPOLIA_RPC_URL` | `https://ethereum-sepolia.publicnode.com` |
| `--eth-sepolia-history-api` | `ETH_SEPOLIA_HISTORY_API` | `https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api` |
| `--base-sepolia-rpc-url` | `BASE_SEPOLIA_RPC_URL` | `https://sepolia.base.org` |
| `--base-sepolia-explorer-api` | `BASE_SEPOLIA_EXPLORER_API` | `https://base-sepolia.blockscout.com/api/v2` |
| `--sol-rpc-url` | `SOL_RPC_URL` | `https://api.testnet.solana.com` |
| `--zec-api-url` | `ZEC_API_URL` | `https://api.testnet.zecblock.com/v1` |
| `--ltc-api-url` | `LTC_API_URL` | `https://sochain.com/api/v3` |
| `--doge-api-url` | `DOGE_API_URL` | `https://doge-electrs-testnet-demo.qed.me` |

Wallet creation and address derivation are fully offline; balance, history,
and withdraw need internet access. Signing always happens locally — only
signed raw transactions leave the machine.

## CLI — drive the wallet directly as a human

The same wallet is available without an LLM via the `cli` subcommand. It
shares the store, the chain registry, and all validation with the MCP tools
(both front ends call `internal/walletops`, so they cannot diverge):

```sh
testnet-wallet-mcp cli list                       # all wallets (+ metadata per ADR 0007)
testnet-wallet-mcp cli list --balance             # include on-chain balances (network)
testnet-wallet-mcp cli create tbtc4 --label save  # new wallet (offline)
testnet-wallet-mcp cli balance tbtc4-1            # confirmed balance (network)
testnet-wallet-mcp cli txs tbtc4-1 --limit 20     # history (network)
testnet-wallet-mcp cli deposit tbtc4-1            # address + payment URI + instructions
testnet-wallet-mcp cli withdraw tbtc4-1 --to <addr> --amount 0.001
```

- Amounts are in **display units** of the wallet's currency (e.g. `0.001`);
  outputs show display and base units and state blockchain, network, and
  cryptocurrency explicitly (ADR 0007).
- `--json` on any command emits the same output structs as the MCP tools.
- `withdraw` echoes the validated operation (from, to, amount, chain) and
  requires typing `yes` before anything is signed or broadcast; `--yes`
  skips the prompt. ADR 0003's no-confirmation stance was for the trusted
  MCP client — a human CLI gets the echo because of typo/copy-paste risk.
- Private keys are never printed. The endpoint flags are the same as the
  server's (table above); `cli help` shows the full usage.
- The CLI and a running MCP server can share the same data directory
  safely: writes take a cross-process file lock and re-read the store
  under it (see `docs/known-limitations.md` for the read-snapshot caveat).

## Project conventions

The structure mirrors [git-broker-mcp](https://github.com/giovdk21/git-broker-mcp):

- `.agents/skills/adr` — ADR conventions and template; ADRs live in
  `docs/adr/` (index: `docs/adr/README.md`). Load the `adr` skill before
  writing one.
- `.agents/skills/release` — release pipeline (GoReleaser, tag, curated
  notes). Load the `release` skill before tagging.
- `cmd/dep-age-gate` — CI supply-chain gate: any Go module dependency
  released less than 14 days ago fails the build, unless a time-boxed
  exception is recorded in `dep-age-gate.allow`.
- `.github/workflows/` — CI (gofmt, vet, tests, race detector, dep-age-gate,
  build) and GoReleaser release on `v*` tags; action SHAs pinned, kept fresh
  by dependabot.

## Docs

- [`docs/design.md`](docs/design.md) — architecture, package contracts, tool
  schemas, configuration, terminology.
- [`docs/known-limitations.md`](docs/known-limitations.md) — known
  limitations, including planned-scope notes for chains under consideration.
- [`docs/adr/`](docs/adr/README.md) — architecture decisions: language (Go),
  testnet-only enforcement, key storage/threat model, minimal dependencies,
  wallet model, chain data access over public APIs.

## Status

Foundation complete and verified: `go build ./...`, `go vet ./...`,
`go test ./...` (plus `-race`) and the dep-age-gate all pass; every
hand-rolled encoding/signing path is pinned by published test vectors
(BIP-173/350, BIP-143, EIP-55, EIP-155, RFC 8032, Solana docs), and an
end-to-end stdio session (initialize → create_wallet on all four chains →
list_wallets → deposit → error cases) has been exercised against the built
binary. Wallet creation, addresses, and deposits are ready for real testnet
funds. `withdraw` builds and signs correctly against test vectors but has
not yet broadcast a real testnet transaction — expect to shake out
network-level issues (fees, UTXO selection, RPC quirks) on first live use.

## License

MIT — see [LICENSE](LICENSE).
