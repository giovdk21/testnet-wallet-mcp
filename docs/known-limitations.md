# Known limitations

Mutable operational doc (unlike ADRs, this file changes over time).
Architectural *decisions* live in [docs/adr/](adr/README.md); this file
records what the current implementation does **not** do, so users and
agents know the boundaries before relying on them.

## Current implementation

- **`withdraw` has not broadcast a live transaction yet.** Signing is
  pinned by published test vectors (BIP-143 reproduced byte-for-byte,
  EIP-1559 golden vector, RFC 8032), and input validation is E2E-tested,
  but the first real broadcast may surface network-level issues (fee
  estimation, UTXO selection, RPC quirks). Treat first live withdraws as
  shakeout tests with small amounts.
- **Solana testnet is periodically reset** by the Solana Foundation (it is
  a validator stress-test network). Keys stay valid, but balances and
  history reset. Use `--sol-rpc-url https://api.devnet.solana.com` for the
  stable devnet sandbox. Related: the hard-coded genesis hashes were
  verified live at implementation time; a testnet reset changes the
  testnet genesis hash, so the constant in `internal/chains/solana` may
  need updating after a reset.
- **Plaintext key storage** (ADR 0003): anyone with read access to the
  data directory can spend the funds. Trusted-machine threat model only;
  no protection against host malware or a compromised MCP client.
- **One address per wallet, no HD derivation, no seed phrase** (ADR 0005):
  backup = copy `wallets.json` or export the key; address reuse is
  inherent.
- **Public-API dependence** (ADR 0006): balance/history/withdraw need
  internet access and are subject to public-endpoint rate limits and
  outages. Endpoints are configurable (`--mempool-url`, `--eth-rpc-url`,
  `--eth-explorer-api`, `--eth-sepolia-rpc-url`,
  `--eth-sepolia-history-api`, `--base-sepolia-rpc-url`,
  `--base-sepolia-explorer-api`, `--sol-rpc-url`) so self-hosted
  replacements can be substituted; the chain-ID/genesis checks still apply.
- **Ethereum history via keyless explorer APIs** (ADR 0009): Hoodi and Base
  Sepolia use Blockscout v2 instances; Sepolia uses the keyless Routescan
  Etherscan-compatible API because `eth-sepolia.blockscout.com` refuses
  non-browser clients (HTTP 403, verified 2026-12-30). All are rate-limited
  third parties; an Etherscan-compatible endpoint (API key required) can be
  configured instead.
- **Zcash testnet is transparent-only** (ADR 0008): `tm…` addresses are
  **fully publicly visible on-chain** — no shielded privacy. Faucets and
  counterparties must support transparent addresses; shielded-only
  (`z…`/`u…`) counterparties are unreachable. The consensus branch ID
  (currently NU8 `0x42E13092`) must be re-verified after every Zcash
  network upgrade; the package refuses to operate with a loud error once
  the chain tip moves to a new branch, but the constant itself is updated
  manually (sources in the ADR 0008 implementation report).
- **Litecoin and Dogecoin testnet broadcast**: no keyless broadcast
  endpoint was reachable on 2026-12-30 (ADR 0011/0012 implementation
  reports). Withdraw signs correctly (LTC: official BIP-143 vector; DOGE:
  all 500 Bitcoin Core pre-segwit sighash vectors) but cannot broadcast
  out of the box until `--ltc-api-url` / `--doge-api-url` point at a
  reachable Esplora-compatible instance or a self-hosted one. Reads work
  today: LTC via SoChain v3 LTCTEST (the default); DOGE reads need a
  reachable electrs-doge instance (the qed.me default was down at
  implementation time — network ops fail loudly at the genesis check).
- **Store writes are cross-process safe; reads are snapshots.** `Add`
  (the only write path) takes an exclusive lock on the persistent
  `wallets.json.lock` sidecar and re-reads the store under it, so the MCP
  server and `cli` processes can share one data directory without losing
  each other's wallets (verified with concurrent processes). Reads
  (`List`/`Get`) never lock and serve the in-memory snapshot from
  `Open`: a **long-running** MCP server sees wallets created by the CLI
  only after a restart (short-lived CLI invocations always read fresh
  state). The lock is stdlib-only (`internal/wallet/lock*.go`); on
  platforms without stdlib file locking (not release targets) it is a
  documented no-op.

## Planned scope (chains under consideration, not yet implemented)

- None currently; the approved chain list is fully implemented.
