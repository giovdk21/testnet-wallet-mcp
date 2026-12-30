# 0008 — Zcash testnet support, transparent-only

- Status: accepted
- Date: 2026-12-30

> **Self-contained record.** Once accepted, this file never changes — a
> changed decision is a new ADR that supersedes this one. Everything a reader
> needs to understand the decision (context, rationale, alternatives,
> consequences) must therefore be stated **here**. Do not defer any of that to
> documents that can change over time (`README.md`,
> `docs/known-limitations.md`, `docs/configuration.md`, …): they can be edited
> or removed while this ADR stays frozen, silently rewriting the record.
> References to other ADRs are fine — they are immutable too. Convenience
> pointers to operational docs are acceptable only when this ADR remains fully
> understandable without them.

## Context

The multi-chain expansion (approved after [0007](0007-mcp-chain-metadata.md))
starts with Zcash testnet. Zcash's defining feature is shielded privacy
(Sapling/Orchard), but its transparent transaction pool is Bitcoin-like:
secp256k1 keys, P2PKH/P2SH outputs — with two crucial differences: transactions
use the v5 format ([ZIP-225](https://zips.z.cash/zip-0225)) and signatures use
the ZIP-244 digest (ZIP-243 lineage) whose BLAKE2b personalization includes a
**consensus branch ID that changes at every network upgrade (NU)**. A wrong
branch ID produces transactions the network rejects — this has bitten real
wallets in production (e.g. a library defaulting to the NU6.2 branch ID after
mainnet activated NU6.3).

## Decision

Support **Zcash testnet, transparent-only**, as chain ID `zec-testnet`:

- **Scope:** transparent P2PKH only (`tm…` testnet addresses). No shielded
  (Sapling/Orchard) addresses, notes, or proofs.
- **Wallet model:** unchanged from [0005](0005-single-key-wallets.md) — one
  random secp256k1 key per wallet; address derived per the Zcash protocol
  spec's transparent address format.
- **Transactions:** v5 format per ZIP-225 with an expiry height; sighash per
  ZIP-244 using BLAKE2b from `golang.org/x/crypto` (already a direct
  dependency per [0004](0004-minimal-dependencies.md) — **no new modules**).
  Fees per ZIP-317.
- **Chain data:** public HTTPS explorer APIs per
  [0006](0006-public-apis-no-nodes.md) — no zcashd/zebra node.
- **Metadata** per [0007](0007-mcp-chain-metadata.md):
  `Blockchain="Zcash"`, `Network="testnet"`, `Currency="TAZ"`,
  `CurrencyName="Testnet Zcash"`.
- The consensus branch ID, version group ID, and testnet parameters are
  **verified against primary sources at implementation time** (zcash/zcash or
  zebra source at the current release, ZIP texts, live RPC) — search results
  for the *current* testnet branch ID conflicted, so no value is frozen in
  this ADR.

## Alternatives considered

- **Shielded (Sapling/Orchard) support** — rejected: requires note
  commitments, proving keys, and zk-SNARK parameters (large trusted-setup
  downloads), far beyond the "simple local wallet" scope and the minimal
  dependency policy [0004](0004-minimal-dependencies.md). Transparent-only is
  sufficient for the actual goal: receive testnet coins and send them to
  another testnet wallet.
- **Full node (zcashd/zebra) instead of public APIs** — rejected, unchanged
  from [0006](0006-public-apis-no-nodes.md).
- **Sharing the Bitcoin package's signing code** — rejected: the ZIP-244
  sighash and ZIP-225 serialization are structurally different from Bitcoin's
  BIP-143/legacy sighash; the Zcash package implements its own signing path.

## Consequences

- Transparent Zcash activity is **fully publicly visible on-chain** — the
  privacy that Zcash exists for is not used. This is accepted for testnet
  (no real value) and recorded as a known limitation.
- **Maintenance burden:** the consensus branch ID and version group ID are
  NU-dependent constants. They must be re-verified after every Zcash network
  upgrade, exactly like the Solana genesis hash changes on testnet resets.
  A stale branch ID silently produces invalid transactions.
- Shielded support, if ever wanted, requires a new ADR superseding this one.
- The `zec-testnet` chain ID and the `ZECAPIURL` endpoint config field are
  added to the chain registry contract; the implementation lives in
  `internal/chains/zcash/` with its own signing path.
