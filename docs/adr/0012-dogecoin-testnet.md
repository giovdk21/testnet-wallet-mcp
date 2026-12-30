# 0012 — Dogecoin testnet support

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

The multi-chain expansion concludes its first wave with Dogecoin testnet.
Dogecoin is Bitcoin-derived but **never adopted segwit**: addresses are
legacy base58check P2PKH only, and signing uses the pre-segwit legacy
sighash algorithm — a code path the bitcoin package does not have (it
implements BIP-143 only). Testnet parameters (P2PKH prefix, dust, fees)
differ from Bitcoin's, and public sources conflict on the testnet prefix,
so they must be verified from the dogecoin chainparams source and live
API at implementation time.

## Decision

1. **New package `internal/chains/dogecoin/`**, chain ID `doge-testnet`,
   endpoint config field `DOGEAPIURL`, wallet model per
   [0005](0005-single-key-wallets.md).
2. **Scope: legacy P2PKH base58check addresses only** (testnet prefix
   verified from primary sources at implementation time; expected `n…`
   addresses), legacy (pre-segwit) sighash, secp256k1. No segwit/bech32
   (Dogecoin has none).
3. **Metadata** per [0007](0007-mcp-chain-metadata.md):
   `Blockchain="Dogecoin"`, `Network="testnet"`, `Currency="TDOGE"`,
   `CurrencyName="Testnet Dogecoin"`.
4. **Chain data** from a public Dogecoin testnet API per
   [0006](0006-public-apis-no-nodes.md); the base URL is verified live at
   implementation time and recorded in the implementation report.
5. **Testnet-only enforcement** ([0002](0002-testnet-only-scope.md)):
   address validation accepts only the testnet prefix (mainnet `D…`
   addresses rejected with a loud error), plus any network marker the
   chosen API exposes.

## Alternatives considered

- **Reusing the bitcoin package's signing code** — rejected: its BIP-143
  witness sighash does not exist on Dogecoin; the legacy sighash is a
  genuinely new code path and belongs in the dogecoin package.
- **Skipping DOGE** — rejected: the user explicitly scoped it in; the
  legacy sighash is well-specified and test-vector-able (Bitcoin Core
  pre-segwit test vectors apply).

## Consequences

- The `dogecoin:` payment URI covers `doge-testnet` deposits.
- **New signing code path:** legacy sighash must be pinned by published
  test vectors (Bitcoin Core legacy sighash vectors) before any live
  broadcast, per the project's testing strategy.
- **Operational dependency:** like Litecoin, Dogecoin testnet relies on
  community APIs; `DOGEAPIURL` is configurable.
- Dogecoin's very low unit value and high supply make dust/fee parameters
  chain-specific; they are verified from primary sources at implementation
  time.
