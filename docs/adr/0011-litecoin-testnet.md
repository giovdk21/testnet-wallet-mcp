# 0011 — Litecoin testnet support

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

The multi-chain expansion continues with Litecoin testnet after Zcash
([0008](0008-zcash-testnet-transparent.md)), the EVM testnets
([0009](0009-evm-testnets-sepolia-base-sepolia.md)), and Bitcoin signet
([0010](0010-bitcoin-signet.md)). Litecoin is Bitcoin-derived: secp256k1 keys,
P2WPKH bech32 addresses, BIP-143 sighash — the same primitives the bitcoin
package already implements — but with its own network parameters (testnet
bech32 HRP `tltc`, its own address prefixes) and, unlike Bitcoin, no
mempool.space instance: chain data must come from community Litecoin
testnet APIs, which the implementation verifies live before hard-coding.

## Decision

1. **New package `internal/chains/litecoin/`**, modeled on the bitcoin
   package (same wallet model [0005](0005-single-key-wallets.md), same
   P2WPKH-only v1 scope), chain ID `ltc-testnet`, endpoint config field
   `LTCAPIURL`.
2. **Scope: native P2WPKH bech32 addresses only** (testnet HRP `tltc` →
   `tltc1…`), BIP-143 sighash, secp256k1. Legacy P2PKH and MWEB
   (`mweb1…`) addresses are out of scope for v1.
3. **Metadata** per [0007](0007-mcp-chain-metadata.md):
   `Blockchain="Litecoin"`, `Network="testnet"`, `Currency="TLTC"`,
   `CurrencyName="Testnet Litecoin"`.
4. **Chain data** from a public Litecoin testnet API per
   [0006](0006-public-apis-no-nodes.md); the exact base URL is verified
   live at implementation time (community Esplora/Electrs-style instances)
   and recorded in the implementation report, not frozen here.
5. **Testnet-only enforcement** ([0002](0002-testnet-only-scope.md)):
   address validation accepts only the testnet HRP/prefixes (mainnet
   `ltc1…`/`L…`/`M…` addresses are rejected with a loud error), plus any
   network marker the chosen API exposes.

## Alternatives considered

- **Parameterizing the bitcoin package with an LTC network** — rejected:
  the bitcoin package's API paths, metadata, and mempool.space coupling are
  Bitcoin-specific; a separate package modeled on it keeps both honest.
- **Legacy P2PKH or MWEB support in v1** — rejected: P2WPKH covers the
  receive/send goal; MWEB is a separate privacy feature set (like Zcash
  shielded, [0008](0008-zcash-testnet-transparent.md)).

## Consequences

- The `litecoin:` payment URI covers `ltc-testnet` deposits.
- **Operational dependency:** Litecoin testnet has no first-party public
  API like mempool.space; the chosen community endpoint is a single point
  of failure, mitigated by the configurable `LTCAPIURL`.
- Network parameters (HRP, prefixes, dust, fees) are verified from
  primary sources (litecoin chainparams, live API) at implementation time
  and must be re-verified if the testnet is reset.
