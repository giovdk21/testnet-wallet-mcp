# 0010 — Bitcoin signet support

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

The multi-chain expansion continues with Bitcoin signet after Zcash
([0008](0008-zcash-testnet-transparent.md)) and the EVM testnets
([0009](0009-evm-testnets-sepolia-base-sepolia.md)). Signet (BIP-325) is a
third Bitcoin test network alongside testnet3 and testnet4: same address
formats (bech32 HRP `tb`, WIF version 0xEF), same transaction rules, but its
own blockchain with centrally-signed blocks — commonly more stable and less
frequently reset than testnet3. The bitcoin package is already parameterized
by `Network` (testnet3/testnet4), so signet is one more network value. Live
verification on 2026-12-30: `https://mempool.space/signet/api` serves signet
data (tip height, address validation, tx history).

## Decision

1. **Add signet as a third `Network` value** in the bitcoin package, chain ID
   `btc-signet`: API base `<mempool-base>/signet/api`, explorer tx base
   `<mempool-base>/signet/tx/`, display name "Bitcoin Signet". Address
   derivation, validation, signing, and fee logic are shared unchanged with
   testnet3/testnet4 (identical HRP `tb`, WIF 0xEF, P2WPKH, BIP-143).
2. **No new endpoint configuration**: signet uses the existing
   `MempoolBaseURL` (`--mempool-url`), because mempool.space (and compatible
   Esplora instances) serve testnet3, testnet4, and signet from one base.
3. **Metadata** per [0007](0007-mcp-chain-metadata.md):
   `Blockchain="Bitcoin"`, `Network="signet"`, `Currency="SBTC"`,
   `CurrencyName="Signet BTC"`. Signet has no official currency ticker;
   `SBTC` is chosen so signet coins are never confused with testnet3/4
   `TBTC` or mainnet `BTC` in tool output.
4. **Testnet-only enforcement** ([0002](0002-testnet-only-scope.md)) is
   structural, as for testnet3/4: the API path (`/signet/api`) determines the
   network, and a base URL that does not serve signet fails loudly on first
   use. The `bitcoin:` payment URI covers `btc-signet` like the other
   Bitcoin chains.

## Alternatives considered

- **A separate signet API configuration field** — rejected: unnecessary;
  one mempool.space-compatible base serves all three Bitcoin test networks,
  and extra flags would invite inconsistent configurations.
- **Currency ticker `TBTC` for signet** — rejected: identical tickers for
  different networks would defeat the purpose of
  [0007](0007-mcp-chain-metadata.md) (unambiguous chain identification).
- **Skipping signet** — rejected: it is the lowest-effort additional chain
  (one network value) and gives users a stable Bitcoin test network.

## Consequences

- Four Bitcoin-family chain IDs now exist (`tbtc`, `tbtc4`, `btc-signet`,
  plus the planned LTC/DOGE workers); all share the one parameterized
  bitcoin implementation.
- Signet blocks are centrally signed (BIP-325): the network is a testnet in
  the ADR 0002 sense, but its trust model differs from testnet3/4 — noted
  here so the distinction is on the record.
- `SBTC` is a convention chosen by this project, not an ecosystem standard;
  a superseding ADR can change it if the ecosystem converges on a different
  ticker.
