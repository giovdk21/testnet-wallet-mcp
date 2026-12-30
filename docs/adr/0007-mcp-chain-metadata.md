# 0007 — MCP outputs state blockchain, network, and cryptocurrency explicitly

- Status: accepted
- Date: 2026-12-30

## Context

The owner requires the MCP to clearly communicate **blockchain + cryptocurrency**
for each wallet, and in the instructions it gives (deposit/withdraw). Today
tool outputs carry only a chain ID plus one combined `chain_name` string
(e.g. "Bitcoin Testnet3"). As the registry grows (multiple Bitcoin networks,
several Ethereum testnets, Zcash/Litecoin/Dogecoin under consideration —
see the chain-expansion plan), a single combined name becomes ambiguous:
"testnet ETH" could mean Hoodi or Sepolia, and tickers like TBTC/TAZ must
never be confused with mainnet currencies. Agent clients also benefit from
machine-readable fields rather than parsing prose.

## Decision

- The `chains.Chain` contract gains an `Info() ChainInfo` method returning
  static per-chain metadata: `Blockchain` (e.g. "Bitcoin", "Ethereum",
  "Zcash"), `Network` (e.g. "testnet3", "Hoodi", "Sepolia", "signet"),
  `Currency` (ticker, e.g. "TBTC", "ETH", "TAZ") and `CurrencyName`
  (e.g. "Testnet Bitcoin", "Hoodi testnet ETH"). Every chain package
  defines its own metadata, so new chains cannot forget it.
- Every wallet-bearing tool output (`list_wallets`, `create_wallet`,
  `get_balance`, `list_transactions`, `deposit`, `withdraw`) carries these
  four fields alongside the existing chain ID. Additive change: existing
  fields stay.
- `deposit` and `withdraw` instructions and tool descriptions name
  blockchain + network + cryptocurrency explicitly (e.g. "Send TAZ (Zcash
  testnet) to this tm… address"). The `create_wallet` chain-parameter
  description is generated from the registered chains' metadata at server
  construction, so it stays in sync as chains are added.
- Existing chains are retrofitted: tbtc → Bitcoin / testnet3 / TBTC;
  tbtc4 → Bitcoin / testnet4 / TBTC; eth-hoodi → Ethereum / Hoodi / ETH;
  sol-testnet → Solana / testnet / SOL.

## Alternatives considered

- **Keep the combined `chain_name` only** — rejected: ambiguous as the
  registry grows (two Bitcoin networks, three Ethereum testnets) and not
  machine-readable per-field.
- **Free-text instructions only** — rejected: inconsistent and not
  machine-readable; structured fields plus generated prose is strictly
  better.
- **Metadata map in the registry instead of an interface method** —
  rejected: centralizes data that belongs to each chain package and lets
  new chains silently omit it; an interface method makes metadata a
  compile-time requirement.

## Consequences

- All existing chain packages and MCP test fakes must implement `Info()`;
  the change is compile-time enforced.
- Output structs gain four additive fields; clients reading only the old
  fields keep working.
- Every future chain ADR must specify its `ChainInfo` values.
- E2E verification is re-run after the change (create/list/deposit on all
  chains must show the new fields).
