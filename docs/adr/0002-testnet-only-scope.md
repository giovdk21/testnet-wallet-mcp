# 0002 — Testnet-only scope, enforced at the endpoint and chain-ID level

- Status: accepted
- Date: 2026-12-29

## Context

The wallet is exclusively for testnet blockchains. Testnet coins have no
monetary value, but the wallet still handles private keys, and a configuration
or coding mistake that points it at a mainnet would turn a toy into a real
financial risk. The supported networks are: Bitcoin testnet3 (TBTC), Bitcoin
testnet4 (TBTC4, BIP-94), Ethereum Hoodi (chain ID 560048), and Solana testnet
(devnet selectable via configuration).

## Decision

- The chain registry is hard-coded and contains **only** the four test
  networks above. There is no code path, config key, or endpoint default that
  references a mainnet.
- Enforcement is at the **endpoint and chain-ID level**, not the address
  level: Ethereum and Solana addresses are network-agnostic strings, so
  address validation cannot distinguish testnet from mainnet. Instead, the
  Ethereum client verifies `eth_chainId` equals 560048 on connect, and the
  Solana client verifies the cluster genesis hash against the known
  testnet/devnet genesis hashes. Bitcoin testnet3/testnet4 are separate
  networks with separate API bases (`mempool.space/testnet/api` vs
  `/testnet4/api`) and `tb1` addresses that mainnet wallets reject.
- All endpoints are configurable (flags/env), so a user can point at a
  self-hosted node — the chain-ID/genesis-hash checks still apply, so a
  misconfigured mainnet endpoint is refused rather than silently used.

## Alternatives considered

- **Address-level enforcement** (reject mainnet-looking addresses) — rejected
  as insufficient: ETH/SOL addresses carry no network information, and BTC
  testnet/mainnet address formats differ only by prefix, which is easy to
  bypass by config anyway. Endpoint + chain-ID verification is the real guard.
- **A "mainnet allowed" config flag** — rejected; adding mainnet support is a
  superseding-ADR decision with its own safety design, not a config toggle.

## Consequences

- Adding any new chain (testnet or otherwise) requires a new registry entry
  plus an ADR; mainnet support requires a superseding ADR explicitly
  redesigning the safety model.
- Users can misconfigure endpoints, but chain-ID/genesis verification turns
  that into a loud error instead of silent mainnet usage.
- Solana testnet is periodically reset by the Solana Foundation (it is a
  validator stress-test network); keys remain valid but history/balances reset.
  Devnet is selectable for a stable sandbox.
