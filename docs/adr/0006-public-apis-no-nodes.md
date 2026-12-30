# 0006 — Chain data over public HTTPS APIs, no local nodes

- Status: accepted
- Date: 2026-12-29

## Context

The foundation must work on a plain machine without running full nodes
(Bitcoin, Ethereum, and Solana nodes are hundreds of GB and always-on). The
owner will test with small testnet amounts, so reads (balance, transactions)
and one write (broadcast a signed withdrawal) must work over plain HTTPS with
stdlib `net/http` only.

## Decision

- **Bitcoin testnet3 / testnet4**: mempool.space REST API —
  `https://mempool.space/testnet/api` and `https://mempool.space/testnet4/api`
  (address, utxo, txs, txhex, and `POST /tx` for broadcast).
- **Ethereum Hoodi**: public JSON-RPC, default
  `https://ethereum-hoodi-rpc.publicnode.com` (balance, nonce, gas price,
  `eth_sendRawTransaction`), with `eth_chainId` verified == 560048 on
  connect; transaction history via the keyless Blockscout v2 API,
  `https://eth-hoodi.blockscout.com/api/v2/addresses/{addr}/transactions`.
- **Solana testnet**: JSON-RPC `https://api.testnet.solana.com` (devnet
  selectable), genesis hash verified on connect; `getBalance`,
  `getSignaturesForAddress` + `getTransaction` for history, `sendTransaction`
  for broadcast.
- All base URLs are configurable via flags/env so self-hosted or alternative
  providers can be substituted; the chain-ID/genesis checks of
  [0002](0002-testnet-only-scope.md) still apply.

## Alternatives considered

- **Local full nodes** — rejected: heavy, always-on, contradicts the simple
  local foundation.
- **Etherscan API as the ETH history source** — rejected as default: requires
  an API key; Blockscout v2 is keyless. (An Etherscan-compatible endpoint can
  still be configured.)
- **Custodial/third-party wallet APIs** — rejected: keys must never leave the
  local store ([0003](0003-key-storage-no-mfa.md)).

## Consequences

- The wallet requires internet access for balance/history/withdraw; wallet
  creation and address derivation are fully offline.
- Public endpoints have rate limits; failures surface as tool errors with the
  failing URL, and endpoints are swappable via config.
- Signing always happens locally; only signed raw transactions are broadcast.
