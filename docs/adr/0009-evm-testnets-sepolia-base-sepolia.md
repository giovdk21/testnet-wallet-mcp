# 0009 — EVM testnet expansion: Sepolia and Base Sepolia, parameterized ethereum package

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

The multi-chain expansion continues after Zcash ([0008](0008-zcash-testnet-transparent.md))
with EVM testnets. The existing ethereum package is hard-coded to Hoodi
(chain ID 560048): the chain ID, default endpoints, explorer URLs, registry
ID, and [0007](0007-mcp-chain-metadata.md) metadata are all constants. Adding
Sepolia and Base Sepolia means parameterizing the package by network — the
same pattern the bitcoin package already uses for testnet3/testnet4.

Endpoint verification on 2026-12-30 (live, read-only) established:

- Sepolia chain ID 11155111 (0xaa36a7), confirmed via three independent
  public RPCs; working default RPC `https://ethereum-sepolia.publicnode.com`.
- Base Sepolia chain ID 84532 (0x14a34), confirmed via two independent RPCs;
  working default RPC `https://sepolia.base.org` (official).
- Transaction history: `eth-sepolia.blockscout.com` refuses this client
  (HTTP 403, bot protection, all request shapes), so Sepolia history uses the
  keyless Routescan Etherscan-compatible API
  (`https://api.routescan.io/v2/network/testnet/evm/11155111/etherscan/api`,
  verified working). Base Sepolia history uses its Blockscout v2 instance
  (`https://base-sepolia.blockscout.com/api/v2`, verified working). Hoodi
  keeps its working Blockscout instance.

## Decision

1. **One parameterized ethereum package, three networks.** A `Network`
   struct carries everything that differs per network: registry ID, EVM
   chain ID, display name, [0007](0007-mcp-chain-metadata.md) metadata,
   default RPC URL, default history-API URL, history-API flavor, and
   explorer tx-URL base. `New(network, rpcURL, historyAPI)` builds a chain;
   factories self-register for all three IDs.
2. **Networks:** Hoodi (unchanged, chain ID `eth-hoodi`), **Sepolia**
   (chain ID `eth-sepolia`, EVM chain ID 11155111), **Base Sepolia**
   (chain ID `base-sepolia`, EVM chain ID 84532). Metadata per
   [0007](0007-mcp-chain-metadata.md):
   - Sepolia: `Blockchain="Ethereum"`, `Network="Sepolia"`, `Currency="ETH"`,
     `CurrencyName="Sepolia testnet ETH"`.
   - Base Sepolia: `Blockchain="Base"`, `Network="Sepolia"`,
     `Currency="ETH"`, `CurrencyName="Base Sepolia testnet ETH"`.
3. **Two history-API flavors.** The package supports Blockscout v2
   (`GET <base>/addresses/{addr}/transactions`) and Etherscan-compatible
   (`GET <base>?module=account&action=txlist&address=…`, as served keyless by
   Routescan) response shapes, selected per network. Balance and sending stay
   on JSON-RPC for all networks; only transaction history uses the explorer
   API ([0006](0006-public-apis-no-nodes.md)).
4. **Testnet-only enforcement unchanged** ([0002](0002-testnet-only-scope.md)):
   each network's chain verifies `eth_chainId` against *its own* expected EVM
   chain ID on first use; any other value — including Ethereum mainnet (1) —
   is a loud error.
5. **Endpoint configuration** gains per-network fields
   (`ETHSepoliaRPCURL`, `ETHSepoliaHistoryAPI`, `BaseSepoliaRPCURL`,
   `BaseSepoliaExplorerAPI`); the existing `ETHRPCURL`/`ETHExplorerAPI`
   remain Hoodi's. Matching `--eth-sepolia-rpc-url`,
   `--eth-sepolia-history-api`, `--base-sepolia-rpc-url`,
   `--base-sepolia-explorer-api` flags (env fallbacks) are added to `serve`.

## Alternatives considered

- **One ethereum package per network (copy-paste)** — rejected: three copies
  of identical signing/send logic would drift; the bitcoin package's
  parameterized pattern already exists in-repo.
- **Etherscan API for Sepolia history** — rejected: requires an API key;
  the keyless Routescan-compatible endpoint serves the same response shape.
- **Skipping Sepolia history (RPC-only)** — rejected: plain JSON-RPC cannot
  enumerate an address's transactions; an indexer API is required
  ([0006](0006-public-apis-no-nodes.md)).
- **Dropping Hoodi** — rejected: existing wallets and user familiarity keep
  it; Hoodi remains fully supported.

## Consequences

- The `ethereum:` payment URI and deposit instructions cover all three EVM
  chain IDs; `create_wallet` descriptions are generated from the registry, so
  the new chains appear automatically ([0007](0007-mcp-chain-metadata.md)).
- **New operational dependency:** Sepolia history depends on Routescan's
  keyless API (a third party, like the Blockscout instances). If it becomes
  unavailable, Sepolia history breaks until the endpoint config is pointed
  elsewhere — recorded as a known limitation.
- Adding further EVM testnets later is a new `Network` value plus config
  fields, not new signing code.
- Base Sepolia is an L2: its "blockchain" metadata says `Base`, and deposits
  must arrive on Base Sepolia specifically (bridging from Sepolia is out of
  scope).
