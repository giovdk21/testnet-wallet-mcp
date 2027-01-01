# Architecture Decision Records

ADRs for testnet-wallet-mcp are managed via the `adr` skill:
[`.agents/skills/adr/SKILL.md`](../../.agents/skills/adr/SKILL.md) — read it
before creating, amending, or superseding any ADR. It carries the conventions
(numbering, status values, immutability, self-containedness) and the template
(`references/template.md` within the skill directory). This file holds only
the index.

## Index

| Number | Title | Status |
|---|---|---|
| [0001](0001-language-go.md) | Implementation language: Go | accepted |
| [0002](0002-testnet-only-scope.md) | Testnet-only scope, enforced at the endpoint and chain-ID level | accepted |
| [0003](0003-key-storage-no-mfa.md) | Plaintext local key storage, no MFA, trusted-machine threat model | accepted |
| [0004](0004-minimal-dependencies.md) | Minimal dependency policy: three direct deps, audited primitives, hand-rolled encodings | accepted |
| [0005](0005-single-key-wallets.md) | Wallet model: one random key per wallet, no HD derivation in v1 | accepted |
| [0006](0006-public-apis-no-nodes.md) | Chain data over public HTTPS APIs, no local nodes | accepted |
| [0007](0007-mcp-chain-metadata.md) | MCP outputs state blockchain, network, and cryptocurrency explicitly | accepted |
| [0008](0008-zcash-testnet-transparent.md) | Zcash testnet support, transparent-only | accepted |
| [0009](0009-evm-testnets-sepolia-base-sepolia.md) | EVM testnet expansion: Sepolia and Base Sepolia, parameterized ethereum package | accepted |
| [0010](0010-bitcoin-signet.md) | Bitcoin signet support | accepted |
| [0011](0011-litecoin-testnet.md) | Litecoin testnet support | accepted |
| [0012](0012-dogecoin-testnet.md) | Dogecoin testnet support | accepted |
| [0013](0013-cli-and-store-locking.md) | Human-facing `cli` subcommand; store writes locked cross-process, reads are snapshots | accepted |
| [0014](0014-no-serve-subcommand.md) | Bare binary is the MCP stdio server; no `serve` subcommand | accepted |
