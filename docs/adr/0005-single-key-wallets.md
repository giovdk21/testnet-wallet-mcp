# 0005 — Wallet model: one random key per wallet, no HD derivation in v1

- Status: accepted
- Date: 2026-12-29

## Context

The wallet must be simple and minimize hand-rolled cryptographic surface
([0004](0004-minimal-dependencies.md)). BIP-39 mnemonics and BIP-32 HD
derivation are the common wallet UX, but BIP-32 requires secp256k1 point
arithmetic beyond basic sign/verify, and BIP-39 adds a 2048-word list plus
PBKDF2 seed derivation — all hand-rolled surface in a minimal-dependency
project.

## Decision

- Each wallet is **one random 32-byte private key** from `crypto/rand`, with
  one address derived per chain rules (BTC: compressed pubkey → hash160 →
  bech32 P2WPKH `tb1...`; ETH: uncompressed pubkey → keccak → EIP-55 hex;
  SOL: ed25519 seed → base58 pubkey).
- Key export: hex for ETH/SOL, WIF (testnet prefix 0xEF) additionally for
  BTC. No BIP-39 mnemonic, no BIP-32/44 derivation paths, no address rotation
  in v1: one wallet = one address, and the `deposit` tool returns that
  address.
- Wallet identity in the store is an opaque id (`<chain>-<n>`); labels are
  optional user strings.

## Alternatives considered

- **BIP-39 + BIP-32 HD wallets** — deferred, not rejected forever: it is the
  right v2 feature (one seed, many addresses, standard backup), but it
  expands hand-rolled crypto surface and needs its own test-vector suite; any
  adoption is a superseding ADR.
- **Multiple addresses per wallet** — deferred for the same reason.

## Consequences

- Backup = copy `wallets.json` or export the key; there is no seed phrase to
  write down.
- Address reuse is inherent (one address per wallet); acceptable for testnet
  and documented.
- The `Chain` interface ([design](../design.md)) keeps key generation behind
  `NewWallet`, so an HD model can be introduced later without changing the
  MCP tool signatures.
