# 0001 — Implementation language: Go

- Status: accepted
- Date: 2026-12-29

## Context

The project is an MCP server implementing a simple local crypto wallet for
testnet blockchains only. It must mirror the project structure of
`git-broker-mcp` (Go), including its `.agents/` skills (release, ADR) and its
dependency age gate, which is implemented against the Go module proxy
(proxy.golang.org `.info` release timestamps). The owner asked for a
deliberate language choice among Go, Rust, and Blood
(https://blood-lang.org/), explicitly not based on which tools happen to be
installed, and asked to minimize external dependencies while keeping a solid
foundation. The choice was put to the owner with the trade-offs below; Go was
confirmed on 2026-12-29.

## Decision

Implement the wallet in **Go** (toolchain 1.27+, matching the reference
project's CI matrix), module `github.com/giovdk21/testnet-wallet-mcp`.

## Alternatives considered

- **Blood** (anomalyco/blood, v0.0.26, pre-alpha) — rejected. Its first-party
  `pkg/secp256k1` exists, but all of Blood's crypto/TLS packages are marked
  pre-alpha and unaudited, there is no ed25519 package (Solana requires one),
  no MCP SDK, and the compiler itself is pre-alpha. Testnet-only scope removes
  financial loss from crypto bugs but not correctness risk: phase 1 exists so
  the owner can send real testnet coins to generated addresses and later
  withdraw them, which requires correct signing. Hand-rolling ed25519 and
  possibly keccak/ripemd160 in a pre-alpha language, plus reimplementing the
  MCP protocol and redesigning (not copying) the dep-age-gate, works against
  both the "solid foundation" and the "mirror git-broker-mcp" requirements.
  May be revisited for non-critical tooling via a superseding ADR.
- **Rust** — rejected. Excellent audited crypto (RustCrypto) and an official
  MCP SDK (rmcp), but materially more external crates than Go (conflicts with
  the minimal-dependency requirement, see [0004](0004-minimal-dependencies.md))
  and the dep-age-gate would need a cargo-based rewrite instead of being
  copied verbatim.

## Consequences

- The dep-age-gate, CI workflows, GoReleaser config, and `.agents/` skills
  copy from `git-broker-mcp` with only name/branch adaptations.
- Cryptographic primitives come from audited libraries (decred secp256k1,
  stdlib ed25519, x/crypto keccak/ripemd160); only encodings and transaction
  serialization are hand-rolled, verified against published test vectors
  ([0004](0004-minimal-dependencies.md)).
- The owner installs the Go toolchain; `go mod tidy` generates `go.sum` on
  first build (it cannot be authored without the toolchain).
- Reopened only by a superseding ADR.
