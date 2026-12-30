# 0004 — Minimal dependency policy: three direct deps, audited primitives, hand-rolled encodings

- Status: accepted
- Date: 2026-12-29

## Context

The owner requires external dependencies to be reduced as much as possible.
At the same time the wallet handles private keys, so cryptographic primitives
must not be hand-rolled. The project also copies `git-broker-mcp`'s
dependency age gate (CI fails if any module was released less than 14 days
ago), which raises the cost of every added dependency.

## Decision

Exactly **three direct dependencies**:

1. `github.com/modelcontextprotocol/go-sdk` — the official MCP server SDK
   (same choice as the reference project).
2. `github.com/decred/dcrd/dcrec/secp256k1/v4` — secp256k1 ECDSA (Bitcoin and
   Ethereum keys/signatures), pure Go, widely audited, RFC 6979 deterministic
   nonces, compact recoverable signatures for Ethereum.
3. `golang.org/x/crypto` — keccak256 (Ethereum) and ripemd160 (Bitcoin
   hash160); maintained by the Go team.

Everything else comes from the standard library: ed25519 (Solana), sha256,
hmac, pbkdf2, crypto/rand, net/http, encoding/json.

**Hand-rolled, but only encodings and serialization** — never cryptographic
primitives: base58/base58check, bech32/bech32m, WIF, hash160 composition,
EIP-55 checksum, RLP, Bitcoin transaction serialization + BIP-143 sighash,
EIP-1559/EIP-155 signing payloads, Solana message format. Each is a pure
function locked in by unit tests against published test vectors (BIP-173,
BIP-350, BIP-143, EIP-155/EIP-1559 examples, RFC 8032, Solana docs).

No chain-specific SDKs (no btcsuite, go-ethereum, solana-go).

## Alternatives considered

- **Chain SDKs per network** — rejected: hundreds of transitive dependencies,
  directly contradicting the minimal-dependency requirement and multiplying
  dep-age-gate exposure.
- **Hand-rolling the cryptographic primitives themselves** (secp256k1 point
  math, ed25519, keccak) — rejected: primitives must come from audited
  libraries; only encodings/serialization, which are deterministic and
  vector-testable, are hand-rolled.

## Consequences

- `go.mod` stays tiny; the dep-age-gate runs in CI over all modules
  (direct and transitive).
- Any new dependency requires justification in an ADR (a new ADR or an
  amendment before first push).
- Correctness of hand-rolled encodings rests on test vectors; a vector test
  failure is a release blocker.
- Pinned versions as of 2026-12-29 (all older than the 14-day gate):
  go-sdk v1.9.1, secp256k1 v4.4.1, x/crypto v0.61.0.
