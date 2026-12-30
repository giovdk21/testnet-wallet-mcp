# 0003 — Plaintext local key storage, no MFA, trusted-machine threat model

- Status: accepted
- Date: 2026-12-29

## Context

The owner explicitly requires no MFA or similar friction: this is a simple
local wallet for testnet coins, driven by an AI agent over MCP on the owner's
own machine. Key storage must still not leak keys accidentally (e.g. into git)
and must be simple enough to back up by hand.

## Decision

- All wallets live in a single JSON file, `wallets.json`, in a per-user data
  directory (default `~/.testnet-wallet-mcp/`, overridable with `--data-dir`
  or `TESTNET_WALLET_DATA_DIR`). The directory is created with mode `0700`
  and the file with mode `0600`.
- Private keys are stored **in plaintext** (hex-encoded 32-byte keys). There
  is no passphrase encryption, no OS-keychain integration, no MFA, no spending
  limits, and no per-operation confirmation: the MCP client is trusted
  software running as the same user.
- The data directory defaults to the user home, **outside** any project
  checkout, and `.gitignore` additionally excludes `wallets.json` and local
  data dirs, so keys cannot be committed by accident.
- Threat model (documented in the README): protects against accidental
  commits and casual file reads; does **not** protect against malware on the
  host, a compromised MCP client, or anyone who gains the user's read access.
  Testnet keys hold no value, which is what makes this posture acceptable.

## Alternatives considered

- **Passphrase-encrypted keystore** — rejected for v1: contradicts the
  no-MFA/simplicity requirement and adds key-derivation surface; can be added
  later via a superseding ADR without changing the MCP tool interface.
- **OS keychain / secret service integration** — rejected: platform-specific
  dependencies, still no MFA benefit for a single-user local tool.

## Consequences

- Anyone with read access to the data directory can spend the (testnet) funds;
  this is accepted and documented, not hidden.
- Backups are file copies; loss of `wallets.json` means loss of the keys (no
  seed-phrase recovery, see [0005](0005-single-key-wallets.md)).
- Encryption at rest, if ever wanted, is a superseding ADR; the tool
  interface and file location stay stable.
