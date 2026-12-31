# 0013 — Human-facing `cli` subcommand; store writes locked cross-process, reads are snapshots

- Status: accepted
- Date: 2026-12-31

## Context

The wallet was reachable only through an LLM-driven MCP client. The owner
wants to use it directly as a human — create wallets, check balances,
deposit, withdraw — with no agent in the loop. At the same time the store
(`wallets.json`, ADR 0003) was guarded only by an in-process mutex and
atomic renames: a long-running MCP server holds the file in memory from
startup, so a second process writing concurrently would be silently
overwritten on the server's next write — lost wallets, lost keys. Any fix
had to respect ADR 0004 (minimal dependencies).

## Decision

- A `cli` subcommand on the existing binary exposes the same six use cases
  as the MCP tools (list, create, balance, transactions, deposit,
  withdraw). Both front ends delegate **all validation and output shaping
  to one shared package** (`internal/walletops`), so the CLI and the MCP
  tools cannot diverge; the MCP handlers become thin wrappers.
- CLI output is human-readable text by default, with a `--json` flag
  emitting the same output structs as the MCP tools (ADR 0007 metadata
  included). Amounts cross the boundary in display units, shown with base
  units alongside. Results go to stdout; prompts and errors to stderr.
- `cli withdraw` echoes the validated operation (from, to, amount in
  display and base units, chain metadata) and requires typing `yes` before
  anything is signed or broadcast, unless `--yes` is passed. ADR 0003's
  no-confirmation stance applied to the trusted MCP client; a human CLI
  has typo and copy-paste risks. The echo uses the same validation path as
  the send itself, so it cannot disagree with what is sent.
- Store concurrency is fixed **on the write path only**: `Add` (the sole
  write path) takes an exclusive lock on a persistent sidecar file
  (`wallets.json.lock`), re-reads the store under the lock, then merges and
  writes atomically. Reads never lock and serve the in-memory snapshot
  from `Open`. The lock is stdlib-only and build-tagged per platform
  (`syscall.Flock` on linux/darwin/BSD/illumos, `LockFileEx` via the
  kernel32 lazy DLL on Windows) — no new dependencies.

## Alternatives considered

- **Duplicate the use-case logic in the CLI** — rejected: validation would
  silently diverge from the MCP path over time.
- **Document "don't run CLI and server at the same time"** — rejected: the
  failure mode is silent key loss, and the server is spawned on demand by
  MCP clients, so overlap with a human session is likely.
- **Lock whole command or server lifetimes** — rejected: a running server
  would block the CLI (and vice versa); only lost writes are the hazard,
  so only the write path needs serialization.
- **A separate data directory for the CLI** — rejected: the human must see
  the same wallets as the agent.
- **A locking library or other new dependency** — rejected per ADR 0004;
  stdlib locking suffices.

## Consequences

- The CLI and a running MCP server can share one data directory without
  lost updates; this is locked in by concurrent-process tests.
- A long-running process's **reads are a snapshot from `Open`**: it sees
  wallets added by other processes only after a restart (short-lived CLI
  invocations always read fresh state). Changing this would require a
  superseding ADR.
- The `wallets.json.lock` sidecar persists next to the store file by
  design — deleting a lock file that another process holds or waits on
  would break mutual exclusion. The lock itself is kernel-held and
  released on process death, so a crash leaves no stale lock.
- On platforms without stdlib file locking (not release targets) the lock
  is a documented no-op; the in-process mutex still applies there.
- A full-screen TUI remains out of scope; it would need its own ADR and,
  for a framework such as bubbletea, explicit acceptance of new
  dependencies against ADR 0004.
