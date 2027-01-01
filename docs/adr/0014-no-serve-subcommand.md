# 0014 — Bare binary is the MCP stdio server; no `serve` subcommand

- Status: accepted
- Date: 2027-01-01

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

The binary exposed the MCP server through a `serve` subcommand that was
also the default: a bare invocation and `testnet-wallet-mcp serve` did the
same thing. The name read as a network daemon and blurred the transport
(stdio) with the subcommand, and it deviated from ecosystem convention —
stdio-only MCP servers (the reference `mcp-server-*` packages) have no
subcommand at all, while multi-transport servers name their subcommands
after the transport (`github-mcp-server stdio`). ADR 0013 had just added
the `cli` subcommand, so dispatch between the two front ends had to stay
unambiguous. The project is unreleased, so a clean break costs nothing.

## Decision

- The `serve` subcommand is removed. The bare binary — no subcommand,
  flags only — runs the MCP server over stdio. `cli` remains the only
  subcommand (plus `help` / `--version`): the first non-flag argument must
  be `cli`, anything else is a usage error (exit 2).
- Passing `serve` fails loudly with a pointer to the correct invocation
  instead of being accepted or silently ignored.
- Positional arguments after flags are rejected with a "subcommands come
  first" hint; previously they were silently ignored by the server's flag
  parsing.
- MCP client configurations need no `args` (flags, when needed, go in
  `args`).
- If a second transport (e.g. Streamable HTTP) is ever added,
  transport-named subcommands (`stdio`, `http`) can be introduced then, by
  a new ADR.

## Alternatives considered

- **Rename `serve` to `stdio`** — rejected: a transport-named subcommand is
  premature while stdio is the only transport, and it keeps `args` in every
  client configuration for no benefit.
- **Keep `serve` as the default alias** — rejected: the naming confusion
  persists and the pattern is non-standard for stdio-only servers.
- **Keep accepting `serve` as a hidden no-op alias** — rejected: the project
  is unreleased, so there is no compatibility burden; a loud, helpful error
  is easier to diagnose than a silently accepted no-op.

## Consequences

- Client configuration simplifies to `"command"` alone. Existing local
  configs or scripts that pass `serve` break loudly (exit 2) with a helpful
  message rather than failing mysteriously.
- Docs that referenced `serve` (README, `docs/design.md`, help text) are
  updated; older ADRs that mention `serve` (e.g. 0009) remain unchanged as
  historical record.
- Adding a second transport later reopens the subcommand question and
  requires a superseding ADR.
