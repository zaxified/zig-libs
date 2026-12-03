# `deadline` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-03** — New module: `run(io, deadline, func, args)` runs a call on a
  concurrent `std.Io` task and cancels it when the deadline passes (the connect/read
  timeout `std.Io.Threaded` cannot give), plus `fromMillis` (0 = no deadline). Extracted
  from the six copies in `http`, `dns`, `llmclient`, `modbus`, `whois` and `pg`; with no
  deadline the call now runs on the caller's task instead of a task of its own, and a
  success that wins the caller's own cancelation re-arms that cancel (`Io.recancel`),
  which all six copies lost. Independent review and a mutation run (13/15, 2 eq).
