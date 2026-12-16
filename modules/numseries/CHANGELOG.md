# `numseries` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-16** — New module: document number series — `Pattern` (`{YYYY}`, `{YY}`, `{MM}`,
  `{DD}`, a fixed-width `{#…#}` counter, the reset period derived and repeating patterns
  refused, `format`, `match`, `periodKey`), `Store.next` gapless (in the document's
  transaction) or as a sequence, `Store.last`, `gaps`, `digitsOnly`. Verified live by
  `tools/interop.zig` against the pinned PostgreSQL 19 (rollback gives the number back, a second
  writer of the series waits, 8 concurrent writers end with 1…N and no gap, a full counter
  refuses and stays). Built for zig-bizui's invoices (owner default `{YY}{MM}{DD}{####}`).
