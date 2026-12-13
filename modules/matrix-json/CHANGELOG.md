# `matrix-json` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-13** — No-panic sweep: no code change. `parse` documents what its tree costs (27x to 93x the text, measured), next to "the caller bounds `text.len`".
- **2026-12-12** — `uri.zig`: `matrix:` URIs and `matrix.to` links, parsed and
  written (`parseUri`, `parseMatrixTo`, `writeUri`, `writeMatrixTo`; users, rooms
  by ID or alias, events, `via`, `action`). Checked against ruma's `matrix_uri`
  on 890 cases and by a fifth fuzz harness.
- **2026-12-12** — New module: Matrix canonical JSON, signed JSON and
  identifiers, the first of the `matrix-*` client family. Verified against the
  specification's published vectors and, case by case, against ruma 0.21.
