# `matrix-json` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING:** `parse` reports an object over `ParseOptions.max_members`, or a text over the work budget, as the new `error.TooManyMembers` (was `error.InvalidJson`). The budget now grows with the text and the cap (`jsontext.probeWorkBudget`), so raising `max_members` lets one object of that size through.
- **2026-12-23** — **SECURITY, BEHAVIOURAL:** `parse` refuses, as `InvalidJson`, a text with an object of more than `ParseOptions.max_members` (new, default 10 000) members or whose sum of members² exceeds `jsontext.default_max_probe_work`. `std.json`'s maps have a fixed hash seed: keys chosen to collide made a parse cost the square of their number (220 KB: 1.2 s). Affects `matrix-client`, `matrix-crypto`, `matrix-backup` and `matrix-sas`, which parse through it.
- **2026-12-13** — **Fix, memory safety (no release tag had the defect):** `signing.decodeBase64` wrote past
  its output when the text had the padded length but no padding: 44 characters
  for a 32-byte value decode to 33 bytes, 88 for 64 to 66. `signatureBy` and
  `verify` use it for signatures, and the other `matrix-*` modules for every
  key, commitment and MAC, so a server or another user could send one. In Debug
  and ReleaseSafe the program panicked; in ReleaseFast one or two bytes of the
  sender's choice were written on the stack behind the buffer. The opposite
  case, one `=` too many, returned a value whose last byte was undefined
  memory. Both are null now (`MalformedSignature` from `signatureBy`). No change
  to the API. Found by matrix-crypto's fuzz harness; affects every earlier
  version of this module.
- **2026-12-13** — No-panic sweep: no code change. `parse` documents what its tree costs (27x to 93x the text, measured), next to "the caller bounds `text.len`".
- **2026-12-12** — `uri.zig`: `matrix:` URIs and `matrix.to` links, parsed and
  written (`parseUri`, `parseMatrixTo`, `writeUri`, `writeMatrixTo`; users, rooms
  by ID or alias, events, `via`, `action`). Checked against ruma's `matrix_uri`
  on 890 cases and by a fifth fuzz harness.
- **2026-12-12** — New module: Matrix canonical JSON, signed JSON and
  identifiers, the first of the `matrix-*` client family. Verified against the
  specification's published vectors and, case by case, against ruma 0.21.
