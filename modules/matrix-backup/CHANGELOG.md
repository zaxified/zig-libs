# `matrix-backup` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **FIX, SECURITY (dead stack):** `pbkdf2` left the padded passphrase and the outer
  HMAC pad in its own stack frame after the call. Affected: arm64 ReleaseFast builds, tags 2026-12-16 to
  2026-12-23. Readable only by who can read the memory of the process (a core dump, another bug). The two keyed states are computed under a clearing of their own.
- **2026-12-12** — `pbkdf2.zig`: PBKDF2-HMAC-SHA-512 that keeps the two keyed
  pad states, so a passphrase costs half the SHA-512 compressions of std's
  (2 an iteration, not 4); same bytes. Used by secret storage and the export.
- **2026-12-12** — New module: Matrix secret storage, server-side key backup,
  the room key export file and the recovery key as text. Checked case by case
  against matrix-sdk-crypto 0.20, in both directions.
