# `matrix-backup` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-12** — `pbkdf2.zig`: PBKDF2-HMAC-SHA-512 that keeps the two keyed
  pad states, so a passphrase costs half the SHA-512 compressions of std's
  (2 an iteration, not 4); same bytes. Used by secret storage and the export.
- **2026-12-12** — New module: Matrix secret storage, server-side key backup,
  the room key export file and the recovery key as text. Checked case by case
  against matrix-sdk-crypto 0.20, in both directions.
