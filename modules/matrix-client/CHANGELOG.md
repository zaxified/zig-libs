# `matrix-client` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-12** — `Rooms.snapshot` and `Rooms.restore` (`RestoreError`): the rooms and the
  sync token to bytes and back, versioned, checksummed, bounded against damaged input.
- **2026-12-12** — New module: the Matrix client-server API without encryption.
  Login and token renewal, `/sync`, room state with display names, sending.
