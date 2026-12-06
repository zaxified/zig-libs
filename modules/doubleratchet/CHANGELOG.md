# doubleratchet — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-06** — New module: the Double Ratchet algorithm (forward secrecy and post-compromise security for end-to-end encrypted messengers) with its versioned state codec. Split out of the former `signal` module **unchanged** (no cryptographic behaviour, wire byte, KDF `info` string or known-answer value moved; `git log --follow` on the files carries the history, and the old `signal` changelog is in git at `modules/signal/CHANGELOG.md`). Breaking rename, no consumer in the repository: `signal` is gone, `@import("signal")` becomes `@import("doubleratchet")`; it no longer imports X3DH: `SK`/`AD` are plain bytes and the length constants are literals (32/32/64, the same bytes flow), and the ratchet key draw is a private copy of the `x3dh` module's `generateKeyPair` (same `entropy.fill` seed, same burn). The end-to-end test that seeds a ratchet from a live X3DH agreement uses `x3dh` as a test-only dependency.
