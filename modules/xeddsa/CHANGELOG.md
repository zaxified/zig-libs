# xeddsa — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-06** — New module: XEdDSA, signatures made with an X25519 (Montgomery) key (spec variant and deployed-libsignal variant), the scheme X3DH uses to sign prekeys. Split out of the former `signal` module **unchanged** (no cryptographic behaviour, wire byte, KDF `info` string or known-answer value moved; `git log --follow` on the files carries the history, and the old `signal` changelog is in git at `modules/signal/CHANGELOG.md`). Breaking rename, no consumer in the repository: `signal` is gone, `@import("signal")` becomes `@import("xeddsa")`: `signal.xeddsa.X` is `xeddsa.X`; the module root is now the implementation file (`src/root.zig`).
