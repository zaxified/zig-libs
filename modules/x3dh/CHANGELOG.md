# x3dh — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-06** — With `Profile.identity_encoding = .ed25519` (OMEMO 2), `verifyPreKey` checks the prekey signature with the strict Ed25519 rule (`ct25519.verifyEd25519Dalek`: cofactorless, small-order key or R refused), as libsodium and ed25519-dalek do; a crafted small-order-R signature that std's cofactored `verify` took is refused. `meta.deps` gains `ct25519`.
- **2026-12-06** — `Protocol(profile)` with `Profile`, `default_profile` and `omemo_profile`: a comptime-configurable X3DH (HKDF `info`, mandatory one-time prekey, Ed25519 or X25519 identity encoding with the matching signed-prekey signature), returning `SK`/`AD`/ephemeral key without a sealed initial message; used by the new `omemo` module (XEP-0384). Additive: the existing entry points keep their behaviour byte for byte (same derivation code, `src/profile_test.zig` cross-checks it).
- **2026-12-06** — New module: X3DH and PQXDH, the asynchronous initial key agreement for end-to-end encrypted messengers, with the `PreKeyBundle`/`InitialMessage` codecs and the sealed initial message. Split out of the former `signal` module **unchanged** (no cryptographic behaviour, wire byte, KDF `info` string or known-answer value moved; `git log --follow` on the files carries the history, and the old `signal` changelog is in git at `modules/signal/CHANGELOG.md`). Breaking rename, no consumer in the repository: `signal` is gone, `@import("signal")` becomes `@import("x3dh")`; it now depends on the new `xeddsa` module for the prekey signatures, and `signal`'s flat re-exports (`initiate`, `respond`, `pqInitiate`, …) are unchanged under `x3dh`. The example now stops at the agreement (the ratchet half moved to `doubleratchet`).
