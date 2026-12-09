# `aesct` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-09** — Performance row: opt-in in-process bench (`AESCT_BENCH=1`) of `initEnc`/`initDec` against std's
  software expansion; on the software backend ours is 1.9–2.0× on the forward schedule and 1.0–1.1× on the
  decryption schedule (SPEC § Performance).

- **2026-12-08** — `For(Aes)`: the constant-time twin of a std AES type (`std…Aes128` → `Aes128`, `Aes256` →
  `Aes256`, any other cipher unchanged), so a mode generic over its block cipher adopts the CT schedule in one line.

- **2026-12-08** — New module: std's `Aes128`/`Aes256` encryption and decryption contexts built from a
  constant-time key schedule (Boyar–Peralta SubWord circuit on bit planes, shift/XOR InvMixColumns), byte-identical
  to std's; on AES hardware std's own `init`. Closes the secret-indexed `sbox_lookup`/`table_lookup` of std 0.17's
  software `expandKey`/`invert` (ctgrind 0 in-file on `CTGRIND_CPU=x86_64`). Hosts the copy of std's
  `bitsliced.zig` moved here from `aes192`. Anchored on FIPS-197 A/B/C and SP 800-38A F.5.1, plus a byte-for-byte
  comparison with std's contexts.
