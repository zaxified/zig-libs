# aesgcm — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-24** — Fix: arm64 ReleaseSmall left 432 octets of an `Aes256Gcm.encryptInto` body below the 4 KiB clearing; that build now clears 6 KiB per message. Other builds are unchanged.
- **2026-12-08** — The generic backend builds its AES-128/256 key schedule through `aesct` (constant time on std's software AES backend, where std's `expandKey` loads its S-box at key-indexed addresses; std's own `init` on AES hardware). On the software backend the stateless `encrypt`/`decrypt` no longer delegate to std's `Aes*Gcm` (whose `init` has the same leak) but run the generic path. Same output; new dependency `aesct`. On that backend `msg_burn` is 24 KiB (`Aes256Gcm.initInto` measured 12.9 KiB deep in ReleaseFast `-Dcpu=x86_64`, where the stack probe was red at 4 KiB); AES hardware keeps 4 KiB.
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** bench tooling: `bench-aesgcm -- --vs=go` measures against Go's `crypto/cipher` AES-GCM (`tools/go_bench`, standard library only). Ours/Go: 0.41–0.54 at 64 B, 0.84–0.90 at 1420 B, 0.91–1.00 at 16 KiB (SPEC § Performance). Tool only.
- **2026-11-24** — The generic backend's GCTR (every non-AES-NI target, and `.backend = .generic`) runs `aes192.ctrXor` instead of std's `modes.ctr`: the same keystream and inc32 split, without std's byte-wise `writeInt(u128)` counter on Zig 0.17 (#36256). 0.35–0.46× of std's `modes.ctr` time over the same AES context at 16 KiB (A/B in the `aes192` entry). No API change; the stitched AES-NI kernel is unaffected.
- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GP). The length contract of `encrypt`/`decrypt` (stateless and `Context`) was `std.debug.assert` (out-of-bounds write or a wrapped 32-bit GCM counter in ReleaseFast) and is now a checked panic in every build mode for `c.len != m.len` and for encrypting more than 2^36 − 32 bytes; decrypting a ciphertext longer than that zeroes `m` and returns `error.AuthenticationFailed` (no message can be that long). `max_message_len` is public and documented. Tests: `src/sweep_test.zig`.

- **2026-10-18** — Zig 0.17 codegen: LLVM 22 lowers a byte-array <-> wider-lane vector `@bitCast` byte by byte; `load`/`store` (16-byte block <-> `@Vector(2, u64)`) now goes through `@Vector(n, u8)` and a vector -> vector `@bitCast` (one vector move, same little-endian-logical meaning on every target). Spelling only: no new branch or index, no API change.
- **2026-10-18** — Test fix: the `Context` size bounds in the backend test apply only when std's AES key schedule is plain round keys; on targets with software AES (s390x, mips) the schedule is 3-4 KiB, so the bound measured std, not this module. No source change.
- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the repo-wide codemod (all `@bitCast` sites audited; aesgcm's are x86-64-only, so LE memory order is unchanged).
- **2026-10-10** — Nonce and tag lengths: `pub fn AesGcm(key_bits, Options)` with
  `Options{ .nonce_length = 12, .tag_length = 16 }` — any nonce of 1 byte or more (J0 by
  GHASH, SP 800-38D §7.1) and tags of 16/15/14/13/12, or 8/4 under Appendix C; other
  lengths are compile errors. `Aes128Gcm`/`Aes192Gcm`/`Aes256Gcm` are `AesGcm(n, .{})`,
  unchanged in API and code path (a 12-byte nonce still builds J0 directly; the stateless
  generic path still calls std's AEAD for 128/256). The generic backend's CTR now wraps the
  32-bit counter as inc32 when a hashed nonce puts J0 near the wrap (std's `modes.ctr` alone
  would carry into the nonce bits). Anchors: Wycheproof's 113 non-96-bit-IV tests incl.
  CounterWrap, 147 OpenSSL long-message rows with 8/16/60/128-byte and counter-wrapping
  nonces, every shorter tag against the full one with each bit flipped; fuzz harness draws
  eight nonce/tag shapes (backends and stateless must agree). ctgrind re-measured: same 6
  in-file contexts per row (the tag-check verdict), digests updated. Scope core → parity.

- **2026-10-10** — tools: comparative benchmark `tools/bench.zig` + `tools/c_bench/foreign_bench.c` (`zig build bench-aesgcm`) against OpenSSL 3.5.5 EVP AES-GCM; card Performance filled (0.23–1.00×, fastest not measured) and a SPEC "Performance" section with the raw table.
- **2026-10-10** — AES-192: new `Aes192Gcm` (same API). Generic backend and stateless generic path over the new `aes192` module (dep added; std 0.16 has no AES-192); the x86-64 stitched kernel runs it with Nr = 12 and its own `aesenclast` Nk = 6 key expansion (checked against `aes192`). Anchors: McGrew–Viega 7–10, 17 OpenSSL long-message rows, Wycheproof's 64 AES-192 tests (37 valid, 27 forged); differential, bit-flip, inc32 and fuzz harnesses cover all three sizes. ctgrind rows 4 → 6 in-file (the tag-check verdict for the third key size).
- **2026-10-09** — tests: deterministic fuzz driver `AESGCM_FUZZ` over the existing harnesses (the harness also checks that the genuine tag is accepted and decrypts to the message).
- **2026-10-09** — Dead-stack sweep (`CONVENTIONS.md` §2.1.1). `Context.init`/`initWith`,
  `AesGcm.init`/`initWith` and the stateless `encrypt`/`decrypt` now run under a 4 KiB per-message
  burn (`src/burn.zig`). Their `key: [N]u8` by-value surface is kept (std shape) with new pointer
  twins: `initInto(out, *const key)`, `initWithInto(out, b, *const key) bool`,
  `encryptInto(..., *const key)`, `decryptInto(..., *const key)` -- no key copy and no `Context`
  in the caller's frame. Additive, no existing signature changed. `stackprobe_test.zig` probes the
  twins in ReleaseFast.

- **2026-09-29** — Fix: a Debug build for a baseline x86_64 target (`-Dtarget=x86_64-linux`,
  or any CPU model without the instruction) failed to compile — Zig 0.16's self-hosted x86_64
  backend cannot encode the run-time-dispatched AES-NI kernel for such a CPU. That build now uses
  `.generic`; LLVM builds and targets that have the instruction are unchanged. Found by the web-server consumer's
  portability check.
- **2026-09-28** — New module: AES-GCM (AES-128/256, 96-bit nonce) as a
  drop-in for `std.crypto.aead.aes_gcm` (`encrypt`/`decrypt`, `key_length`,
  `nonce_length`, `tag_length`, `error.AuthenticationFailed`) plus a stateful
  `Context` (`init`, `encrypt`, `decrypt`, `wipe`) that keeps the key schedule
  and GHASH powers across messages. x86-64 AES-NI + PCLMULQDQ stitched
  one-pass kernel chosen at run time, std's primitives elsewhere; 1.6–1.8× std
  at 16 KiB, 2.0–2.2× at 480 bytes, ~3× at 64 bytes. Anchored to the McGrew–Viega
  GCM test cases and to OpenSSL-generated long-message vectors, differentially
  to std. Requested by the web-server consumer's TLS record path.
