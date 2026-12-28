# quic-crypto — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-28** — **Performance:** the clearing of the stack behind each packet stores 32 octets at a time, not 16. As much is cleared as before, in the same place, in each optimized mode: the buffer still ends at the saved frame pointer, and `burn_test.zig` looks, on a stack of its own.
- **2026-12-27** — **Performance:** the key derivations (Initial secrets, `Keys.initInto`, `PacketKey.initNext`) hash
  with the sibling `sha2` under std's HMAC and HKDF: the same octets, AVX2 / SHA-NI block functions. A new dependency.
  `derivePacketKeys` and `advanceKeys` hash with whatever `Hkdf` the caller passes, as before. No clearing changed.
- **2026-12-25** — Fix: builds for AVX-512 (`x86_64_v4`, `znver4`) left octets of the ChaCha20 header-protection
  key below the 512-octet clearing of `HeaderKey.mask` (728 reached); they clear 1 KiB now. The number comes from
  the frames in the disassembly, not from a measurement. Other builds are unchanged.
- **2026-12-24** — Fix: ReleaseSmall (x86_64 and arm64) left header-protection key octets below the clearing of `HeaderKey.mask` (up to 1328 octets reached, 256 or 512 cleared); such builds now clear 1 KiB (AES) and 2 KiB (ChaCha20). Other builds are unchanged.
- **2026-12-23** — **Performance:** `Protection.Keyed.seal` / `open` (and so `PacketKey.seal` / `open`) clear less stack behind each
  packet: 2 KiB on x86_64 and 3 KiB on arm64 instead of 4 KiB, with AES in hardware. The old number was a margin nobody had
  measured. The deepest octets these frames leave are 1247 and 1788 (`burn.zig` has the table by target and build mode), so the
  clearing still covers them with 1.6 times that, and a new test fails when a packet comes above 1/1.4 of the burn. Unchanged: the one-shot functions, software AES, builds
  for AVX-512, other architectures, `Keyed` over another AEAD. **Fix:** an arm64 build for size clears 8 KiB: its frames reach 4484
  octets, more than the 4 KiB before.
- **2026-12-23** — **ADDITIVE:** the cipher suite as a run-time value and a keyed header-protection key.
  `Suite` (`fromTls`, `secretLength`, `tag_length`, and the AEAD limits of RFC 9001 §6.6 as `confidentialityLimit` /
  `integrityLimit`; the caller counts), `PacketKey` (`seal`, `open`, `initNext`, `wipe`: a union over
  `Protection(Aead).Keyed`), `HeaderKey` (`initAes`, `initChaCha20`, `mask`, `wipe`) and `Keys` (both keys of one traffic
  secret). Same bytes and errors as the generic functions, which are unchanged. TLS_AES_128_CCM_SHA256 is not implemented.
  **Performance:** a mask from `HeaderKey` costs 0.17 of `computeMaskAes` for AES-128, 0.18 for AES-256 and 0.62 of
  `computeMaskChaCha20`; `PacketKey` against `Keyed` 0.94-1.00. New fuzz harness `quic-suite` and ctgrind target `suite`.
- **2026-12-23** — Docs: `seal` says that packet-number uniqueness and range are the caller's.

- **2026-12-22** — **BREAKING:** `headerprot.computeMaskAes` / `computeMaskChaCha20` return `HeaderProtectionError!Mask` and `HeaderProtectionError` gains `InvalidKeyLength` and `InvalidPacketNumberLength` (returned by `apply`): add `try` at the mask call and, in an exhaustive `switch`, the two branches. A wrong key length or a `pn_len` outside 1..4 was an `unreachable` / assert (undefined behaviour in ReleaseFast: a key read past the slice, a mask read past its end); the packet is left unchanged.
- **2026-12-08** — `packet_burn` is 28 KiB on std's software AES backend (the AES-256 header-protection mask reached 25.0 KiB there, ReleaseFast `-Dcpu=x86_64`; the stack probe was red at 4 KiB); AES hardware unchanged.
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** the AES header-protection mask builds its key schedule with `aesct` (new dependency) instead of std's `initEnc`, which on std's software AES backend (x86-64 without AES-NI/AVX, arm64 without the Crypto Extensions) indexes an S-box by the secret key bytes. Same bytes; the context is wiped after use.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep: a `testkit.stackprobe` probe of the public secret entry points no probe called — `Keyed.initInto` (appended to `src/stackprobe_test.zig`). Clean. Test only.
- **2026-11-25** — New `Protection(Aead).Keyed` (`initInto`, `seal`, `open`, `wipe`): packet protection with the AEAD key schedule kept per key epoch, so an `aesgcm` `Context` is expanded once, not on every packet (keyed/stateless 0.48 at 64 B, 0.71-0.74 at 1200-1400 B; ChaCha20-Poly1305 has no per-key state, ratio 1.00). Same bytes and errors as `seal`/`open`; additive, `Protection.seal`/`open` unchanged. New `tools/bench.zig`; the ctgrind receiver opens through `Keyed`.

- **2026-11-20** — **SOURCE-BREAKING (error set):** `headerprot.HeaderProtectionError.SampleTooShort` is removed. Nothing returned it: the sample is a `[16]u8` argument of `computeMaskAes`/`computeMaskChaCha20`, and `apply`/`remove` take the computed mask and return only `PacketTooShort`. Code that names `error.SampleTooShort` (e.g. a `switch` arm) must drop it; behaviour is unchanged.

- **2026-10-19** — AES-GCM in tests, probes and docs moved from `std.crypto.aead.aes_gcm` to the zig-libs `aesgcm` module (new dep; Zig 0.17 #36256). `Protection(Aead)` is generic and unchanged; std AEAD types still work. Same bytes on the wire.
- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the repo-wide codemod (all `@bitCast` sites audited; aesgcm's are x86-64-only, so LE memory order is unchanged).
- **2026-10-10** — tests: deterministic fuzz driver `QUIC_CRYPTO_FUZZ` (`src/fuzz_test.zig`). `quic-hp-remove` (arbitrary packet / offset / mask through `headerprot.remove`, every pn_len and the refusal counted), `quic-hp-roundtrip` (AES-128 / AES-256 / ChaCha20 mask: `remove` after `apply` restores every octet; another sample or key does not), `quic-protection` (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305: a sealed packet opens; a flipped header / ciphertext / tag bit, other packet number, key, iv, truncation or random bytes is refused), `quic-initial-retry` (v1 and v2 Initial secrets and packet keys per DCID, the key-update chain, Retry Integrity Tag genuine-verified / flipped, wrong ODCID, wrong version refused). 200,000-run verdicts clean. No code change.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (targets `aes`, `chacha`, ReleaseFast). A 1-RTT traffic secret is tainted through `derivePacketKeys`, `advanceKeys`, `Protection.seal`/`open` and header protection (`computeMaskAes`/`computeMaskChaCha20`, `apply`, `remove`). 4 in-file contexts per target, none a branch on a key: `headerprot.remove` reading the packet-number length it has just unmasked (RFC 9001 §5.4.1; public to the endpoint) and the AEAD tag-verify outcome. Initial secrets and the Retry key are public by construction and not measured. No code change.
- **2026-10-09** — **BREAKING (dead-stack rule, CONVENTIONS §2.1.1):** secrets in by `*const`, secret results out
  through an `out` pointer, every entry point's body under a burn (new `src/burn.zig`).
  `deriveInitialSecrets(out: *InitialSecrets, dcid)` / `deriveInitialSecretsFor(ver, out, dcid)`;
  `derivePacketKeys(Hkdf, key_len, out: *PacketKeys, secret: *const ..)` / `derivePacketKeysFor(ver, ...)`;
  `advanceKeys(Hkdf, key_len, out: *KeyUpdate, secret: *const ..)` / `advanceKeysFor(ver, ...)` (`out.next_secret`
  may alias `secret`: ratchet in place); `Protection(A).seal/open` take the key as `*const [key_length]u8`.
  Burned: 8 KiB one-shot key derivations, 4 KiB per packet (`seal`/`open`, `computeMaskAes`,
  `computeMaskChaCha20`; their signatures are unchanged). New: `KeyUpdate` exported from `root.zig`. New probe
  `src/stackprobe_test.zig` (testkit engine) over every entry point; `check-secret-api` is at 0. Example and
  README migrated.

- **2026-10-05** — Tests: first dated mutation run (23 mutants, 22 killed, 1 equivalent; `SPEC.md`
  § "Mutation run 2026-10-05"). No defect; new boundary tests for the Retry pseudo-packet (2049
  octets) and `headerprot.apply` (`pn_offset` past the end, PN one octet past the end). No source
  change.

- **2026-09-30** — **Retry Integrity Tag (RFC 9001 §5.8) and QUIC v2 (RFC 9369).**
  New `retry.computeRetryTag` / `verifyRetryTag` (AES-128-GCM over the Retry
  Pseudo-Packet, fixed per-version key/nonce) and `Version` (`.v1`, `.v2`) with
  `deriveInitialSecretsFor`, `derivePacketKeysFor`, `advanceKeysFor` (v2 salt
  and `quicv2 *` labels), plus the v2 Retry key/nonce and the v1/v2 long-header
  packet-type codes. The existing unsuffixed functions are unchanged and mean
  v1. Anchored on RFC 9001 A.4 and RFC 9369 A.1-A.5, byte-exact, with negative
  tests. Scope raised from mvp to core: the module now covers the crypto a
  client or server needs for v1 and v2 including Retry.

- **2026-09-07** — **Test-only: `fuzzRemove` called `remove` with an EMPTY
  packet, a zero offset and an all-zero mask on every run, and so never got
  past its first line.** The harness drew `smith.bytes(&packet)` and then four
  more values: a ranged `len`, `smith.value(bool)` for the header form, a
  ranged `pn_offset`, and `smith.bytes(&mask)`. `bytes` consumes
  `@min(buf.len, in.len)` octets, so every draw after it found an exhausted
  input and returned its minimum — `len` 0, form `.short`, `pn_offset` 0, mask
  all zeroes. `remove` then returned `error.PacketTooShort` from its
  `packet.len == 0` guard. **`firstByteMask` was never evaluated and the
  §5.4.1 pn_len recovery this module exists to model had never executed
  once**, so the harness's own claim that `pn_offset` was "fuzzed too so
  short/zero-length PN windows and windows that hang off the end of `packet`
  are both hit deliberately" was false when it was written. The four arguments
  now come out of ONE `smith.slice` — a 7-octet script prefix (`form`,
  `pn_offset`, the five mask octets) followed by the packet — with a 14-seed
  corpus carrying the RFC 9001 Appendix A.2/A.3/A.5 protected headers at their
  real masks and offsets. Measured 2026-09-07: **0 of 14 seeds arrived
  non-empty and 0 calls got past the first guard before; 13 of 14 seeds, 9
  successful removals over 20 recovered PN octets, and all four on-wire
  `pn_len` values, after; the long-header branch went from 0 rounds to 6.**

- **2026-07-18** — Security audit: no findings. Byte-exact against RFC 9001 Appendix A's
  published test vectors.
- **2026-07-11** — New module: RFC 9001 (Using TLS to Secure QUIC) crypto seam.
