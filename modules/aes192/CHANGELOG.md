# aes192 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-24** — Fix: in ReleaseSmall on AES hardware the key expansion left round-key octets below its 512 B clearing (up to 956 B on arm64); a build for size now clears 1.5 KiB. Other builds are unchanged.
- **2026-12-08** — Software key expansion now constant time: `subWord` and the decryption schedule's
  InvMixColumns take `aesct.subWord` / `aesct.invMixColumn` when the target has no AES hardware (they went through
  std's soft round primitives, i.e. secret-indexed `sbox_lookup`/`table_lookup`; ctgrind `CTGRIND_CPU=x86_64`
  enc 128 → 0, dec 304 → 0, bitsliced 128 → 0 in-file). The bitsliced core moved to `aesct` (new dependency).
  Software-backend `schedule_burn` 8 → 12 KiB: the by-value `Aes192EncryptCtx.init` left 3234 B of schedule
  below the old burn on `-Doptimize=ReleaseFast -Dcpu=x86_64` (pre-existing, found by the stack probe).
- **2026-12-08** — **NO CONSUMER-VISIBLE CHANGE:** bench tooling: `bench-aes192 -- --vs=go` measures against Go's standard library (`tools/go_bench`, `crypto/aes` + `crypto/cipher`, no module downloads). Ours is 0.22–0.24× Go's on key setup, 0.27× on ECB, 0.79–0.82× on CTR/CBC (SPEC § Performance). Tool only.
- **2026-12-05** — **NO CONSUMER-VISIBLE CHANGE:** performance: on x86-64 AES-NI the key expansion (`init`, `initInto`, both directions) keeps the schedule in vector registers (`aesenclast` for SubWord, prefix XOR by lane shuffles, the key loaded as one vector instead of per-byte assembly) instead of `u32` words written to bytes and reloaded. Same round keys, no secret-dependent branch or index. `key_enc` 79 → 30 ns and `key_dec` 78 → 31 ns (2.88× / 2.32× → 1.03× / 0.87× AWS-LC 5.5.0). The burn policy is unchanged. Other backends keep the word-wise expansion.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `Aes192EncryptCtx` / `Aes192DecryptCtx` `init` and `initInto` (appended to `src/stackprobe_test.zig`). Clean. Test only.
- **2026-11-24** — **New:** `ctrXor(Ctx, ctx, dst, src, counter: *[16]u8)` — the `ctr` stream (two-`u64` counter, vector byte swap; #36256) over any AES encryption context of std's shape, `std.crypto.core.aes.AesEncryptCtx(Aes128)`/`(Aes256)` included, in place allowed, advancing `counter` by the blocks consumed. `Aes192EncryptCtx.ctr` is now `ctrXor` over a copy of `iv` (same output). 0.35–0.46× of std's `modes.ctr` time over the same context at 16 KiB. Tests: SP 800-38A F.5.1/F.5.5 and random-length differentials against std for all three key sizes.
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** the bitsliced core's partial batch (`bitslicedBlocks`) zeroes its padding lanes instead of leaving them `undefined`. The core mixes lanes, so memcheck reported the undefined padding in the real blocks: the untainted ctgrind control `enc` read 2 contexts on `-mcpu=x86_64` (a broken control). It now reads 0. Values are unchanged, and a full batch zeroes nothing (`blocks` is comptime). The portable key-expansion contexts (`enc` 128, `dec` 304, `bitsliced` 128: std's masked S-box via `subWord`, SPEC *Constant-time contract*) are pinned as `cpu=x86_64` rows. ctgrind source digests re-pinned.
- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GU). `Aes192EncryptCtx.ctr` with `dst` shorter than `src` is a checked `@panic("aes192: ctr dst shorter than src")` in every mode (was an assert = out-of-bounds write in ReleaseFast). Tests: `src/sweep_test.zig`.
- **2026-10-20** — **New:** `Aes192EncryptCtx.ctr(dst, src, iv)` — CTR with the whole block as a 128-bit big-endian counter, byte for byte `std.crypto.core.modes.ctr(…, .big)`. On Zig 0.17 std's `ctr` writes each counter with a byte-by-byte `mem.writeInt(u128)` (#36256): 2.32× OpenSSL EVP AES-192-CTR at 16 KiB; this one is 0.96×. Tests: SP 800-38A F.5.5/F.5.6 through it, every length over two wide batches and the half-carry / full-wrap counters against std, a `ctr_mode`/`ctr_carry` fuzz check; ctgrind `enc` covers it.

- **2026-10-20** — **Security fix:** without AES hardware (x86-64 without AES-NI or AVX,
  arm64 without the Crypto Extensions, other architectures) the rounds now run on std 0.17's
  bitsliced constant-time core (`src/bitsliced.zig`, a copy — std keeps it private) whenever
  `side_channels_mitigations != .none`, as std's own `Aes128`/`Aes256` do; until now they were
  std's cache-line-masked table lookups (audit 2026-10-19, O5-1). Same API and outputs; on that
  backend a context also carries the 13 packed round keys (`packed_keys`, 3.3 KiB on 64-bit,
  cleared by `wipe`), the init burn is 8 KiB, and a one-block call costs a 16-block batch, as in
  std. Hardware backends unchanged (identical ctgrind output digests). Evidence: suite, stack
  probe and 200 000-run model fuzz on `-Dcpu=x86_64`; new ctgrind row `bitsliced` 0 in-file;
  consumers aesgcm/aeskw/aescbc green on `-Dcpu=x86_64`. New `NOTICE` (Zig's MIT terms).

- **2026-10-19** — **Fix:** Docs (security claim): the *Constant-time contract* said the
  software backend has "exactly std's `Aes128`/`Aes256` posture, no worse" and that neither std
  nor this module has a bitsliced AES; the 2026-10-18 entry below said this was re-checked on
  0.17.0. It is false on Zig 0.17: std's soft `Aes128`/`Aes256` contexts are bitsliced when
  `side_channels_mitigations != .none`, this module's rounds still use the masked table
  lookups, so on targets without hardware AES (0.17 also requires AVX on x86-64) AES-192 is
  weaker than std's siblings. SPEC/README corrected (affected targets listed); the bitsliced
  backend is a *Backlog / deferred* entry. No code change.


- **2026-10-11** — Performance P3 → P2 (grade 3 → 2): comparative bench `tools/bench.zig`
  (`zig build bench-aes192`) against OpenSSL 3.5.5 EVP AES-192 — ECB both ways, CBC, CTR at
  0.97–1.01×, key setup 0.74–0.81×. Key setup was 1.65–1.81× before: the key-schedule burn is
  now 512 bytes instead of 4 KiB (the body dirties ≤ 256 B; stack probe green), and the
  expansion runs on little-endian `u32` words instead of `[4]u8` (same FIPS-197 §5.2 schedule;
  all vectors, model fuzz and ctgrind unchanged). Audit A1 → A2: the mutation run was over the
  previous text.

- **2026-10-10** — Audit (review + mutation schemata), no code change. Review: key expansion
  (Nk = 6 RotWord/SubWord/Rcon schedule, rcon index 0..7), the equivalent-inverse schedule and the
  round sequences match FIPS-197; clean. LOW, kept: `Aes192DecryptCtx.initFromEnc` takes and returns
  the schedule by value with no burn — std's `AesDecryptCtx.initFromEnc` shape; `initInto` is the
  dead-stack-clean way to a decryption context. Mutation 21/22: the survivor (`subWord` reading
  column 1 instead of 0) is equivalent — all four columns hold the same word and ShiftRows is the
  identity on such a state. Card: audit A4 → A1 (`src 510d8447160244b9`), grade 4 → 3.

- **2026-10-10** — Scope survey (OpenSSL reference, Go `crypto/aes`, RustCrypto `aes`, Zig std):
  `parity`; `## Compared with` table added; grade 4 (no longer provisional). Docs only.
- **2026-10-10** — New module: the AES-192 block cipher std 0.16 lacks, shaped like std's
  `Aes128`/`Aes256` (`Aes192`, `Aes192EncryptCtx`, `Aes192DecryptCtx`, `*Into` twins, `wipe`).
  Own FIPS-197 §5.2 key expansion (SubWord through std's `Block.encryptLast`), std's round
  primitive on every backend. Anchored on FIPS-197 C.2/A.2, all 720 CAVP AESAVS AES-192 ECB
  vectors and SP 800-38A; textbook-model fuzz harness (`AES192_FUZZ`); ctgrind `enc`/`dec`
  (0 in-file on AES-NI); dead-stack burn on the key-schedule entry points with a stack probe.
  Not yet wired into any mode module.
