# aescbc — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-24** — Fix: builds for size (ReleaseSmall) left key or plaintext octets on the dead stack: std's unrolled `decryptWide` leaves up to 4.9 KiB behind and the clearings were 1 to 1.5 KiB. In ReleaseSmall the clearings are now 1.5 (`initInto`), 6 (`encrypt`/`decrypt`/`update`) and 7 KiB (ciphertext stealing), on x86_64 and arm64 alike; arm64 ReleaseFast clears 1.5 KiB in `encrypt`/`decrypt` (was 1 KiB, 1.1 times the measured depth). x86_64 ReleaseFast and ReleaseSafe are unchanged.
- **2026-12-09** — New, additive: keyed ciphertext stealing, `CtsEncryptor(Aes)`/`CtsDecryptor(Aes)` (`init`/`initInto`, `encrypt`/`decrypt(variant, iv, in, out)`, `wipe`): the key schedule is expanded once and reused across messages (one whole message + IV per call; CTS is not streamable). `encryptCts`/`decryptCts` share the same body (unchanged behaviour). New burn `cts_keyed_burn` for the body without the schedule; stack-probe rows added.
- **2026-12-08** — Dead stack on std's software AES backend: every burn is 24 KiB there (bodies measured to 20 847 B deep in ReleaseFast `-Dcpu=x86_64`, where three stack probes were red — pre-existing); AES hardware keeps the tight sizes.
- **2026-12-08** — **CONSUMER-VISIBLE (hardening only):** the AES-128/256 key schedule now comes from the sibling module `aesct` instead of std's `initEnc`/`initDec`. On Zig 0.17 std's SOFTWARE AES backend (x86-64 without AES-NI/AVX, arm64 without the crypto extension, other arches) expands the key with S-box lookups indexed by the secret key bytes (cache-timing leak); `aesct` builds the byte-identical context table-free there and calls std's init on AES hardware. Output unchanged; new dependency `aesct`.

- **2026-11-25** — **NO CONSUMER-VISIBLE CHANGE:** `encryptCts` runs its CBC head through the `encryptChain` function (`never_inline`) instead of folding the loop into the body; output byte-identical. Bench `cts_enc_1000` 1.22× -> 1.02× OpenSSL 3.5.5 (ABAB in the shield: 1360/1401 ns -> 1151/1157 ns).

- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GU). `Stream.maxUpdateLen`, `paddedLenPkcs7` and `paddedLenZero` saturate instead of wrapping for a size near `maxInt(usize)` (pad functions then answer `BufferTooSmall`); the `pad*` functions accept `out` overlapping `msg` (in-place padding panicked in `@memcpy`, UB in ReleaseFast). Tests: `src/sweep_test.zig`.


- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** the four rejecting unpadders (`unpadPkcs7`, `unpadXmlEnc`/`unpadIso10126`, `unpadAnsiX923`, `unpadIso7816`) take their single accept/reject branch through `rejectIf`, an empty-asm barrier on the folded flag. Zig 0.17 / LLVM had split `unpadIso7816`'s `if (invalid != 0)` into two jumps (one per failure reason: wrong marker, no marker) when inlined into the ctgrind harness's `main` (6 contexts / 2 in-file, was 5 / 1 on 0.16); with the barrier 5 / 1 again in that same harness shape. Results unchanged, checked against a branchy reference on structured and random last blocks (new test) and at comptime. ctgrind harness: one `noinline` instance per stripper, because 0.17 tail-merged the inlined pkcs7/x923 verdicts into one jump DWARF reports at `ctgrind_harness.zig:0` (in-file 0, an unattributed context).
- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the repo-wide codemod (all `@bitCast` sites audited; aesgcm's are x86-64-only, so LE memory order is unchanged). Examples/tools ported to Zig 0.17.0 (bench enum loop -> `field_names`/`field_values`).
- **2026-10-17** — Stack probe test silent on success (it printed every report; a lane treats stderr from a passing test as a failure). Test only.

- **2026-10-17** — **NO CONSUMER-VISIBLE CHANGE:** `Encryptor`/`Decryptor` `update` burn 512 B → 1 KiB: at CI's `-Dcpu=x86_64_v3+aes+pclmul+adx` `Decryptor(Aes256).update` reaches 719 B (stack probe).

- **2026-10-16** — Scope core → parity (grade 3 → 2). New, all additive: `Encryptor`/`Decryptor` (key schedule once, chain across `update`s, `setIv`, `initInto`, `wipe`); `StreamEncryptor`/`StreamDecryptor` (any chunk length, `Padding` none/pkcs7/ansi_x923/iso7816/zero applied in `finish`); ciphertext stealing `encryptCts`/`decryptCts` (CS1/CS2/CS3); paddings `padAnsiX923`/`unpadAnsiX923`, `padIso10126`/`unpadIso10126`, `padIso7816`/`unpadIso7816`, `padZero`/`unpadZero`/`paddedLenZero`, `paddedLen`. Decryption now runs 8 blocks per `decryptWide` (16 KiB 4.7× faster). Dead-stack burns measured: one-shot 4 KiB → 1 KiB, CTS 1.5 KiB, `initInto`/`update` 512 B. Bench `zig build bench-aescbc`: 0.19–0.83× Go crypto/cipher, ≤ 1.03× OpenSSL 3.5.5. Fuzz harnesses `aescbc-cts`, `aescbc-stream`; ctgrind targets x923, iso7816, zero.
- **2026-10-10** — AES-192: `encrypt`/`decrypt` take the new `aes192` module's `Aes192` like std's two (no code change, the API was already generic); SP800-38A F.2.3/F.2.4 KATs added and the CBC fuzz harness now draws AES-192 for a third of its inputs. `aes192` is a test-only dependency.
- **2026-10-10** — tests: deterministic fuzz driver `AESCBC_FUZZ` (testkit) over CBC (AES-128/256 round trip, the exact effect of a flipped ciphertext bit, misaligned/short-output refused) and PKCS#7 / XML-Enc unpadding against a branching reference. No change to the library code.
- **2026-10-09** — **BREAKING:** `encrypt` and `decrypt` take the key by pointer
  (`key: *const [Aes.key_bits / 8]u8`, was by value): a by-value key is a copy in the caller's frame
  that the module cannot wipe. Both now run under a 4 KiB dead-stack burn (`src/burn.zig`, per
  message, tight) and `stackprobe_test.zig` probes them in ReleaseFast. Migrated in-repo: `jwe`,
  `megolm`, `xmlenc`, the example.
- **2026-10-05** — Tests: first dated mutation run (17 mutants, all killed after one new test;
  `SPEC.md` § "Mutation run 2026-10-05"): a whole block of 0x11 (pad 17) is refused. No source
  change.


- **2026-09-07** — Fuzz: `fuzzUnpad` had never executed one of its assertions.
  It drew `valueRangeAtMost(u16, 0, 512)` *before* the bytes, and a ranged draw
  returns the range minimum when fewer than eight octets remain — so `len` was 0
  on every input and, with no corpus, the target ran `unpadPkcs7("")` /
  `unpadXmlEnc("")` and nothing else. Both refuse an empty buffer at the first
  line, so neither invariant block was ever entered; the comment claiming "length
  drawn first so every mutated byte lands inside `data`" was false when written.
  Now one `smith.slice(&buf)` draw plus an 8-seed corpus. Pinned by a corpus
  guard: 7 of 8 seeds non-empty, 3 PKCS#7 accepts, 4 XML-Enc accepts (the extra
  one is the seed that separates the two schemes — a valid length byte behind 15
  octets that are not pad), 42 unpadded octets recovered.

- **2026-08-06** — Security audit: two findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Verified: Byte-exact vs NIST SP800-38A
  Appendix F.2.1 (AES-128-CBC) and F.2.5 (AES-256-CBC), *both directions independently
  asserted*.
- **2026-07-22** — New module: raw AES-CBC (NIST SP800-38A, over `std.crypto.core.aes`)
  + PKCS#7 / XML-Enc padding helpers; zero-alloc core, padding-oracle caveat documented
  (consumers own authenticate-before-unpad).
