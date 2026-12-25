# minisign — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** `parseSecretKeyFileBody`, `computeChecksum`, `sealBytes` and `unlockBytes`,
  made `pub` for `slh` earlier in this same unreleased series, moved to `src/secret.zig`, which the module does not export
  (they need a burned frame around them).
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** the `slh` ("SL") secret paths have a dead-stack probe (`src/slh_stackprobe_test.zig`, clean) and three ctgrind rows (`slh_sign`, `slh_seal`, `slh_open`). Tests and harness only.
- **2026-12-25** — **ADDITIVE:** `checkReferenceComments` (with `ReferenceCommentError`, `reference_max_untrusted_comment_len` 1002, `reference_max_trusted_comment_len` 8172): an opt-in check that minisign will read a file carrying these comments. Parsing and writing are unchanged and still take longer ones, which minisign refuses.
- **2026-12-25** — **ADDITIVE:** `minisign.slh`: minisign 2.0 SLH-DSA-SHA2-128s ("SL") public keys, secret keys (plain and scrypt) and signatures: parse, generate, sign, verify; vectors from the 2.0.1 binary. New dependency `slhdsa`.
- **2026-12-25** — **BEHAVIOURAL:** Ed25519 verification (file, digest, trusted comment) is strict and cofactorless (`verifyStrict`, as zig-minisign); signatures with a small-order component are refused. The same functions refuse a public key whose `sig_alg` is not "Ed".
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `signDigest` (`src/stackprobe3_test.zig`). Clean. Test only.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** `burn.WipeAllocator` is replaced by the shared `wipealloc` module's `WipingAllocator` (same code; new dependency `wipealloc`); the stack-burn helpers in `burn.zig` are unchanged. The moved code has its own whole-module mutation run (8/8 killed).
- **2026-10-30** — **CONSUMER-VISIBLE:** no-panic sweep + blind review (§ GP). `openSecretKey` took the scrypt cost (`ops_limit`, `mem_limit`) from the key file uncapped — a hostile file cost hours of CPU or a huge allocation before the password was checked. New `SecretKeyLimits` (defaults: libsodium's `*_SENSITIVE`, which is what minisign writes) and `openSecretKeyLimited`; `openSecretKey` uses the defaults; over the cap → `error.OpsLimitTooLarge` (new) / `error.MemLimitTooLarge`, checked before any work. `sealSecretKey` rejects the same over-cap values (new `SealSecretKeyError`) so it never writes a key `openSecretKey` refuses, and `mem_limit < 1024` is `error.WeakParameters` (was a std assert). An unencrypted secret key whose public half does not match its seed is `error.NonCanonical` in every build mode (std checks it only with runtime safety). Tests: `src/sweep_test.zig`.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-20** — `Blake2b512`: a row-vectorized BLAKE2b-512 (four `@Vector(4, u64)` rows,
  byte-shuffle rotations; AVX2 on x86_64, std's elsewhere) for streaming `signFileDigest` /
  `verifyFileDigest` input, used by `signMessage`/`verifyMessage`'s prehash too. Byte-identical to
  std's (every length 0..1025, every split; RFC 7693 "abc"); 981 MB/s against std's 782 —
  `bench-minisign` 1.30× → 0.93–1.10× the reference CLI. Additive.
- **2026-10-20** — Constant-time harness (`src/ctgrind_harness.zig`; ctgrind sign/seal/open): no
  minisign branch on a secret; the contexts are std's (Ed25519 `rejectIdentity` on R, scrypt's ROMix
  index) plus the designed `WrongPassword` verdict. Card: grade 3 → 2 (H1, P2).
- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the repo-wide codemod (all `@bitCast` sites audited; aesgcm's are x86-64-only, so LE memory order is unchanged).
- **2026-10-18** — **Constant time:** the key/signature base64 codec moved from `std.base64.standard` to the constant-time `b64ct` module (new dep). For an unencrypted secret key (`kdf_alg` none) the base64 text is the raw Ed25519 secret key, and std's decoder/encoder index their alphabet table by each secret character/sextet. Text format, lengths and errors (`WrongLength`, `InvalidBase64`) are unchanged; public keys and signatures use the same codec.
- **2026-10-09** — `RawSecretKey.toBytes` and `RawSecretKey.fromBytes` now run under a burn (`codec_burn`); `formatKeyId` is marked a false positive of the dead-stack lint (a key id is public). No signature changed. Probe: `src/stackprobe2_test.zig`.
- **2026-10-09** — **BREAKING, HIGH: key generation, signing, sealing and opening left the secret
  key, nonce and password on the dead stack.** New ReleaseFast stack probe (`stackprobe_test.zig`),
  5 calls each, before → after (seed / scalar `a` / nonce prefix / nonce `r` / `seed ‖ pk` image
  windows, scrypt key stream, plaintext checksum, password): `KeyPair.generate` seed 20, `a` 30,
  prefix 10, key image 20; every signer (`signMessage` both algorithms, `signFile`,
  `signDigest`/`signFileDigest`, `signTrustedComment`) left `a`, the prefix and the nonce `r`
  (≈ 40-60 hits per case); `sealSecretKey` seed 20, password 5, checksum 15; `openSecretKey`
  seed 20, password 5, checksum 30 (plain key: seed 15, image 15); `parseSecretKeyFile` key image
  20; `writeSecretKeyFile` key image 20 and the base64 line 60 — all now 0. The key pair was passed
  and returned BY VALUE through every one of these. scrypt's working memory is HEAP (`xy`, `V`,
  `dk`, 83 KiB non-zero bytes left in the allocator after each seal/open at the probe's
  parameters) and went back to the caller's allocator unwiped — now 0 (a zeroing allocator wraps
  it). Probe scrypt parameters: `ops_limit 32768`, `mem_limit 1 << 16`.
  - `KeyPair.generate(out: *KeyPair, io)`, `KeyPair.toRawSecretKeyPlain(self: *const KeyPair, out:
    *RawSecretKey)`, `KeyPair.publicKey(self: *const KeyPair)` (method-call syntax on a variable is
    unchanged).
  - `sealSecretKey(allocator, out: *RawSecretKey, key_pair: *const KeyPair, password, salt,
    ops_limit, mem_limit) KdfError!void`, `openSecretKey(allocator, out: *KeyPair, raw: *const
    RawSecretKey, password) !void`: results through the out-param, zeroed on error.
  - `signMessage`, `signDigest`, `signTrustedComment`, `signFile`, `signFileDigest` take `key_pair:
    *const KeyPair`.
  - `parseSecretKeyFile(out: *ParsedSecretKey, text)` (key zeroed and comment empty on error),
    `writeSecretKeyFile(w, comment, key: *const RawSecretKey)`, `RawSecretKey.toBytes(self: *const
    RawSecretKey, out: *[158]u8)`, `RawSecretKey.fromBytes(out: *RawSecretKey, bytes: *const
    [158]u8)`. Public-key, signature and verify APIs are unchanged.
  - Secret-touching bodies run one frame down and the stack they dirtied is zeroed (`burn.zig`).
    Not covered: the `std.Io.Writer` buffer that `writeSecretKeyFile` writes into, and the
    caller's own copies. `example/` and `tools/bench.zig` migrated; no other module uses minisign.
- **2026-10-04** — Tests: mutation schemata run (43 mutants, 42 killed, 1 equivalent).
  Four new tests: malformed / overlong / out-of-range / C1-control UTF-8 refused by
  `isPrintableComment` (U+009B is the 8-bit CSI), a CRLF signature file verifies, the
  trusted-comment prefix and an ESC in the trusted comment refused at parse time, a
  right-length base64 line encoding 73 octets refused, all three secret-key algorithm
  tags and the comment prefix checked by `parseSecretKeyFile`, and the writers' `\r`
  and unprintable-comment refusals. No behaviour change.
- **2026-09-10** — A1 audit F1 (HIGH): a file-controlled `mem_limit` in `[0, 1023]`
  bytes reached `scrypt.Params.fromLimits` unguarded and panicked via `math.log2(0)`
  — before any password check, on a key file nobody had authenticated. Confirmed
  directly against `std.crypto.pwhash.scrypt.Params.fromLimits(32768, 0)`: `thread
  ... panic: reached unreachable code` from `math.zig:1287: assert(x != 0)`.
  `openSecretKey` now rejects `mem_limit < 1024` (`scrypt_r * 128`, the same floor
  `fromLimits`'s own arithmetic implies) with a new typed `error.MemLimitTooSmall`,
  before ever calling `fromLimits`. This also resolves F2: the existing
  `MemLimitTooLarge` guard's doc comment ("silently downgraded memory-hardness")
  described exactly this failure mode but guarded the wrong end of the range (only
  reachable on hosts where `usize` is narrower than 64 bits, which this module does
  not target). `openSecretKey`'s return type is now the explicit
  `(OpenSecretKeyError || std.crypto.pwhash.KdfError || ...)!KeyPair` instead of an
  inferred `!KeyPair` (F4), and a new fuzz harness drives arbitrary bytes through
  `parseSecretKeyFile`/`openSecretKey` together, with `mem_limit` specifically
  biased toward this boundary (F3) — the two previous fuzz targets never touched
  this path, which is how F1 survived three prior audits and a 171k-run clean fuzz
  sweep. A regression test also pins that two `KeyPair.generate` calls produce
  different seeds (F5) — the suite previously could not tell a fresh key from
  `entropy.fill` hardcoded to a constant. P1 applies throughout (0 consumers in
  `zig-libs`).

- **2026-09-07** — Both fuzz targets ran one fixed input for their whole existence.
  `fuzzParseSignatureFile` built its `.minisig` from `smith.bytes` + ranged lengths and
  `smith.value(bool)` knobs; a ranged `Smith` draw returns the range MINIMUM when fewer than
  eight octets remain and `bool` is a 1-bit range, so the file was always the same: an empty
  untrusted comment, an empty signature line, an empty trusted comment, an empty
  global-signature line, no final newline. It died at the first length check, and the
  algorithm-tag, base64 and printable-comment checks the harness's own comment names were
  never reached. `fuzzIsPrintableComment` was handed a zero-length buffer every time — a
  hand-rolled UTF-8 validator whose entire risk is an off-by-one at the END of the buffer,
  given no end to walk to. Both now open with one `smith.slice` call; the signature target
  runs the drawn bytes verbatim as a `.minisig` AND as a script for the skeleton generator,
  whose knobs moved to a `testkit.fuzz.Cursor`. ⚠ The corpus uses the reference
  **signature** fixtures only — `kat_vectors.zig` also holds fixture secret keys, and a fuzz
  corpus is not the place to widen their blast radius. Measured: **signature files 1 distinct
  file, 0 real files parsed and 1 distinct generated skeleton → 10 files, 3 parsed, 9
  skeletons; comments 13 empty buffers → 12 of 13 seeds non-empty, 6 accepted, 7 rejected,
  138 octets walked.**

- **2026-08-22** — Streaming API + a real `-G`/`-S`/`-V`/`-R`/`-C` CLI example, replacing the
  illustrative buffer-only demo. **New public API**: `signDigest`/`verifyDigest`/
  `signFileDigest`/`verifyFileDigest` sign/verify a **precomputed** BLAKE2b-512 digest
  instead of a resident message buffer — the missing piece for streaming a multi-gigabyte
  file through `Blake2b512.update` in fixed-size chunks (the default prehashed `"ED"`
  algorithm only; legacy `"Ed"` signs raw file bytes and cannot stream by construction).
  Byte-exact against a real `minisign`-produced fixture (`kat_test.zig`'s new "streaming
  (digest-based) path" test), not just self-consistent with `signMessage`. Not breaking:
  purely additive, no existing signature changes.

  The module itself still does no filesystem I/O (SPEC.md "Out of scope" — confirmed
  correct by writing the CLI: nothing else was missing from the public API). `example/main.zig`
  is now `minisign-demo`, built entirely on the published module: real key/signature files,
  the `~/.minisign/minisign.key` / `./minisign.pub` / `<file>.minisig` default path
  convention, and a streaming `-S`/`-V` that reads the target file in 64 KiB chunks rather
  than holding it resident. `-R`/`-C`/`-H`/`-o`/`-Q` needed no module changes (swept and
  confirmed free, as the campaign predicted).

  **Found by running the example, not by any test**: `streamFileToStdout` (`-V -o`) crashed
  with `EBADF` when stdout was a real tty — `std.Io.Reader.streamRemaining` opportunistically
  takes a `sendfile(2)`-backed fast path for a file-backed source that this host's kernel
  refused against a tty fd, in both `.positional` and `.streaming` `File.Writer` mode (it
  worked once stdout was redirected to a regular file, which is why a batch/CI-only check
  would have missed it). Fixed by using a manual `readSliceShort`/`writeAll` chunk loop
  instead, which never invokes that path. Also found: every CLI status/success message used
  `std.debug.print`, which always targets stderr, silently breaking `-Q`/piping — the real
  `minisign` binary sends its usage banner and success/verify output to **stdout** and
  reserves stderr for actual errors (confirmed by running it and diffing the streams); the
  CLI now matches via a small `printOut` helper.

  **Interoperability, both directions, real `minisign` 0.12 binary**: `minisign-demo -G -W
  -S` output accepted by `minisign -V` for a small text file AND a 200 KB file (multiple
  streaming chunks, confirming genuine chunked hashing rather than one `update()` call);
  `minisign -G -W -S` output accepted by `minisign-demo -V`, same two files. Repeated for
  legacy (`-l`) mode both directions. `-R`'s recreated public key byte-identical to the
  original `-G` output; a password added via `-C` re-verified with real `minisign -V`;
  tamper and wrong-key cases correctly rejected by `minisign-demo -V`. Verified: `zig build
  test-minisign --summary all` (32/32) and `zig build test-minisign -Doptimize=ReleaseFast
  --summary all` (32/32) green, `zig build example-minisign` green.

- **2026-08-18** — Portability fix (`check-portable`) AND a real hardening fix, not just a
  type change: `openSecretKey` passed `raw.mem_limit` (a `u64` straight off the wire —
  `mem_limit_le(8)`) directly to `scrypt.Params.fromLimits(ops_limit: u64, mem_limit:
  usize)`, which fails to compile on a 32-bit target. Unlike the pure narrowing fixes
  elsewhere this pass, `mem_limit` is genuinely attacker/file-controlled and genuinely can
  exceed a 32-bit `usize` — silently truncating it would silently downgrade scrypt's
  memory-hardness parameter instead of failing, a security-relevant wrong answer, not a
  crash. Added `OpenSecretKeyError.MemLimitTooLarge` and `std.math.cast(usize,
  raw.mem_limit) orelse return error.MemLimitTooLarge` ahead of the `fromLimits` call —
  an error return, not a cast, per CONVENTIONS' guidance for values that can genuinely
  overflow at runtime. New test pins the `std.math.cast` mechanism directly (using `u32`
  as a width-independent stand-in for "a usize this doesn't fit," since this dev host's
  native `usize` is 64-bit and no real `u64` value overflows it here) — deliberately NOT
  driven through a full `openSecretKey` call, because a genuinely-oversized `mem_limit`
  would ask `scrypt.kdf` to allocate memory proportional to that limit, which is exactly
  the DoS this guard exists to prevent. `zig build portable-minisign` (wasm32, real
  32-bit `usize`) is what proves the guarded code path itself compiles and type-checks
  for a target where it can actually fire; behaviourally verified only for the
  cast-mechanism unit test and the unchanged-common-case regression, not for the overflow
  branch end-to-end. Verified: `zig build portable-minisign` green, `zig build
  test-minisign --summary all` (30/30) green.
- **2026-08-14** — Licensing record. Not breaking and not behavioural — no code
  changed, only what the module says about one function. `isPrintableComment`
  is a port of `is_printable` from jedisct1/minisign — its own doc comment has
  said so all along ("Faithful port of minisign.c's `is_printable`") while the
  module was recorded as clean-room from format facts. So the module was found
  to carry extracted upstream material and now attributes it: a new
  `modules/minisign/NOTICE` reproduces minisign's ISC terms in full and is
  listed in root NOTICE §1. The condition on a consumer is ISC's only one, keep
  the notice with the code. The `src/root.zig` module-level doc comment that
  had reclassified the same function as "a genuine design reference" — the one
  category that carries no condition — and the README's `Provenance:` line were
  corrected to match. The merger-doctrine argument the module used to
  rest on (a thirty-line control-character predicate has few other reasonable
  expressions) is not disowned; it is recorded in the NOTICE as the argument
  not taken, because a file arguing no-attribution beside code that calls
  itself a port is a contradiction a reader has to resolve.

- **2026-08-13** — `KeyPair.generate`'s Ed25519 seed now comes from `entropy.fill`
  (`std.Io.randomSecure`) instead of `io.random`. **Not breaking:** the
  signature is unchanged and so is the on-disk format. New dep:
  `entropy`.

  This is the long-term signing key for every release the key will ever
  sign, and `generate` returns a `KeyPair` with no error channel, so a
  silent degrade to `std.Io.random`'s fallback seed (a zeroed buffer plus
  an ASLR pointer, the pid and a clock — `std/Io.zig:2462`) would be
  invisible and permanent. The `key_number` draw immediately above it
  deliberately stays on `io.random`: it is published in the clear in every
  `.pub` and `.sig` file, so it is an identifier, not a secret.

- **2026-08-06** — Security audit: three findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Verified: live against
  the real `minisign` 0.12 binary (`minisign -V`).
- **2026-07-28** — New module: sign/verify in the minisign file format over Ed25519, both
  legacy (`Ed`) and prehashed-BLAKE2b (`ED`), including scrypt-encrypted
  secret keys and the trusted-comment global signature. Byte-exact
  against artifacts produced by the reference `minisign` binary.
