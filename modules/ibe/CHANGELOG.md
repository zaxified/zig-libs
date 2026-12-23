# ibe — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING, SECURITY (readable ciphertext):** Whoever could hand the sender the point at infinity as the
  master public key made the message readable by anyone. Affected: tags 2026-08-15 to 2026-12-19. `encrypt` under a master public key at infinity is `error.InvalidPublicKey`, a new
  member of `EncryptError`; anyone could read such a message. `setup` never makes that key, but
  `g2.fromBytesCompressed` decodes it as a valid point. `sigma` is left untouched.
- **2026-12-22** — **BREAKING, no-panic sweep:** `encrypt` takes `sigma: *[32]u8`, zeroes it and returns `EncryptError!Ciphertext`; an all-zero sigma, which is what a used one is, is `error.UsedRandomness`. Two messages under one sigma gave away their XOR (`W = M XOR H4(sigma)`). Callers: pass a `var`, add `try`, draw a new sigma per message. Ciphertexts are unchanged.
- **2026-11-24** — **BEHAVIOURAL, not breaking:** `setup` and `extract` zero 40 KiB of stack after their body (were 16 KiB): bls12_381's fixed-window G2 multiply (2026-11-24) deepened `setup` to 26.8 KiB, and the ReleaseFast dead-stack probe's residue rule found secret-dependent bytes below the old burn. Same results.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-20** — `encrypt`'s `Gid^r` is `bls12_381`'s new `Fp12.pow` (the same construction, moved upstream); the private `fp12Pow`/`fp12CtSelect` copy, its tests and the test hook `testing_fp12Pow` are gone (callers of the hook use `gid.pow(&r)`). Same ciphertexts.

- **2026-10-10** — tests: deterministic fuzz driver `IBE_FUZZ` (`ibe-ciphertext`) with oracles: the pristine ciphertext decrypts to its message and is refused under another identity's key; any damaged one (0-3 octets of the real ciphertext, or wild bytes) is refused at the decoder or the FO check. No change in `src/` outside tests.
- **2026-10-09** — **BREAKING, HIGH: every BF-IBE entry point left its secrets on the dead stack.**
  New ReleaseFast stack probe (`stackprobe_test.zig`), 5 calls each, before → after: `setup` msk
  30–40; `extract` msk 20 and the identity key `d_id` 75; `encrypt` the message 20, sigma 30, the
  FO scalar r 20, the pairing value Gid^r 720 and both masks (V ⊕ sigma, W ⊕ M) 10 each;
  `decrypt` d_id 30, the message 10, r 10, Gid^r 415 — all now 0 (Gid^r alone unmasks sigma and
  with it the plaintext). Secrets in by pointer, out through an out-param, bodies one frame down
  and burned (`burn.zig`):
  - `setup(out: *KeyPair, io)`; `extract(out: *g1.Affine, msk: *const Fr, id)`;
    `encrypt(mpk, id, message: *const [32]u8, sigma: *const [32]u8)`;
    `decrypt(out: *[32]u8, d_id: *const g1.Affine, ct) DecryptError!void` (`out` zeroed on
    error); `ciphersuite.randomSigma(out, io)`. Same shapes on `Scheme(cs)` for other suites.
- **2026-10-03** — `Ciphertext.fromBytes` refuses a `U` outside `G2` (`bls12_381`'s
  checked decoder, `error.NotInSubgroup`): the secret `d_id` is never paired with a torsion point.

- **2026-09-09** — Records that the drand upstreams behind section 5's constants are dual
  Apache-2.0/MIT and that this repository elects MIT, pointing at `modules/tlock/NOTICE` as
  the authoritative record. Nothing changed about the constants; a reader of this file no
  longer has to go elsewhere to find out whether a choice was ever made.

- **2026-09-07** — Fuzz reach: `fuzzDecrypt` never corrupted a ciphertext. Its flip loop
  opened `smith.valueRangeAtMost(u8, 0, 6)` as the harness's FIRST draw; a `Smith` ranged
  draw reads eight octets as a little-endian `u64` and returns the range MINIMUM when
  fewer remain, and the target had no corpus, so outside `--fuzz` the one input it ever
  ran was empty and the flip count was **zero every time**. Every ordinary `zig build
  test` decrypted the pristine ciphertext successfully: not one corrupted octet reached
  the compressed-`U` decode boundary or the Fujisaki-Okamoto consistency check the
  harness's own comment says it is biased toward. Measured 2026-09-07: 1 round, 0 octets
  corrupted, 0 refusals of any kind. The flip loop is gone: a ciphertext is 160 octets off
  the wire, so it is drawn with one `smith.slice`, and the corpus is built at run time
  from this module's own `encrypt` — the pristine ciphertext, `U`'s compression flag
  cleared, its infinity flag set over a non-zero body, one octet of `U`'s x flipped, one
  octet of `V` flipped, the last octet of `W` flipped, 160 zeroes, and the empty input.
  A corpus guard builds from the SAME place the harness does and pins 7 non-empty, 4
  refused by the `U` decode, 4 parsed and 1 decrypted.

- **2026-08-14** — Test-only: `kat_test.zig` gained a `testing.fuzz` harness on
  `Ciphertext.fromBytes`/`decrypt` (corrupted ciphertext bytes against a fixed
  self-issued PKG keypair) — `zig build check-fuzz` no longer names this
  module. No panic/OOB found; **neither breaking nor behavioural**.
- **2026-08-13** — Test-only: `kat_test.zig` gained "entropy seam: randomSigma
  really draws, and two encryptions of one message differ". **Neither
  BREAKING nor BEHAVIOURAL** — no production code changed; this adds the
  coverage that was missing for the draw the entry below made fail-closed.
  Until now nothing in the suite looked at a drawn `sigma`: hardcoding
  `randomSigma`'s buffer to a constant left all 42 tests green (the
  master-key draw one layer down, in `bls12_381`, was already caught). The
  new test asserts two draws differ AND that two encryptions of one message
  under one identity differ in `U`/`V`/`W` and still decrypt — verified by
  planting `@memset(&buf, 0x5a)` after the draw: 42/43, exactly this test
  red. Its stated limit: it catches a constant and an ignored `io`, not a
  weak-but-varying PRNG; which vtable slot the bytes come from is pinned in
  `entropy`'s own suite.
- **2026-08-12** — `ciphersuite.randomSigma` draws through the new `entropy` module
  (`entropy.fill`, i.e. `std.Io.randomSecure`) instead of `io.random`. Not
  breaking: `fill` returns `void`, so the signature is unchanged and still
  returns a plain `[block_bytes]u8`. `std.Io.random` is a CSPRNG whose
  contract permits a silent fallback to a weaker seed (`std/Io.zig:2462`)
  and the default `Io.Threaded` takes it, seeding from pid + wall clock +
  an ASLR pointer. `sigma` is the FullIdent transform's only secret input,
  so IND-CCA rests entirely on its unpredictability; it now fails closed.
- **2026-08-12** — `Scheme.setup`'s master secret key is covered by the same change one
  layer down — it comes from `bls12_381`'s `Fr.random`, which moved to
  `entropy.fill` in the same sweep. See that module's changelog.
- **2026-07-18** — Security audit: four findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against a
  genuine `drand`-produced ciphertext, via the shared `tlock` parameterisation.
