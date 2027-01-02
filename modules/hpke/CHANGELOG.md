# hpke — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-02** — Fix: on a target without vector registers (measured on MIPS32 under qemu) `Context.seal` with
  AES-GCM and `encap` of DHKEM(P-521) reached below the stack clearing, and AES round keys stayed there; such a
  build now clears 14 and 48 KiB. Other builds are unchanged. The post-quantum KEMs are also much smaller there, see
  `mlkem` and `chachapoly`.
- **2026-12-24** — Fix: arm64 ReleaseSmall left AES-128-GCM key octets below the 2 KiB clearing of `Context.seal`/`open` (3.2 KiB measured), also through `agile`\'s `sealBase`/`openBase`; that build now clears 5 KiB. Other builds are unchanged.
- **2026-12-09** — **Added:** `validatePublicKey(&pk)` on the post-quantum KEMs (`MlKem512Kem`/`768`/`1024`, `MlKem768P256Kem`, `MlKem1024P384Kem`, `MlKem768X25519Kem`): the admission check `dhkem`'s NIST KEMs already had, refusing exactly the keys `encap` would (non-canonical ML-KEM half, off-curve or non-SEC1 curve half, low-order X25519 half) as `DeserializeError`.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep: a `testkit.stackprobe` probe of the public secret entry points no probe called — the deterministic psk/auth/auth-psk senders, `setupPskR` / `setupAuthR` / `setupAuthPskR` and `openPsk` / `openAuth` / `openAuthPsk` (appended to `src/stackprobe3_test.zig`). Clean. Test only.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — New `hpke.agile`: runtime-agile suite selection, as Go 1.26 `crypto/hpke` (`NewKEM`/`NewKDF`/`NewAEAD` by id). `agile.Suite.init(kem_id, kdf_id, aead_id)`, `PublicKey`/`KeyPair` over all 11 KEMs (`generateKeyPair`, `deriveKeyPair`, `keyPairFromSecret`, `publicKeyFromBytes`, `KeyPair.publicKey`/`secretBytes`), `setupS`/`setupSDeterministic`/`setupR` in all four modes (auth: DHKEMs only), `Context.seal`/`open`/`exportSecret`, single-shot `sealBase`/`openBase` over `enc ‖ ct`; `agile.Agile(.{ .kems, .kdfs, .aeads })` restricts the set so a program links only the suites it accepts (ReleaseSmall: full set 1.18 MB, one suite 278 KB vs 275 KB for the comptime API). Driven over all 37 Go vectors. Additive; the comptime API is unchanged and nothing of `agile` is compiled unless referenced.
- **2026-11-21** — ctgrind harness: `kemDecap` declassifies the error code `decap` returns, so the `try` on the X448 all-zero verdict is not an unattributable harness-frame context (full CI ctgrind lanes were red on it). Harness only; no library change.
- **2026-11-21** — New `X448Kem` (`KemId.dhkem_x448_hkdf_sha512`, 0x0021): DHKEM(X448, HKDF-SHA512) over the sibling `ed448` module's `x448` (new dep), all four modes' KEM half, `keyPairFromSecret`. A low-order peer key is `error.DhFailed`, a non-canonical one `error.DeserializeError`. Anchored to Go 1.26's X448 vector (now run, not skipped). Adding the `KemId` value is source-breaking for an exhaustive `switch` over `KemId` (it is non-exhaustive, `_`, so only a switch without `else`/`_` prong is affected).

- **2026-11-21** — `schedule.suiteIdOf(Kem, Aead, Nh)` and `schedule.aeadIdOf(Aead)` are now `pub`: the RFC 9180 §7.2.1 `suite_id` a `Context.exportSecret` caller must pass, from the same types the context was built with. Additive.

- **2026-11-17** — New: `P256Kem`/`P384Kem`/`P521Kem.validatePublicKey(&pk)`, an admission check that refuses (`error.DeserializeError`) exactly the public keys `encap` would refuse (SEC1 uncompressed, canonical, on the curve), so a protocol (MLS KeyPackage `init_key` / leaf `encryption_key`) can refuse an invalid point when it receives it. Same accept set as Go `crypto/ecdh` `NewPublicKey`.

- **2026-11-17** — New `keyPairFromSecret(out: *KeyPair, sk: *const [Nsk]u8) KeyPairFromSecretError!void` on all four DHKEMs (X25519, P-256, P-384, P-521): RFC 9180 §7.1.2 `DeserializePrivateKey` plus the public key, under `kem_burn`. The NIST curves refuse `sk` outside `[1, n-1]` with `error.DeserializeError`; X25519 accepts any 32 bytes (RFC 7748 clamping). Anchored on every RFC 9180 Appendix A private key, the Go vectors' `skRm` (including P-384) and `deriveKeyPair`'s own output (`src/keypair_from_secret_test.zig`). Additive; nothing else changes.
- **2026-11-01** — **Performance:** the ML-KEM KEMs, X-Wing and the MLKEM768-P256 / MLKEM1024-P384 hybrids run on the `mlkem` module (new dep) instead of `std.crypto.kem.ml_kem`; outputs byte-identical (Go `crypto/hpke` vectors and the live oracle unchanged), public API and error sets unchanged.
- **2026-11-01** — **Performance:** DHKEM(X25519) and X-Wing's X25519 run on the `ct25519` module (new dep) instead of std's ladder: X25519 keygen 2.93× → 1.34× AWS-LC, setupS 2.15× → 1.29×, setupR 1.76× → 1.27×. Same bytes (RFC 9180 A.1, Go oracle); `X25519Kem.KeyPair` is still `std.crypto.dh.X25519.KeyPair`. `bench-hpke -- --vs=awslc` measures AWS-LC's `EVP_HPKE`.
- **2026-11-01** — **Performance:** DHKEM(P-521) key generation (and so every P-521 setup's ephemeral key) on `p521`'s constant-time fixed-base comb instead of the generic ladder: keygen 1.65× → 0.65× OpenSSL 3.5.5, setupS 1.03–1.10× → 0.76×. Same keys (RFC 9180 A.6 byte-exact). `bench-hpke` gained an OpenSSL `OSSL_HPKE` column (the fastest in the field).
- **2026-11-01** — **Tests:** live differential oracle against Go 1.26 `crypto/hpke` (`zig build interop-hpke`, `tools/interop.zig` + `tools/go_oracle/`): all 45 KEM×KDF suites Go offers, both directions, exports, flipped enc/ciphertext/aad and truncated ciphertexts judged by both sides; its frozen transcript is replayed in `test-hpke` (`src/go_oracle_test.zig`). No library change.
- **2026-10-31** — **New (draft-ietf-hpke-pq):** ML-KEM-512/768/1024, MLKEM768-P256, MLKEM1024-P384 and MLKEM768-X25519 (X-Wing) KEMs (`pq.zig`, base and psk modes); SHAKE128/256 and TurboSHAKE128/256 one-stage KDFs (`hpke.kdf`); the export-only AEAD (`hpke.ExportOnly`). Every entry point's `Nh` parameter is now `anytype` and takes a `hpke.kdf` type or, as before, 32/48/64 (source-compatible). Anchored to all Go 1.26 `crypto/hpke` test vectors except X448 (`kat_go_test.zig`, BSD-3 data, NOTICE). **Performance:** `Context` keeps the expanded AES-GCM key and burns 2 KiB per message instead of 8 KiB (64-byte seal was 1.7–1.9× Go); P-384 on the `p384` module (new dep; keygen was 2.7× Go). `Context` gained `aead_state`/`aead_ready` fields (a `Context` built from its public fields still works).
- **2026-10-31** — **Fixes (no-panic sweep § GZ):** an export or `labeledExpand` length past 255·Nh returns `error.LabelTooLong` (std's HKDF assert fired; in ReleaseFast the counter wrapped and the export repeated key material). Every setup / KEM function that documents "`out` zeroed on error" now zeroes it on every error path (PSK checks and KEM errors returned early and left it untouched). `suite.i2osp` / `suite.os2ip` out-of-range arguments are documented checked panics (were asserts). SPEC: stack requirement of the 32 KiB burn. No API change.
- **2026-10-19** — AES-GCM moved from `std.crypto.aead.aes_gcm` to the zig-libs `aesgcm` module (new dep; Zig 0.17 #36256 made std 2.6x slower). Same bytes on the wire; `aeadIdOf` accepts both the `aesgcm` and the std types. KATs now run on `aesgcm`.
- **2026-10-18** — Ported to Zig 0.17.0. std `X25519.KeyPair.generateDeterministic` is infallible in 0.17, so `catch unreachable` dropped in `dhkem.zig`.
- **2026-10-10** — New: DHKEM(P-521, HKDF-SHA512), kem_id 0x0012 (`P521Kem`: Encap/Decap/AuthEncap/AuthDecap, DeriveKeyPair with RFC 9180 §7.1.3's 0x01 bitmask), on the new `p521` module (new dep). Anchored byte-exact to RFC 9180 A.6.1–A.6.4 (all four modes, every field; `src/kat_rfc9180_a6.zig` from `tools/gen_rfc9180_a6.py`). ctgrind targets `p521_decap`/`p521_authdecap` added.
- **2026-10-10** — Changed: PSKs of 32..Nh-1 bytes are now accepted for SHA-384/512 suites (the RFC's own floor; the old Nh floor refused RFC 9180 A.6 vectors). 31 bytes is still `PskTooShort` at every Nh (test in `schedule.zig`).
- **2026-10-09** — tests: deterministic fuzz driver `HPKE_FUZZ` over the existing harnesses (P-256 and P-384 `decap`/`authDecap` (genuine `enc` agrees with the sender, a damaged one diverges), plus single-shot seal/open over X25519, P-256 and P-384 in base and auth mode (genuine opens, damaged ciphertext, `enc`, aad, info and keys refused)).
- **2026-10-09** — `suite.labeledExtract` and `suite.labeledExpand` (public building blocks) now run under their own burn (`kdf_burn`, 4 KiB; nested in the KEM / key-schedule burns they only add zeroing). No signature changed. Probe: `src/stackprobe2_test.zig`.
- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** a new ReleaseFast stack probe (`src/stackprobe_test.zig`, the 2026-10-08 engine that also sees the caller's frame) found every secret of the module left in dead frames after every call. Per 5 calls, before: `deriveKeyPair` — `sk` 35 / 20 / 60 (X25519 / P-256 / P-384), `dkp_prk` 10–15; `encapDeterministic`/`decap` — the private key 5–45, the DH output 15–20 (P-256/P-384 also its `y` and both field-element images), `eae_prk` 15–20, the shared secret 10–30; `authEncap`/`authDecap` — both keys, `dh` and `dh2`, the shared secret; `setupBaseR` — `dh`, `eae_prk`, the shared secret, `secret` 20, the AEAD key 15, `exporter_secret` 30; `Context.seal` — the key and 60 AES round-key windows; `exportSecret` — `exporter_secret`; `sealBase`/`openBase` — the ephemeral key, shared secret, AEAD key, exporter secret. P-384 dirtied 12.6 KiB. After: 0 everywhere. **API (BREAKING):** private keys are `*const KeyPair` (`decap`, `authDecap`, `encapDeterministic`, `authEncapDeterministic`, every `setup*`/`seal*`/`open*`); secret results go into an `out` pointer, zeroed on error — `generateKeyPair(out, io)`, `deriveKeyPair(out, ikm)`, `encap(out, pkR, io)`, `encapDeterministic(out, pkR, &eph)`, `decap(out, enc, &skR)`, `authDecap(out, enc, &skR, pkS)`, `keySchedule(Aead, Nh, out, …)`, `setup*S(Kem, Aead, Nh, out: *Setup, …)`, `setup*R(Kem, Aead, Nh, out: *Context, …)`, `suite.labeledExtract(Hkdf, out, …)`; `suite.labeledExpand` takes the PRK by pointer. The single-shot `seal*` still return `Sealed` (only the public `enc`). Error sets are now named: `SetupSError`, `SetupRError`, `SealOnceError`, `OpenOnceError`. Every secret-touching entry point runs its body one frame down and burns (`src/burn.zig`: 32 KiB around a KEM, 8 KiB around `Context`/`keySchedule`). `mls`, the one in-repo consumer, migrated in the same change.


- **2026-09-08** — The four `decap`/`authDecap` fuzz harnesses now carry a
  corpus, and a guard test pins what it reaches. They had none, so each ran
  exactly ONE input: the empty one. `fuzzedSec1Bytes` opens with
  `smith.bytes`, which memsets an exhausted input to zero, and the tag
  selector behind it is a ranged draw, which returns its range MINIMUM when
  fewer than eight octets remain — so `enc[0]` was rewritten to `0x00` on
  every round and `fromSec1` refused on its first octet. Measured: 1 distinct
  tag octet, 0 points decoded, 0 shared secrets — `mul`,
  `affineCoordinates` and `extractAndExpand`, the code these targets exist to
  run on peer-supplied bytes, had never executed under them. The corpus feeds
  each draw the point octets plus the knob's own little-endian words; now 5
  distinct tag octets, 3 accepted and 2 distinct shared secrets per target,
  pinned as exact counts. Test-only; no API or wire change.

  ⚠ Recorded while measuring: selectors 1 and 2 (tags `0x02`/`0x03`) can
  never yield an accepted point in these harnesses, because `enc`/`pkS` are
  `[Npk]u8` arrays and `fromSec1` therefore always sees 65 (or 97) octets and
  refuses a compressed tag on length. They still walk the tag/length
  disagreement path, so they are kept rather than removed.

- **2026-08-14** — Provenance corrected: README and `NOTICE` both claimed no
  third-party implementation had been consulted as a design reference, while
  `src/schedule.zig:99`, `:1024` and `SPEC.md` all cite `jedisct1/zig-hpke`
  by name. It was consulted — the 2026-07-21 "I5" diff against it is what
  found the ReleaseFast-stripped `std.debug.assert` behind `Context.seal`/
  `.open` and produced `error.InvalidLength` (`15c6e89`). Recorded now with
  its licence (MIT). Documentation only; no code change, nothing owed —
  a design reference carries no condition.

- **2026-08-13** — Each KEM's `generateKeyPair` now mints its keypair the way RFC 9180 §4
  defines it — `GenerateKeyPair() = DeriveKeyPair(random(Nsk))` — with
  `random` being `entropy.fill` (`std.Io.randomSecure`). **Not breaking:**
  no signature changes, no wire byte changes, and the KAT-driven
  `deriveKeyPair`/`*Deterministic` entry points are untouched. New dep:
  `entropy`.

  Previously `X25519Kem` forwarded to `std.crypto.dh.X25519.KeyPair.
  generate` and the two NIST KEMs called `P{256,384}.scalar.random(io,
  .big)`. All three take their randomness from `std.Io.random`, whose
  contract permits a silent fallback to a weaker seed (`std/Io.zig:2462`);
  the default `Io.Threaded` takes it, seeding from a zeroed buffer plus an
  ASLR pointer, the pid and a clock. That is the sender's ephemeral key in
  every `encap`/`setup*S`/`seal*` call, i.e. the key the whole
  `shared_secret` rests on, and `generateKeyPair` returns a `KeyPair` with
  no error channel to report a degraded draw on.

  The X25519 KEM could have kept std's shape and swapped only the draw
  (`KeyPair.generateDeterministic` is public); the NIST KEMs could not,
  because `scalar.random`'s rejection loop is std-internal and takes the
  `io` itself. Rather than re-implement that loop, all three now go
  through this module's own `deriveKeyPair` — which means the keygen path
  is covered by the RFC 9180 A.1.1/A.3.3 vectors for the first time
  (`KeyPair.generate` and `scalar.random` never were). `P384Kem` gains no
  such anchor, since Appendix A publishes no P-384 vector.

  `mls` inherits the change through `S.Kem.generateKeyPair` (its
  `UpdatePath` leaf key) without any edit of its own.

- **2026-08-11** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against RFC
  9180's published test vectors.
- **2026-07-28** — `mode_psk`, `mode_auth` and `mode_auth_psk` are now anchored to RFC
  9180's own Appendix A vectors (A.1.2/3/4 for X25519, A.3.2/3/4 for
  P-256) instead of only to this module's round-trip; the implementations
  needed no correction. New single-shot wrappers `sealPsk`/`openPsk`,
  `sealAuth`/`openAuth`, `sealAuthPsk`/`openAuthPsk` alongside the
  existing `sealBase`/`openBase`. **BREAKING (behavioral):** a
  psk-bearing mode now rejects a PSK shorter than `Nh` with
  `error.PskTooShort` — deliberately stricter than the RFC's
  `VerifyPSKInputs` pseudocode, on the grounds that §5.1.2's "MUST have
  at least 32 bytes of entropy" cannot hold for a PSK shorter than 32
  bytes, and length is the only checkable projection of that
  requirement. Appendix A's own PSK vectors satisfy the floor.
