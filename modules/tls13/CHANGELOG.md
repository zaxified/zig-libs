# `tls13` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-29** — **Fix; CONSUMER-VISIBLE (stack):** a CertificateVerify signed with ML-DSA-44 clears 176 KiB of stack instead of 128 KiB (`burn.mldsa_sign_burn`), in every
  build mode. std's frames reach 132,336 octets in ReleaseSafe (x86_64; 96,496 in ReleaseFast, 124,080 in ReleaseSmall), 1,264 past the cleared part there; whether the
  octets left were secret was not shown, and only a reader of the process's memory could have seen them. **`certverify.signStackRequirement(.mldsa44)` is 208 KiB instead of
  160 KiB:** the call reaches 177.5 KiB below its caller, where it reached 129.4 KiB. A worker or fiber stack sized by that function follows by itself; one sized by a
  literal for an ML-DSA-44 key has to grow. About 1.2 µs more per such signature (25 ns per KiB, measured alone). The other five ML-DSA sizes hold in every mode and are
  unchanged. Tests: a stack probe judges the six ML-DSA clearings and their stated requirements in ReleaseSafe too.
- **2026-12-28** — **Changed:** `kex.stackRequirement` for X25519MLKEM768 is 72 KiB on x86_64 instead of 192 KiB (the deepest entry point uses 59.8 KiB since the smaller burn, ReleaseFast); other CPUs and Debug keep 192 KiB. Tests: a stack probe now demands a quarter to spare in `burn.kex_hybrid_burn` (also in ReleaseSafe); the ctgrind key-schedule rows run on `sha2`, as the TLS modules do.
- **2026-12-28** — **Performance:** on x86_64 an X25519MLKEM768 key exchange clears 56 KiB of stack below itself instead of 160 (`burn.kex_hybrid_burn`). The size dated from std's ML-KEM; `mlkem` clears its own frames, and what this module leaves above them reaches 35.6 KiB below the burn's start at the deepest (stack probe in ReleaseFast and ReleaseSmall, which fails when the burn no longer covers it). Other CPUs keep 160 KiB, not measured there.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** the stack probe of the key schedule runs with the hashes of `sha2` as well as std's; the burns hold for both.
- **2026-12-24** — Fix: on arm64 ReleaseFast `prf12.prf` left copies of its secret, chain value and output on the dead stack; it now clears 4 KiB below itself there. Other builds are unchanged.
- **2026-12-05** — NO CONSUMER-VISIBLE CHANGE: delta mutation audit of `prf12` and the `certverify` signer path (34 mutants, all killed); tests added for the exporter's reserved labels and context edges and `HashAlg.len`; card refreshed (214/240, 26 eq).
- **2026-12-04** — **Added:** `prf12`, the TLS 1.2 key derivation moved here from `dtls` (duplicate-code pass #6): `prf12.prf` (RFC 5246 §5 P_SHA256/P_SHA384, temporaries wiped), `masterSecret` (RFC 5246 §8.1 / RFC 7627 §4), `keyBlock`, `finishedVerifyData`, `exportKeyingMaterial` (RFC 5705 §4, `ExportError{ReservedLabel, ContextTooLong}`), `HashAlg`, `master_secret_len`, `verify_data_len`. Same code and KATs as `dtls.prf12`; `tlsclient`'s TLS 1.2 exporter now uses it too.
- **2026-11-27** — Fix: Ed25519 signing (`signContent` with an `.ed25519` key and `Ed25519Signer.signContent`) no longer leaves the hedging noise on the dead stack. The 32 noise bytes travel by value into `ct25519`, so copies sat in tls13's own frames above ct25519's signing burn (regression from the 2026-11-27 prepared-signer change); both paths now run under a 4 KiB `burn.run` like the ECDSA and RSA arms, with a ReleaseFast stack probe on each. Plus killing tests from the 2026-11-25 delta mutation run.
- **2026-11-27** — **Changed (no API change):** `certverify.Ed25519Signer` and `sign(.ed25519, ...)` sign through `ct25519.Ed25519Signer` / `ct25519.signEd25519Checked` instead of this module's own copy of the RFC 8032 body (`signCore`/`expandSeed` removed). Same signatures byte for byte (the KATs), same errors (`KeyMismatch` for a mismatched public half and for `[r]B = O`). `Ed25519PkCheck` is now `ct25519.Ed25519PkCheck` (same tags). `burn.ed25519_burn` removed: the burn is `ct25519`'s; the Ed25519 stack probe is clean without the outer one, so one 8 KiB zeroing per signature less. `Ed25519Signer`'s fields are now one `inner: ct25519.Ed25519Signer` (none was documented).
- **2026-11-21** — **Added:** `certverify.publicKeyFromCert(cert_der)` and `certverify.publicKeyFromSpkiDer(spki_der)` (with `KeyError`): a certificate's or RFC 7250 raw public key's `PublicKey` (RSA, ECDSA P-256/P-384/P-521, Ed25519, ML-DSA-44/65/87) through `x509`'s bounds-checked SubjectPublicKeyInfo walk, the piece `dtls` and `tlsserver` each carried a copy of. The module now depends on `x509`.
- **2026-11-21** — **Added:** `kex.stackRequirement(group)`, `certverify.signStackRequirement(scheme)`, `certverify.verifyStackRequirement(scheme)`: the stack each entry point needs below its caller, burns included (measured in ReleaseFast, ~1.15x; 16 KiB for an Ed25519 signature up to 560 KiB for an ML-DSA-87 verification); a stack probe fails when an entry point outgrows its figure.
- **2026-11-21** — **Performance:** an `ecdsa_secp521r1_sha512` CertificateVerify is signed from the secret scalar through `p521`'s `Signer`, without the `d·G` its `KeyPair` computed per signature: 32 % faster (paired ratio 0.681, ReleaseFast); byte-identical signatures (the OpenSSL RFC 6979 KAT). P-256 and P-384 already signed from the scalar alone.
- **2026-11-21** — **Added:** `certverify.SignOptions`, `certverify.signWith` and `certverify.signContentWith`: `sign` / `signContent` with an optional per-key `rsa.BlindingCache` (`rsa_blinding`) for RSA-PSS, ~5 % of an RSA-2048 signature (OpenSSL keeps a blinding pair per key). `sign` / `signContent` are unchanged.
- **2026-11-20** — New `keyschedule.verifyFinished` (also on `tls13`/`dtls13`) and `Schedule.verifyPskBinder`: recompute the Finished `verify_data` / PSK binder under the burn, compare with `std.crypto.timing_safe.eql` (a wrong-length input is false) and wipe the expected MAC, so a consumer cannot reach for `std.mem.eql`. Additive. Tests: RFC 8448 §4 binder, every flipped octet, short / long / empty inputs, SHA-384.

- **2026-11-14** — **Tests:** delta mutation audit of `certverify` `signRsaPss`'s new `EntropyFailure` arm: an all-zero `random` must surface `error.EntropyFailure` on every RSA-PSS scheme (kills the arm remapped to another error).
- **2026-11-13** — **HARDENING (error-set addition):** `certverify.SignError` gains `EntropyFailure` (rsa's bounded blinding draw gave up on a broken `random`); RSA-PSS signing returns it instead of hanging.
- **2026-11-01** — **Tests:** FFDHE delta mutation audit (55 mutants, 46 killed, 9 equivalent; card 123/142, A1 again): exact 64-draw limit and masked-first-byte acceptance in `generate`, `sharedSecret` reads only `xlen` bytes / `xbits` bits, base-2 Fermat check of p and q for all five RFC 7919 groups (the 4096/6144/8192 primes had no independent check); the `tls13-kex` fuzz harness covers ffdhe2048/3072 with aimed Y = 0, 1, p−1, p, >p damage.
- **2026-11-01** — **Performance:** FFDHE key generation and the shared secret walk only the `xbits` (225..400) exponent bits through `montint`'s new `DynModint.powBits` instead of all `64·L` (8192 for ffdhe8192); still constant-time in the secret exponent, outputs and KATs unchanged.
- **2026-11-01** — **Added:** `kex` FFDHE groups ffdhe2048..ffdhe8192 (0x0100..0x0104, RFC 7919 primes, g = 2) on `montint` (new dep): private exponent of OpenSSL's lengths (225/275/325/375/400 bits) through a constant-time `pow`, shares and the shared secret left-padded to len(p) (RFC 8446 §4.2.8.1 / §7.4.1, leading zeros kept), peer check 1 < Y < p−1 and Y^q ≡ 1 (as OpenSSL's `DH_check_pub_key`). `SharedSecret` grows 88 → 1032 B (`ServerExchange` by the same). KATs against Python `pow()`. Closes the FFDHE gap against OpenSSL 3.5 libssl.
- **2026-11-01** — **Performance + Changed:** every ML-KEM computation in `kex` (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024) runs on the collection's `mlkem` module (new dep) instead of `std.crypto.kem.ml_kem`; outputs byte-identical (all KATs, the Go hybrid KAT and the OpenSSL oracle unchanged). `kex.Expanded` is larger in memory (~7.8 KB for ML-KEM-768, ~12.4 KB for ML-KEM-1024: `mlkem`'s decapsulation key carries the expanded matrix); share, secret and `scalarLen` sizes unchanged.
- **2026-11-01** — **Added:** `certverify.SecretKey.ed25519_prepared` (`*const Ed25519Signer`): signs and negotiates as `ed25519` through `sign`/`signContent`/`canSign`/`candidateSchemes`. **Performance:** `burn.ed25519_burn` 40 → 8 KiB (~0.8 µs per Ed25519 signature; the new Ed25519 stack probe, per-call key and prepared signer, is clean); with the comb change the prepared signer signs in 12.5 µs = 1.20× aws-lc-rs.
- **2026-11-01** — **Performance + Added:** Ed25519 CertificateVerify verification runs on `ct25519.verifyEd25519Strict` (std's `verifyStrict` verdicts, 1.75× → 0.97× aws-lc-rs); signing shares one field inversion between the two base multiplications. **Added:** `certverify.Ed25519Signer` (`init`/`initWith(sk, .once_at_load | .every_sign)`, `sign`, `signContent`, `deinit`) — the seed expansion and the check that the key's embedded public half is the seed's are done once at load, signing is then ONE base multiplication (4.3× → 1.36× aws-lc-rs with the check once). **Unchanged:** `certverify.sign` / `signContent` with `SecretKey.ed25519` still re-derive and compare the public key on every signature (= `.every_sign`, 2.1× aws-lc-rs); switching a caller to the prepared signer is the opt-in.
- **2026-11-01** — **Added:** `kex` groups secp521r1 (0x0019, RFC 8446 §4.2.8.2; `p521` comb key generation and `ecdhInto`, scalar drawn with the top byte masked to one bit), MLKEM512 (0x0200) and MLKEM768 (0x0201) (draft-ietf-tls-mlkem, same shape as MLKEM1024) on every entry point (`generate`, `serverExchange`, `sharedSecret`, `expand` and the `Expanded` variants; `Expanded` gains a `.mlkem512` arm). New burns, fuzz rotation (10 groups), stack probe, ctgrind rows; OpenSSL 3.5 oracle covers the three groups both ways with malformed-share verdicts; P-521 anchored by a `cryptography`/OpenSSL ECDH KAT. FFDHE stays out. No engine offers the groups yet.
- **2026-11-01** — **Tests:** live differential oracle against OpenSSL 3.5 libcrypto (`zig build interop-tls13`, `tools/interop.zig` + `tools/c_oracle/`): every RFC 8446 §7 secret at SHA-256/384 (against both TLS13-KDF and HKDF), all 7 `kex` groups both ways with OpenSSL's native hybrids plus malformed-share verdicts, all 10 CertificateVerify schemes both ways; its frozen transcript is replayed in `test-tls13` (`src/openssl_oracle_test.zig`). No library change.
- **2026-10-31** — **Added:** `kex.Expanded`, `kex.expand`, `kex.generateExpanded`, `kex.sharedSecretExpanded` (decapsulate with the expanded ML-KEM key kept from key generation; `sharedSecret`/`generate` unchanged). **Performance:** Ed25519 CertificateVerify signs over `ct25519`'s fixed-base comb (RFC 8032 §5.1.6, byte-identical to std's, RFC 8032 §7.1 vectors) — 2.44× → 0.94× OpenSSL; ECDSA P-256 verify no longer pays std's field inversion per key conversion — 1.14× → 0.87×. New `bench-tls13` (vs OpenSSL 3.5.5) and own ctgrind harness (key schedule, kex per group, signers).
- **2026-10-31** — **Added:** `kex` groups SecP256r1MLKEM768 (0x11eb) and SecP384r1MLKEM1024 (0x11ed), draft-ietf-tls-ecdhe-mlkem: ECDH element first in the client share, server share and shared secret (the reverse of X25519MLKEM768); P-256/P-384 through `p256`/`p384`, ML-KEM through std; new burns, fuzz harness and stack probe cover both. **Changed:** `KeyPair.secret` is 112 bytes (was 96), `SharedSecret.bytes` 80 (was 64), `max_share_len` / `max_server_share_len` 1665 (were 1568) -- use `.slice()` and the constants. Anchor: a Go 1.26 composition oracle (`tools/go_hybrid_oracle`, `crypto/ecdh` + `crypto/mlkem`), both directions. Doc comments of `root.zig` and `certverify` refreshed.

- **2026-10-28** — **Changed** (no consumer-reachable panic, CONVENTIONS.md §8): `exportKeyingMaterial` returns `ExportError` (`LabelTooLong`, `OutputTooLong`) instead of leaving the bounds to the caller — past `maxExporterLen` the HKDF counter wrapped silently in ReleaseFast. The `HkdfLabel` bounds (label with prefix, context: 255 octets) are a checked panic in every mode instead of an assert (an out-of-bounds stack write in ReleaseFast); so is a transcript message over the u24 length (it wrapped). `kex`: an error leaves `SharedSecret.len`, `public_len` at 0, so `slice()` stays in bounds. Wipes: the hybrid keygen's expanded ML-KEM-768 secret key, the Ed25519/P-521 signing noise. Audit recorded: review (no correctness finding against RFC 8446), mutation 50/51 (one equivalent); new tests for a share one octet long per curve, the exporter bounds, and Ed25519's cofactorless verify (a torsion component in R).

- **2026-10-22** — **Added:** `certverify.verifyContent` — `verify` over content the caller
  built (RFC 9345's delegated credential signature); `verify` now calls it. KAT: Ed25519.

- **2026-10-22** — **Added:** `certverify.signContent` — `sign` over content already built
  (`buildSignedContent`'s output), for a signer holding a key a TLS stack offloads
  (`tlsserver`'s `CertifiedKey.offload`); `sign` now calls it. KAT: equal to `sign`'s
  signatures (Ed25519, ECDSA P-384).

- **2026-10-21** — **Performance:** a full SHA-384 handshake's key schedule runs ~25 SHA-384
  compressions fewer, and its dead-stack burns zero ~170 KiB less. **Added:**
  `keyschedule.Schedule.deriveHandshakeSecretNoPsk` (the no-PSK early secret's `"derived"` salt
  as a constant, `noPskDerivedSalt`, from an independent Python computation, recomputed in a
  test), `deriveApplicationSecrets` (both application traffic secrets and the exporter master
  secret over one master-secret HMAC key setup) and `keyschedule.emptyTranscriptHash`.
  `deriveHandshakeTrafficSecrets`, `deriveApplicationTrafficSecrets` and `deriveTrafficKeyIv`
  absorb HMAC's key pads once per secret (RFC 2104 §4); outputs unchanged (the RFC 8448 KATs,
  and a test of the new path against HKDF-Expand-Label over both hashes, both prefixes, every
  output length). `certverify` signs ECDSA P-256/P-384 with `signWithSecretKey` (no `d·G` per
  signature; signatures unchanged). `kex`'s X25519MLKEM768 arms are out of line, so a curve
  group's frames are ~2 KiB: `kex_x25519/p256/p384_burn` 96/112/112 → 4 KiB, `ecdsa_burn`
  48 → 8 KiB, `ks_burn` 8 → 6 KiB, all measured by the stack probe with the burn off (new
  probes for ECDSA P-256/P-384 signing and the handshake's key-schedule steps).

- **2026-10-21** — `Schedule.exportKeyingMaterial(Hash, Hkdf, out, exporter_master_secret, label,
  context)`: the RFC 8446 §7.5 exporter with a run-time output length (burned like the other
  steps), plus `max_exporter_label_len` and `maxExporterLen`. KATs from an independent Python
  `hmac`/`hashlib` reimplementation over RFC 8448 §3's exporter master secret (SHA-256: 1, 32 and
  100 octets) and a SHA-384 one; a dead-stack probe (`stackprobe_test.zig`) for the label's
  secret.

- **2026-10-21** — ML-KEM-1024 (`kex.mlkem1024_group` 0x0202, out-of-line arms under
  `burn.kex_mlkem1024_burn`; `max_share_len` 1216 → 1568, new `max_server_share_len`), and
  CertificateVerify for `ecdsa_secp521r1_sha512` (the `p521` module, new dep) and pure ML-DSA
  `mldsa44/65/87` (std, empty context; `PublicKey.mldsa*` borrows the encoded key, `SecretKey.mldsa*`
  points to std's expanded key; per-set burns). `max_signature_len` (4627). KATs: P-521 DER byte
  for byte and ML-DSA keys/signatures by SHA-256 against OpenSSL 3.5.5; the certverify and kex
  fuzz harnesses and the stack probe cover the new arms.

- **2026-10-21** — `kex` and `certverify` compute on the collection's curves: X25519 on
  `ct25519` (comb key generation, MULX/ADX ladder), P-256 on `p256`, P-384 on `p384` (key
  generation, ECDH, ECDSA sign and verify); Ed25519 and ML-KEM-768 stay std's. Same octets for
  X25519 and P-256 (dtls's wolfSSL replay and tlsserver's 49 recorded OpenSSL/Go sessions replay
  unchanged); a P-384 signature is now RFC 6979's — the KAT is re-anchored on OpenSSL 3.5.5's
  deterministic ECDSA, byte-exact. A `tlsserver` handshake (P-256 certificate, X25519,
  TLS_AES_256_GCM_SHA384) goes from 2,012 to 6,705 per second server-side, P-384 from 506 to
  1,832. New deps `ct25519`, `p256`, `p384`. The example's wrong-hash-length step (broken since
  `HashLengthMismatch` went) now expects `InvalidSignature`.
- **2026-10-20** — `certverify.canSign(key, scheme)`: the family's candidate and, for RSA-PSS, a
  modulus large enough for the encoding (RFC 8017 §9.1.1: emLen ≥ 2·hLen + 2 — a 1024-bit key
  has no `rsa_pss_rsae_sha512`). Found by BoGo's `RSA-PSS-Large` through `tlsserver`.
- **2026-10-20** — `kex`: secp384r1 (0x0018, std `P384`): `generate`, `sharedSecret` (48-byte X
  coordinate), `serverExchange`; new `scalarLen(group)` (the private prefix a group uses). The NIST
  arms are one generic body for P-256 and P-384. Anchor: `cryptography` 46.0.5 / OpenSSL 3.5.5
  ECDH, both sides. Burn `kex_p384_burn` 112 KiB (measured 27 / 67 / 40 KiB), probed. For
  `tlsserver`, whose the web-server consumer predecessor serves P-384 by default.
- **2026-10-20** — Fix: `certverify.sign` / `verify` no longer require the transcript hash to
  be as long as the signature scheme's hash (`HashLengthMismatch` is gone). RFC 8446 §4.4.3 signs
  the cipher suite's Transcript-Hash: an `ecdsa_secp256r1_sha256` certificate under
  TLS_AES_256_GCM_SHA384 signs a 48-octet hash, and an RSA key could not sign
  `rsa_pss_rsae_sha384/512` over dtls's SHA-256 transcripts. Found while building `tlsserver`.
- **2026-10-20** — `transcript.Transcript(Hash)`: the RFC 8446 §4.4.1 transcript hash (append,
  current hash, PSK-binder `wouldBeHash`, HelloRetryRequest `resetToMessageHash`), moved from
  `dtls/src/engine.zig` and made generic over the suite hash so SHA-384 suites
  (`TLS_AES_256_GCM_SHA384`) use it too. New anchors: RFC 8448 §3 and §5 (HRR) transcripts
  against the hashes the RFC prints. Fourth step of the `tlsserver` M0.

- **2026-10-20** — `kex`: the (EC)DHE key exchange (x25519, secp256r1, X25519MLKEM768:
  `generate`, `sharedSecret`, `serverExchange`, `expectedShareLen`), moved from
  `dtls/src/Connection.zig` (earlier history there). Secrets now come out through out-pointers,
  each entry point burns per group (96 / 112 / 160 KiB, measured by a new ReleaseFast stack probe)
  and zeroes `out` on an error. Anchors and tests moved with the code; new fuzz harness
  `tls13-kex` (160,000-run verdict clean, four planted mutants caught). Third step of the
  `tlsserver` M0.

- **2026-10-20** — `certverify`: the RFC 8446 §4.4.3 CertificateVerify signed content and
  sign/verify (ECDSA P-256/P-384 and Ed25519 through std, RSA-PSS through `rsa`), moved
  unchanged from `dtls` (earlier history: `modules/dtls/src/certverify.zig`) with its KAT
  vectors (exported as `certverify_kat_vectors`) and signer burns. New dependency: `rsa`.
  New: a deterministic fuzz harness over `certverify.verify` (`TLS13_FUZZ`, 320,000-run verdict
  clean, five planted mutants caught) and `example/main.zig` (a SHA-384 server-side schedule walk
  with a P-384 CertificateVerify). Second step of the `tlsserver` M0.

- **2026-10-20** — New module: the TLS 1.3 handshake building blocks shared by the TLS-family
  engines — first the RFC 8446 §7.1 key schedule, moved from `dtls` (earlier history: `modules/dtls/src/keyschedule.zig`; git does not follow the
  split) and split into one `Schedule(prefix)` per protocol (`tls13`, `dtls13`), plus the steps
  a TLS server needs that DTLS's PSK path did not: `resumptionBinderKey`,
  `deriveExporterMasterSecret`, `deriveResumptionMasterSecret`, `deriveResumptionPsk`,
  `nextApplicationTrafficSecret`. Anchored on RFC 8448 §3/§4 (every step of the `tls13`
  instance, including the new ones), an independent Python oracle for `dtls13`, and std's
  `hkdfExpandLabel` as a differential oracle for `tls13`. First step (M0) of the `tlsserver`
  plan.
