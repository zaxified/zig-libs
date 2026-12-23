# paillier

Pure-Zig Paillier additively-homomorphic public-key cryptosystem (Paillier
1999). `std.crypto.ff` carries every value across the API and does the
serialization; key derivation, the modular exponentiations (`encrypt`'s
`r^n mod n²`, `decrypt`'s `c^λ mod n²`, `mulPlaintext`'s `c^k mod n²`) and the
CRT/Garner recombination run on the sibling `montint` module (a faster
constant-time Montgomery ladder — see SPEC.md "Design & invariants").
No libc, no `@cImport`. **Deps:** `montint`.

**Status: IMPLEMENTED (I2 Phase 1 complete).** Keygen (`generate` with a
Miller-Rabin probable-prime search, `fromPrimes` for deterministic/KAT
construction), `encrypt`/`decrypt`, and the homomorphic ops
(`addCiphertexts`/`addPlaintext`/`mulPlaintext`) are all real.
`scripts/modtest paillier` runs the suite,
cross-checked value-exact against `phe` (python-paillier) 1.5.0 toy-key
vectors plus self-checking round-trip/homomorphic-property tests and real
512-/2048-bit `generate` round trips — see SPEC.md "Verification".

Paillier is the additively-homomorphic sub-primitive the GG20/CMP
threshold-ECDSA protocol's MtA (multiplicative-to-additive) step builds on —
this module is the core PKE only. The zero-knowledge proofs threshold-ECDSA
needs around it are not here — see SPEC.md "Phase-2 boundary"; the sibling
`threshold_ecdsa` (CGGMP24) carries its own Paillier arithmetic and proofs.

- **Model after:** P. Paillier, "Public-Key Cryptosystems Based on Composite
  Degree Residuosity Classes", EUROCRYPT 1999 — the standard `g = n+1`
  variant. Values are `std.crypto.ff` types (`Uint`/`Modulus`/`Fe`, the same
  fixed-width constant-time modular-arithmetic primitive this repo's `rsa`
  module uses); the secret-dependent arithmetic runs through the sibling
  `montint` module instead (see above).
- **Platform:** any. **Role:** util (pure computation, no I/O of its own).
  **Concurrency:** reentrant — `PublicKey`/`SecretKey`/`Ciphertext` are plain
  value types, no shared/global state.
- **Modulus size:** designed for a 2048-bit `n` (`modulus_bits`), needing
  4096 bits of headroom for `n²` (`max_bits`) — see SPEC.md.

## Provenance

Clean-room implementation from the public Paillier 1999 paper (P. Paillier,
"Public-Key Cryptosystems Based on Composite Degree Residuosity Classes",
EUROCRYPT 1999) — a public academic publication, not a copyrightable
implementation; no third-party source ported or consulted for design (see
`CONVENTIONS.md` §5 / root `NOTICE` §0 policy).

Test-vector cross-check only, **not** a design reference: the `round-trip` /
`homomorphic properties` unit tests in `src/root.zig` use a small fixed toy key
(p=11, q=17) with concrete `(m, r) -> ciphertext` vectors independently
recomputed in Python and cross-checked against `phe` (python-paillier) 1.5.0,
PyPI, BSD-licensed (github.com/data61/python-paillier) — specifically
`PaillierPublicKey.raw_encrypt` / `PaillierPrivateKey.raw_decrypt` called with
an explicit `r_value`, which implements the same `g = n+1` standard variant this
module uses. No `phe` source was ported; it was exercised only as a black-box
vector oracle, the same relationship root `NOTICE` §0 describes for `tar`/`nft`
— recorded because a specific version and vector-generation method is a fact
worth pinning for anyone re-deriving the vectors.
## API

```zig
const paillier = @import("paillier");

var kp: paillier.KeyPair = undefined;
try paillier.fromPrimes(p_bytes, q_bytes, &kp); // deterministic (KAT/testing); checks primality + FIPS 186-5 closeness
// try paillier.generate(random, paillier.modulus_bits, &kp); // random

const pk: paillier.PublicKey = kp.public;   // n, n_sq (=n²), g
var sk: paillier.SecretKey = kp.secret;     // n, n_sq, lambda, mu
defer sk.deinit(); // zeroes lambda/mu/the CRT block when done with this key

// m/r must be constructed canonical mod `pk.n_sq` — see the "Fe
// construction contract" note at the top of src/root.zig.
const m = try paillier.Fe.fromPrimitive(u32, pk.n_sq, 42);
const c = try paillier.encryptRandom(pk, &m, random); // draws a fresh r itself
// With an r of your own (test vectors, a proof about the ciphertext): 0 < r < n,
// one r per ciphertext. encrypt zeroes it, so the same variable passed twice is
// error.InvalidRandomness; two ciphertexts under one r give away m1 - m2.
//   var r = try paillier.Fe.fromPrimitive(u32, pk.n_sq, 7);
//   const c = try paillier.encrypt(pk, &m, &r);

var plaintext: paillier.Fe = undefined;
try paillier.decrypt(&sk, c, &plaintext); // rejects c=0/non-units as InvalidCiphertext

// The whole point: homomorphic ops.
const c_sum = paillier.addCiphertexts(pk, c1, c2);       // E(m1+m2 mod n)
const c_sum2 = try paillier.addPlaintext(pk, c1, &m2);    // E(m1+m2 mod n)
const c_scaled = try paillier.mulPlaintext(pk, c1, &k);   // E(k*m1 mod n)
// Several small values in one plaintext (rust-paillier's packing): component-wise add.
var packed_m: paillier.Fe = undefined;
try paillier.pack(pk, &.{ 7, 11, 13 }, 40, &packed_m);   // unpack(pk, &m, 40, out)
const c_fresh = paillier.rerandomize(pk, c1, random);     // same plaintext, unlinkable ciphertext
// Signed values (python-paillier convention: -x is n - x, |x| <= n/3 - 1):
//   paillier.negate(pk, c) / paillier.subCiphertexts(pk, c1, c2) -> E(-m) / E(m1 - m2)
//   paillier.fromSigned(pk, true, &mag, &m): m = n - mag;  paillier.toSigned(pk, &m, &s): Signed{ .negative, .magnitude }

// Serialization (real, mechanical — works today, no stub involved):
var n_buf: [paillier.modulus_bytes]u8 = undefined;
try pk.nToBytes(&n_buf);
const pk2 = try paillier.PublicKey.fromBytes(&n_buf, null); // g = n+1 re-derived
```

See `src/root.zig` for the full API and the `std.crypto.ff` integration
notes — most notably the "Fe construction contract" at the top of the file
(construct plaintext/randomness `Fe`s against `pk.n_sq`, never `pk.n`), and
how the `m = 0`/`k = 0` valid-plaintext cases are handled around `ff`'s
`NullExponentError` zero-exponent guard (the standard `g = n+1` path uses
the binomial identity `g^m ≡ 1 + m·n (mod n²)`, which needs no exponent at
all — see SPEC.md).

## Not provided

The zero-knowledge proofs and MtA that GG20/CMP threshold-ECDSA builds on this
core PKE are not here (the sibling `threshold_ecdsa` carries its own); no
malicious-ciphertext robustness, no fixed-point/float encoding. See
SPEC *What is deliberately not done* and *Backlog / deferred*.
