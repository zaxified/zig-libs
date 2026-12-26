# `p384` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-26** — **Faster, same results:** on x86-64 every scalar multiplication is AWS s2n-bignum's verified routine (`src/s2n_p384.zig`, MIT-0, see `NOTICE`), with forms for BMI2 + ADX + AVX2 and for baseline x86-64: key generation 49.0 → 29.4 µs, sign 55.0 → 37.4, verify 196 → 122, ECDH 174 → 112. Keys, signatures and shared secrets are the same bytes; a `P384` product may carry another projective representative of the same point (`equivalent`, affine and SEC1 forms are unaffected). **Added:** `P384.Fe.toPlain` / `fromPlain` (the value as six words outside the Montgomery domain; `fromPlain` takes a value < p).
- **2026-12-14** — **Constant time (hardening, same results):** the mask of `Mont.condSub`, the last step of every Montgomery product, goes through the optimization barrier the other selects already had. In a ReleaseSafe build with `valgrind = true` LLVM had compiled the select to a jump that depended on the secret; other optimized builds were not affected. The barrier is one function now, `ct.blackBox`.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep: a `testkit.stackprobe` probe of the public secret entry points no probe called — `KeyPair.generateInto(io)` and `generate(io)` (`src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** three unit tests in `src/modinv.zig` (divsteps59 against a reference, the updateDE range invariant, normalize) from the 2026-11-25 delta mutation run; no production code changed.
- **2026-11-24** — **Faster, same results:** `Fe.invert` and `Scalar.invert` are the constant-time safegcd inverse of the new `modinv.zig` (Bernstein–Yang divsteps, 62-bit limbs, one instantiation per modulus) instead of a Fermat chain: scalar 17.0 → 3.5 µs, field 13.4 → 3.7 µs (in-process A/B, ReleaseFast); ECDH 199.7 → 185.6 µs, sign 73.4 → 67.6 µs. Results identical (differentials against the Fermat paths on edge and random values); ctgrind p384 rows unchanged (0 in-file), digests re-pinned.
- **2026-11-21** — Fix: constant-time mask in `Fe.cMov`: the mask `0 -% c` now goes through an optimization barrier (`blackBox`), as in p256 and p521, so LLVM cannot turn the select into a branch on the secret bit (the bare form did so in p521 at ReleaseFast; here it measured clean, so this is hardening). Same results.
- **2026-11-01** — **Faster, same results:** the amd64 field core reduces by p's shape (≈ 360 → 265 instructions per product), a dedicated asm square, the same core for the scalar field (`Kind.n`), Jacobian formulas with independent products adjacent, and ECDSA verification without the affine conversion (`xEqualsDoubleBasePublic`). ECDH 261 → 197 µs, verify 303 → 231 µs, sign 104 → 94 µs (ReleaseFast, this host); vs aws-lc-rs `cli_secp384r1` 1.52 → 1.19×, verify 1.52 → 1.22×. Requires AVX on top of ADX/BMI2 for the asm path (else portable). ctgrind p384 rows unchanged (0 in-file), digests re-pinned.
- **2026-10-21** — **Added:** `Ecdsa(Hash).signWithSecretKey(out, secret_key, msg, noise)`: the
  RFC 6979 signature from the secret scalar alone (no `d·G`), equal to `KeyPair.sign`'s on the
  RFC 6979 A.2.6 vectors; `error.NonCanonical` / `error.IdentityElement` as `fromSecretKey`.
  Burned and stack-probed.

- **2026-10-13** — Fix: the variable-time base-table walk indexed the table with a `u64` window digit, which does not compile on 32-bit targets (`check-portable` linux32 via dns → http → tlsclient); now `@intCast` (the digit is < 2^w).
- **2026-10-13** — **New module.** NIST P-384: Montgomery field in std's `P384.Fe` representation
  (portable `mont.zig`, shared with the scalar field; amd64 `MULX`/`ADCX`/`ADOX` CIOS core in
  `fast_core.zig`, asm text generated at comptime), `p521`'s group algorithms (Jacobian loops,
  min(s, n − s) fold, signed 5-bit digits, generated fixed-base comb, width-5 NAF for public
  scalars), ECDH, ECDSA over any digest ≤ 64 bytes with RFC 6979 nonces and strict DER, std's API
  shape with `*Into` twins and dead-stack burns. Anchors: CAVP 186-4 (SigVer/SigGen/KeyPair/PKV,
  CDH), Wycheproof (ECDSA SHA-384 and SHA-512, DER and P1363; ECDH), RFC 6979 A.2.6, OpenSSL 3.5.5
  oracle (24 keys), std as a second implementation. ctgrind mul/keygen/sign/ecdh 0 in-file (the
  first run caught the comb's `addMixed` identity select lowered to a branch on the secret table
  point — the comb now uses `addMixedComplete`); fuzz 200,000 runs clean; stack probe green.
  Audit: review (field chains against square-and-multiply, Montgomery bounds T < m·R and the
  2^449 accumulator that needs an eighth asm register, the asm's CF/OF chain closes, comb CT,
  RFC 6979 bits2int for > 48-byte digests, strict DER) + mutation schemata, 120 mutants incl. six
  asm variants: first pass 80 killed; 12 tests added (`audit_test.zig`, `mont.zig`, `scalar.zig`)
  → 99/120 (one a hang), 21 equivalent: identity/zero refusals that the product's identity check repeats with
  the same error (40, 42, 48, 50), digit recoding at x = 16 and NAF parity (65, 66, 80, 82), the
  flip at exact limb ties (64), identity shortcuts that end at the same Z = 0 (73, 75, 90, 91),
  the comb fast path for G (85), DER length-byte checks the remaining checks repeat (120, 126),
  RFC 6979 retry paths of probability ≤ 2^−190 (109, 110, 111, 132), r = 0 (needs a discrete
  log, 113). Speed vs OpenSSL 3.5.5: ECDH 0.95–1.00×,
  sign 0.61×, verify 0.83×.
