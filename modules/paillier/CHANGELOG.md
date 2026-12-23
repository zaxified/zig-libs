# paillier — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING, SECURITY (secret residue):** A plaintext stayed in the caller's stack memory, where whoever
  reads that memory later could find it. Affected: tags 2026-11-21 to 2026-12-19 (`pack` since 2026-11-25). `pack`,
  `fromSigned` and `toSigned` write their result
  through an `out` pointer (last parameter) and return only the error. Returned by value, the plaintext left a copy in
  the caller's frame that the caller could not reach to wipe. `out` is untouched on an error. Migration:
  `const m = try pack(pk, v, 40);` becomes `var m: Fe = undefined; try pack(pk, v, 40, &m);`.
- **2026-12-23** — **BEHAVIOURAL:** `SecretKey.fromBytes` refuses `mu = 0`
  (`error.InvalidPrivateKey`); such a key decrypted every ciphertext to 0. `encrypt`, `addPlaintext` and
  `mulPlaintext` refuse an operand left in Montgomery form (`error.UnexpectedRepresentation`, already in their error
  sets); they computed with another number.
- **2026-12-22** — **FIX, SECURITY (secret residue):** Plaintext stayed in used stack memory, where whoever
  reads that memory later could find it. Affected: tags 2026-11-25 to 2026-12-19.
  `pack`, `unpack`, `fromSigned` and `toSigned` left the plaintext in the stack frames they had used (one copy
  after `unpack`, several after the others; measured in ReleaseFast). They now burn those frames as `encrypt`
  and `decrypt` do, and the stack probe covers them. The plaintext that `pack`, `fromSigned` and `toSigned`
  return by value is still the caller's to wipe; the three are `inline` now, because a frame of their own
  would keep a copy (so they have no address to take). No signature and no result changes; a call costs the
  zeroing of 16 to 168 KiB of stack.
- **2026-12-22** — **BREAKING, no-panic sweep:** `encrypt` takes `r: *Fe` (was `*const Fe`) and consumes it: the randomizer is zeroed on every return, so passing the same variable again is `error.InvalidRandomness`. Before, one `r` used for two plaintexts gave away `m1 - m2` without the key and nothing noticed. Callers declare `r` as `var` and, if a proof about the ciphertext needs it later, copy it first; `encryptRandom` is unchanged. `encrypt` also refuses `r >= n` (`error.InvalidRandomness`): only `r mod n` counts, so `r = n + 1` made a ciphertext anybody can read and `r = n` one nobody can. `PackError` gains `PlaintextTooLarge`: `unpack` of a value that is not below `n` was `unreachable` when it was wider than 2048 bits and silently dropped the high bits otherwise. `fromSigned` / `toSigned` of a value in Montgomery form return `error.Overflow` (was `unreachable`). Same ciphertexts for the same inputs.
- **2026-12-05** — NO CONSUMER-VISIBLE CHANGE: delta mutation audit of the `montint.prime` call sites; one test added (`generatePrime` runs all `mr_rounds` Miller-Rabin rounds on the prime it keeps), card refreshed (123/150, 27 eq), ctgrind digests re-pinned (counts unchanged).
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** `generate`'s prime search (sieve table and reciprocals, `bytesModCt`, candidate drawer, `topBitsMatch`, `setBitBe`) and `bitLen`/`limbsToBe` moved into `montint.prime`, shared with `rsa` and `threshold_ecdsa`. A fixed seed yields bit-identical primes (golden test pinned before the move); ctgrind counts unchanged.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-21** — Added: packed plaintexts (`pack`, `unpack`, `packCapacity`, `PackError`), rust-paillier's encoding of several small values in one plaintext. **Source-breaking:** `SecretKey.crt` no longer carries the `std.crypto.ff` moduli `p_sq`/`q_sq` (`p²`/`q²` are `crt.p_sq_mont.m`/`crt.q_sq_mont.m`), and `crt.p_sq_inv` is montint limbs instead of an `Fe`: key generation no longer builds a variable-time `ff` carrier of a secret. The prime search's trial-division pre-sieve uses a reciprocal multiply instead of `%` (`bytesModCt`, as `rsa`); same primes for the same random stream.
- **2026-11-19** — added `rerandomize(pk, c, random)`: `c * r^n mod n²` with a fresh `r` in `[1, n)` (`phe`'s `obfuscate`); same plaintext, unlinkable ciphertext; infallible, constant-time policy and wipes as `encrypt`, covered by the ReleaseFast stack probe. Delta mutation: 7 mutants, 7 killed. Card A1 again (cumulative 91/110, 19 eq). ctgrind rows: counts unchanged, source digests re-pinned.
- **2026-11-17** — NO CONSUMER-VISIBLE CHANGE: the unused `CrtParams.p_sq_fe` field (computed and stored, never read) is deleted; the ctgrind rows of paillier re-pinned to the new source digest (counts unchanged).
- **2026-11-17** — signed-integer helpers: `negate`, `subCiphertexts`, `fromSigned`, `toSigned`, `maxSigned` and the `Signed` result type, in python-paillier's convention (`-x` as `n - x`, `max = n // 3 - 1`, overflow gap refused with `error.Overflow`). Additive; no existing behaviour changes. Tests: toy-key decode range and boundaries, round trip, a value pin of `negate` against `c^(n-1)`, signed differences, a signed sum at a 512-bit key.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `stripLeadingZeros` helper is gone; its call sites use `std.mem.trimStart(u8, bytes, &.{0})` (same result, including the empty result for all-zero input).
- **2026-10-10** — tests: deterministic fuzz driver `PAILLIER_FUZZ` over the four existing harnesses (`paillier-pubkey`, `paillier-seckey`, `paillier-ciphertext`, `paillier-decrypt-agree`; under the driver the fields are the real 512-bit key material with 0-3 octets damaged, and toy-key ciphertexts sit around 0 / shared factors / n squared) plus new `paillier-roundtrip` (decrypt(encrypt(m)) = m and the three homomorphisms at a real 512-bit key). The decrypt-agree harness builds its toy keys once per process (163 to 26,900 runs/s). New `src/fuzz_test.zig`. No change in `src/` outside tests.
- **2026-10-09** — **BREAKING (source-compatible for method calls):** `SecretKey.nByteLen` and `SecretKey.nToBytes` take `self: *const SecretKey` (was by value, which copied `lambda`/`mu`/the CRT block into the caller's frame). `key.nToBytes(&buf)` call syntax is unchanged; only explicit `SecretKey.nToBytes(copy, …)` callers must pass a pointer. `nToBytes` reads only the public modulus (`secret-api-ok` marker). No new burn, no new probe.

- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** the new ReleaseFast stack
  probe (`src/stackprobe_test.zig`) found 122 copies of secrets in dead stack frames over 10 entry
  points (`generate` 78: the factors, `λ`, `μ`, the CRT block; `decrypt` 26 with CRT; `encrypt`
  the plaintext and randomness; `SecretKey.fromBytes`, `lambdaToBytes`, `muToBytes`). Each entry
  point now burns its stack (`burn.zig`) and secrets cross the API by pointer: `generate(…, out:
  *KeyPair)`, `fromPrimes(…, out)`, `SecretKey.fromBytes(…, out)`, `decrypt(sk: *const SecretKey,
  c, out: *Fe)`, `encrypt(pk, m: *const Fe, r: *const Fe)`, `encryptRandom(pk, m: *const Fe, …)`,
  `addPlaintext`/`mulPlaintext` (plaintext by pointer), `lambdaToBytes`/`muToBytes` take
  `*const SecretKey`. 0 residues after. Callers: `threshold_ecdsa`, `dkg` (migrated).
- **2026-10-03** — **`fromPrimes`/`generate` are constant-time in the primes.**
  λ by `montint.nt.lcm`, `µ = λ⁻¹ mod n` by `DynModint.inverse` (the closed form
  of `L(g^λ mod n²)⁻¹` for `g = n+1`; no more `g^λ` through `std.crypto.ff`'s
  branching pow), the CRT exponents by `nt.divExact` + reduction, the Garner
  coefficient by `inverse`, the factor checks by montint Miller-Rabin
  (`DynModint.isProbablePrime`) and a borrow-based closeness compare. Keys are
  byte-identical. New tests: the closeness guard exactly at `2^(nlen/2 − 100)`,
  CRT exponents of unequal-size factors pinned to Python's values. New ctgrind
  target `keygen`. Remaining: `ff` carriers of `p²`, `q²` (Backlog).

- **2026-10-02** — **Decryption and the homomorphic ops are off
  `std.crypto.ff`, and the L-function is constant-time.** The CRT reduction and
  Garner recombination, `g^m`'s `1 + m·n`, the `g^m · r^n` and `c · g^m`
  products move to `montint.DynModint` (which also replaces the private
  `MontParams`/slot copy); `L(x) = (x−1)/n` is a Hensel exact division
  (`DynModint.divExact`) instead of `std.math.big.int`'s variable-time
  `divFloor`, whose quotient is `m·λ mod n`. `mulPlaintext` no longer branches
  on `k = 0` (montint's ladder gives `c^0 = 1`). ctgrind: `crt` 325 → 2,
  `noncrt` 133 → 3, `mul` 9 → 0, `addm` 10 → 0 in-file — what is left are the
  rejection verdicts. API and outputs unchanged.

- **2026-10-02** — **`g^m` under a non-standard `g` goes through montint.**
  `gPow`'s general case used `std.crypto.ff`'s pow, which branches on the
  exponent's windows in ReleaseFast — the plaintext. SPEC's "branchless ff"
  claims for the Garner step and the keygen pow corrected (extra-reduction
  residual, variable-time keygen); Backlog entry for the rest.



- **2026-09-14** — **BEHAVIOURAL (refuses more):** audit F8, user decision (floor on the byte
  loaders only). `PublicKey.fromBytes` accepted any odd `n` that fit `modulus_bytes` — a prime
  `n = 3`, a 4-bit `n = 15`. It and `SecretKey.fromBytes` now refuse an `n` shorter than the new
  `pub const min_modulus_bits = 512` (`rsa`'s `PublicKey.fromBytes` floor; leading zero octets do
  not count), with `error.InvalidPublicKey`/`error.InvalidPrivateKey`. `fromPrimes` keeps no floor
  (its factors are now checked, and the 11 × 17 KAT stays); `generate` is unchanged. The tests that
  load the toy key through the byte loaders use the floor-free internal parser. Consumers:
  `threshold_ecdsa` loads keys of `min_generate_bits` or more; one of its tests built a toy key
  through `fromBytes` and now uses `fromPrimes`.

- **2026-09-14** — **BEHAVIOURAL (refuses more):** audit F7 `m7`/`m8`, round-2 decision Q1/Q2-B
  (tighten, consumers checked in the same batch). `fromPrimes` trusted its factors. Its structural
  self-check accepted 24 of 32 base-2 strong-pseudoprime pairings (a `2047 × 17` key decrypts 2 of
  20 plaintexts wrong) and any two close primes (two 128-bit primes 122 apart — Fermat-factorable).
  Now each factor must be prime (exact up to 32 bits; above, sieve + 64-round Miller-Rabin with
  witnesses keyed by SHA-256 of the factor, so no `random` parameter) and `|p − q|` must exceed
  `2^(nlen/2 − 100)` (FIPS 186-5 §A.1.3) when `nlen/2 > 100`. Refusal is `error.InvalidPrimes`;
  `Overflow` still wins for an oversized product. `generate` takes an internal path that skips the
  repeat. No signature change; the two tests that pinned the old acceptance now pin the refusal,
  with the unchecked derivation as control.

- **2026-09-11** — **NO CONSUMER-VISIBLE CHANGE:** `decrypt`'s F2 HIGH finding (A1/paillier.md)
  fully closed. The last remaining secret-key stack residual — one full copy of `mu`
  surviving `decrypt` + `SecretKey.deinit()` — is gone. `decrypt`'s final `L(x)*mu mod n`
  multiply now routes through a new `montMulSecret` (montint, not
  `std.crypto.ff.Modulus.mul`), and — the part a first attempt missed — `montMulSecret`
  takes its operands by pointer, not by value: a by-value `Fe` parameter (512 B) makes an
  ABI-level copy at ITS OWN call site that is just as unreachable as the original
  `std.crypto.ff` copy was. New additive field `SecretKey.n_mont` (precomputed montint
  constants for `n`, public, computed once at key construction). Measured RED (reverted to
  `sk.n.mul`) -> GREEN (pointer-passing `montMulSecret`): stack probe count 1 -> 0.
  `scripts/modtest paillier`: 38/39 (Debug), 38/39 (ReleaseSafe), 39/39 (ReleaseFast).
  Consumers `threshold_ecdsa` (89/89) and `dkg` (20/20) unchanged.
- **2026-09-11** — **NO CONSUMER-VISIBLE CHANGE:** `feFromMontBytes` no longer runs the CRT
  path's secret-derived modexp output through `stripLeadingZeros` before constructing the
  canonical `Fe` (A1/paillier.md F4, ~0.113% of a decrypt's instructions were this
  data-dependent scan). The strip was never load-bearing: `Fe`'s backing `Uint(max_bits)`
  is one comptime type shared across every modulus this module uses, so `Fe.fromBytes`'s
  length gate checks against the global `max_bits/8`, never against the specific modulus's
  own width, and the montint slot `res` comes from never exceeds that bound. Same output
  value either way; `scripts/modtest paillier` unchanged in all three lanes (38/39, 38/39,
  39/39). Ctgrind re-pin (`paillier` has a row in `ctgrind-expected.tsv`) deferred to the
  campaign's end-of-run pass.
- **2026-09-10** — `decrypt`'s doc comment claimed the L-function division's
  timing leak was "accepted, harmless" because `threshold_ecdsa`'s MtA masks
  the decrypted plaintext with a uniform `beta'` drawn via
  `samplePaillierRandomness`. That was wrong on two counts, found while
  closing `threshold_ecdsa` audit F5 (not a `paillier`-side finding of its
  own): (1) `beta'` is drawn by `threshold_ecdsa/src/mta.zig`'s
  `randomScalar`, uniform over `Zq` (the ~256-bit curve scalar field), never
  by `samplePaillierRandomness` (uniform over `Z_N`, this module's ~2048-bit
  modulus) — the comment named the wrong function; (2) even fixing that
  naming, a `Zq`-sized mask over a `Z_N`-sized value is not the
  "information-theoretically independent" case the comment claimed.
  `threshold_ecdsa/SPEC.md`'s own "A5" section already carried the correct
  analysis; this module's comment did not match it. Rewrote the comment to
  state the actual masking shape and point at the still-open quantitative
  question (SPEC.md A5) instead of asserting it is settled. Added, from an
  ad hoc `zig build-exe -fvalgrind` + `valgrind --tool=memcheck` run over
  this module's own `src/ctgrind_harness.zig` (`crt`/`noncrt` targets,
  `lambda`/`mu`/CRT-block tainted): **333 ctx/92089 err** (`crt`) and
  **143 ctx/3851 err** (`noncrt`) vs **0/0** untainted, with
  `math.big.int.Managed.divFloor` called from `root.decrypt` (the L-function
  line) confirmed as a first-class contributor in both raw memcheck stack
  traces — this module's own pinned ctgrind gate already reaches the
  disputed division; whether the leak is *exploitable* against a
  partially-masked nonce share is not something this module or its gate can
  answer. Doc-only change, no behavior or public signature affected.
  `scripts/modtest paillier`: 38/39 (1 skip), unchanged before/after.

- **2026-09-10** — A1 fix campaign, wave 3 (F1/F2/F5 of `A1/paillier.md`;
  see that file's "Dispozice 2026-09-10" for the measurements). No public
  signature changed.
  - **F1 (HIGH) fixed:** `encryptRandom`'s rejection sampling
    (`sampleNonzeroLtN`) now redraws explicitly against `n` itself. The old
    redraw compared against `n_sq` instead (dead: an `n_len`-byte draw can
    never reach `n_sq`), so roughly the top of the masked range silently
    folded onto its residue `r - n` rather than being redrawn — measured
    **738 of 4,000 draws (18.45%) landed >= n** before the fix, **0 of
    4,000** after (fresh in-tree measurement; the audit's own independent
    probe, different key/seed, measured 28.90% of 50,000).
  - **F2 (HIGH) narrowed, not closed:** `decrypt`'s helper functions
    (`decryptNonCrtX`, `decryptCrtX`) took the whole `SecretKey`/`CrtParams`
    by value, leaving copies of secret material in their own stack frames
    that `SecretKey.deinit()` — which only reaches the caller's struct —
    could never zero. Switched both to pointer parameters, zeroed the
    secret exponent's limb form in `montPowSecret`, and zeroed
    `decrypt`'s own by-value copy on every exit path. A poisoned-stack probe
    (kept in-tree, ReleaseFast-only) measured **10 full-value secret copies
    before the fix → 1 after** (λ limb image 1→0, λ big-endian 2→0, μ 2→1,
    dp 2→0, dq 2→0, CRT block 1→0). The one remaining μ copy is traced to
    `decrypt`'s last line passing a secret `Fe` by value into
    `std.crypto.ff.Modulus.mul` — a standard-library parameter-passing copy
    this module has no address to zero (confirmed by giving `mul` a
    module-controlled local to pass instead: no change in the count).
    **Left open** in `A1/paillier.md`.
  - **F5 (MED) fixed:** `mulPlaintext` routed through `montint`
    (`montModexpSecret`, the same path `decrypt`'s non-CRT fallback uses)
    instead of `std.crypto.ff.Modulus.pow`. Measured (2048-bit key,
    `k ~ 2^256`, 40 reps): **132.8 ms/op → 25.2 ms/op (~5.3× faster)**,
    ratio to `decrypt` **17.1× → 3.2×**. Still constant-time in `k`'s
    *value* (full-width ladder, no exponent-width trim); correctness
    unchanged per the existing homomorphic-property tests.
  - SPEC.md's "Constant-time discipline" and "Design & invariants", and
    README.md, described `decrypt`/`mulPlaintext` as using
    `std.crypto.ff.Modulus.pow` — stale since `6b587a5` (montint + CRT) and
    now this session's F5; updated to describe `montint`, and README now
    shows `SecretKey.deinit()` in the API example (it was the only way to
    clear a key and wasn't mentioned) — paillier F3/F12, wave-3 audit.
  - Touches `src/root.zig`, which carries a `scripts/checks/ctgrind-expected.tsv`
    pin (4 rows, added `c2eee166` after this audit was written) — these
    edits invalidate that pin's source digest; needs a coordinator re-pin
    before the tier-A ctgrind queue is trusted again for this module.

- **2026-09-10** — **BEHAVIOURAL, not breaking (mop-up pass):** A1 fix campaign, closing out what wave-3 left
  unattempted (`A1/paillier.md` F6/F7/F10; see that file's "Dispozice
  2026-09-10 (mop-up)" for the measurements). No public signature changed.
  - **F6 narrowed, not closed.** Its first half (the three byte-loader fuzz
    harnesses reach only the empty-string input via a broken length draw)
    was **already fixed, not by this session**: a different commit
    (2026-09-07, see below) replaced `fuzzedFieldBytes` with a
    corpus-seeded `smith.slice` before this session started — the audit's
    own commit reference predates that fix by a month of in-repo history,
    so this half of F6 was stale on arrival. Confirmed in-tree rather than
    assumed: the code the finding describes (`smith.bytes` + a post-hoc
    ranged length draw) is not present. Its second half — **`decrypt`,
    the only entry point that processes a value from a possibly-hostile
    counterparty, has no fuzz harness at all** — is still true (confirmed:
    `grep -c 'test "fuzz'` finds the three byte-loader targets and no
    fourth). Adding one needs a value oracle (compare against a second,
    simpler decryption), not just "didn't panic" — left open, M-effort.
  - **F7 narrowed, not closed:** added two permanent regression tests.
    (1) `encryptRandom` freshness — pins that repeated calls on the same
    key/message never produce the same ciphertext (kills the audit's own
    "m5" mutant, constant `r`); RED confirmed by temporarily hardcoding
    `sampleNonzeroLtN`'s return value (fails on the 2nd draw), GREEN
    restored. (2) a composite-factor rejection test — but the audit's own
    "m11" claim (that `fromPrimesImpl`'s `rem.eqlZero()` invertibility
    check, ~line 790, is "precisely the guard composite rejection relies
    on") turned out to be **REFUTED**: disabling that exact check and
    exhaustively re-running `fromPrimes` over all 64×63 ordered pairs of
    composites in [4, 99] produced a byte-identical accept/reject
    partition with the check on and off. Something else (most likely
    `bigModInverse`'s implicit `gcd = 1` check a few lines later) is doing
    the actual rejecting — not traced further. The new test pins the
    *observed* behavior (this class of composite factors is rejected), not
    the specific line. `m7` (Miller-Rabin round count untested against a
    weak witness), `m8` (`topBitsMatch` untested at its `generate` call
    site) and `m9`/`m10` ("test passes by the wrong route", not confirmed
    redundant the way `m1`/`m2`/`m16` were) remain open — each needs
    deliberately engineered adversarial values or PRNG streams, out of this
    session's budget.
  - **F10 closed:** its two components were (a) a numeric characterization
    of composite-factor garbage decryption, already documented
    qualitatively in SPEC.md and requiring no code change, and (b) the same
    "m11 is mutation-invisible" claim F7 addresses above — now refuted with
    evidence rather than left as an unverified audit assertion.
  - **F8 left open — question for the user**, not attempted: no minimum
    key-size floor on `PublicKey.fromBytes`/`SecretKey.fromBytes`/
    `fromPrimes` (unlike `rsa`'s 512-bit floor), but the module's own KATs
    use an 8-bit toy key (`kat_p = 11, kat_q = 17`) — a floor would need a
    test-only bypass or a rewritten KAT. See `A1/paillier.md`.
  - Touches `src/root.zig` again — same stale-ctgrind-pin note as the
    wave-3 entry above applies to these edits too.


- **2026-09-07** — The three byte-loader fuzz targets had never parsed a field. Every draw
  went through `fuzzedFieldBytes`, which opened with `smith.bytes(buf)` and then took its
  length from a ranged draw — and a ranged draw returns the range minimum once `bytes` has
  eaten the input, so the length was 0 for every field on every input. With no corpus
  either, the lane ran exactly one call per target: `PublicKey.fromBytes("", null)`,
  `SecretKey.fromBytes("", "", "")`, `Ciphertext.fromBytes(pk, "")`. ⛔ Two of the biases
  the helper existed for were dead for a second, independent reason: they hung on
  `smith.value(bool)` drawn *after* the byte draw, so the input was exhausted and the bool
  was false every time. The leading-zero run (`stripLeadingZeros`) never happened once, and
  `g_bytes` was `null` on every single run — `PublicKey.fromBytes`'s explicit-generator
  branch had **never executed**, and no corpus could have fixed that without changing the
  harness. The draw is now one `smith.slice`, an empty second frame means "standard
  generator `g = n+1`" so the seed decides, and both biases live in the corpus where they
  are reproducible: the boundary lengths are seeds sized by the same `boundaryLen` the dead
  knob used, and a leading-zero run is a seed with leading zeros. The positive seeds come
  from a real 512-bit key this module generates, because a `lambda` canonical mod `n²`
  beside a `mu` canonical mod `n` for the same `n` is not a shape any draw produces.
  Measured: 16/17, 10/12 and 7/8 seeds carry a non-empty first field where 0 did; 10, 6 and
  5 accepted, of which **2** went through the explicit-`g` branch, **4** distinct `n`
  bit-widths came back out, and **3** ciphertexts were non-zero. The last number is pinned
  rather than `accepted` because `stripLeadingZeros("")` is `""` and `Fe.fromBytes` reads
  that as zero — the empty input this target ran for ever is *accepted*.

- **2026-07-18** — Security audit: two findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Verified: Value-exact vs `phe`
  (python-paillier) 1.5.0. Toy key p=11,q=17: n_sq/λ/g/µ and concrete (m,r)→c
  cross-checked (`root.zig:1000,1026`, NOTICE).
- **2026-07-14** — New module: Paillier additively-homomorphic PKE (P. Paillier,
  EUROCRYPT 1999) over `std.crypto.ff`.
