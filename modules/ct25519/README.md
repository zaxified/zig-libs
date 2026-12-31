# ct25519

**What it is.** Scalar multiplication on Edwards25519 / Ristretto255 that is safe
to hand a **secret** scalar, because it does not branch on one.

**Status:** gap — the one thing `std.crypto.ecc` does not offer.

**The gap.** `std.crypto.ecc.Edwards25519.mul` (and `Ristretto255.mul`, a thin
wrapper over it) is internally constant-time — a 4-bit fixed window over a
16-entry table selected with `Fe.cMov`, 64 unconditional iterations whatever the
scalar — and then its `pcMul16` ladder ends with `try q.rejectIdentity()`. That
final line is a **branch on a scalar-derived value**, and because it makes the
function return an error union it is contagious: every caller must branch again,
and the idioms that follow (`catch continue`, `catch return error.X`,
`catch @panic(...)`) take visibly different amounts of work on the two paths.

`mul` here is std's own ladder with that trailing rejection removed. The neutral
element comes back as an ordinary **value**, the function has no error union at
all, and the control flow is identical for every scalar including zero. Same
algorithm, same table, same 64 iterations — the same cost, with the leak taken
out of the tail. When the scalar is *public* (a signature's `s`, a Fiat-Shamir
challenge a verifier replays) std's `mul`/`mulPublic`/`mulDoubleBasePublic` stay
the right call; this module is only for the secret side. "Faster" there is
modest, not categorical — measured on the base point, `mulPublic` was ~1.08× faster than
this module's then-ladder `mulBase` (48.6 µs vs the old ladder's 52.5 µs; `mulBase` now uses a comb) — the real reason to route a
public scalar through std is that this module refuses to have the error
union std's rejection would force on the caller, not raw speed.

**API.** `mul(p, s)` / `mulBase(s)` on `Edwards25519`, `mulRistretto(p, s)` /
`mulRistrettoBase(s)` on `Ristretto255` (for a secret scalar: `mulInto(out, p, s)` /
`mulRistrettoInto(out, p, s)` / `mulBaseInto(out, s)` / `mulRistrettoBaseInto(out, s)`,
which take the scalar by pointer and leave no copy of it in the caller's frame), `encodeRistretto(p)` /
`mulRistrettoBaseEncode(s)` for the 32 octets of a ristretto255 element (the bytes of std's `toBytes`,
constant-time, with the inverse square root on the fast field where the build has one; SPEC.md § P16), and `mulMultiRistretto(scalars,
points)` — `Σ s_i·P_i` for secret scalars by Straus's interleaving: one shared
chain of doublings instead of one ladder per term, constant-time in every
scalar, the same group element as summing `mulRistretto` (SPEC.md § B9).
`mulMulti(scalars, points)` is the same on raw `Edwards25519` points, equal to summing `mul`,
torsion components included — std's `Edwards25519.mulMulti` is variable-time.

**`X25519`** — `std.crypto.dh.X25519`'s shape (`KeyPair.generateDeterministic`/`generate`, `recoverPublicKey`, `scalarmult`, the lengths) with key generation on the comb plus the Edwards→Montgomery map, 2.36× std's ladder (21.8 vs 51.6 µs). Bit-exact with std (RFC 7748 §6.1 vectors, 512-seed differential); ctgrind target `x25519`. SPEC.md § "X25519 key generation on the comb".
`scalarmult` (the shared secret) is chosen at compile time from the build target, on an LLVM build: with BMI2 and ADX it runs AWS s2n-bignum's formally verified `curve25519_x25519` (x86-64 assembly, taken under MIT-0, which places no condition on source or binaries), on aarch64 with Advanced SIMD s2n-bignum's aarch64 `curve25519_x25519` (scalar+NEON, same licence; checked under qemu, speed not yet measured on arm64 hardware), with BMI2 alone the module's own 4×64-bit `mulx` ladder, and otherwise std's ladder. The x86-64 asm paths are faster than std's ladder in ReleaseFast (the aarch64 path is not measured yet). The card's Performance line and SPEC.md *Performance* carry the figures against libsodium and OpenSSL (see *Provenance* and `NOTICE`). Same signature and bytes as std's, `error.IdentityElement` included; held to std over RFC 7748 §5.2/§6.1, thousands of random and edge inputs per backend, and a field-level `u512` differential; the ctgrind `x25519` target covers the x86-64 paths (0 contexts in the module, positive controls fire; ctgrind does not run on aarch64). SPEC.md § P6, § P7, § P9, § P11, § P12, § P14.

**Stack use.** No allocation, no globals; the cost is stack. `mulMulti` and
`mulMultiRistretto` hold one Straus pass of up to 8 terms at a time: 8 x 16
`Edwards25519` tables = 21504 B (21 KiB) in `strausChunk`, however many points
you pass (more terms run in further passes); afterwards they burn 32 KiB of dead
stack (`msm_burn`; the body dirtied 28.5 KiB in ReleaseFast). `X25519.recoverPublicKey`
/`recoverPublicKeyInto` burn 16 KiB, `X25519.scalarmult` 4 KiB, `mul`/`mulRistretto`
16 KiB (`mul_burn`; the body dirtied 8.2 KiB), `mulBase`/`mulRistrettoBase`/`mulBaseEncode`/
`mulBaseEncode2`/`mulRistrettoBaseEncode` 4 KiB (`base_burn`; 2.4 KiB), `encodeRistretto` 4 KiB (`encode_burn`), `signEd25519`, `signEd25519Checked`, `Ed25519Signer.initInto`/`sign` 8 KiB (`sign_burn`; 5.5 KiB); in a build without the comb (`-Dprofile=small`) the fixed-base calls and signing run the ladder and burn 16 KiB. **Give a thread that calls them at least 64 KiB of free stack**, which
covers the 32 KiB burn plus the body's frames in the build `scripts/modtest` runs; a test
(`stack use: ...` in `src/stackprobe2_test.zig`) pins every figure above and runs the four
entry points in a 64 KiB thread. Embedded or coroutine stacks smaller than that need a
bigger one for these calls (the Straus tables are not sized by `points.len`).

**`mulBase`/`mulRistrettoBase` are a fixed-base comb, not the ladder.**
The base point would otherwise run the same 16-entry window ladder as any
point, spending 71 % of its time in 252 doublings. It uses the signed-radix-16
comb of Bernstein et al., "High-speed high-security signatures" §4 (ref10's
`ge_scalarmult_base`): a comptime 32×8 table, 64 additions and 4 doublings. On
x86-64 with BMI2 and the LLVM backend the comb runs on the 4×64 field with
signed radix-32 digits instead (26×16 affine table, 52 mixed additions and 5
doublings; SPEC.md § P8), and the build option `ct25519-base-comb=false` drops
the comb for `mul`'s ladder over the base table (SPEC.md § Build options). Every
variant is constant-time in `s`, reads all 256 bits and is total — one extra
always-performed add of `2^256·B` covers the recoding carry that ref10 avoids by
requiring `s < 2^255`. This is a deliberate exception to "never a new
algorithm", taken on evidence: four pieces of it are in [SPEC.md](SPEC.md) § C3.
`mul(Edwards25519.basePoint, s)` stays on the ladder and is the reference the
comb is tested against. `src/bench.zig` re-runs the comb-against-ladder pairs
(`CT25519_BENCH=1 scripts/modtest ct25519 -Doptimize=ReleaseFast`).

**`s` is used as-is: all 256 bits are read, not just the low 253.** There is
no clamping and no reduction mod the group order `L`, exactly like std's own
`mul`. A caller that needs `s mod L` must reduce first
(`scalar.reduce`/`reduce64`). An unreduced `s` above `L` still produces a
result — but one that only this module and std agree on; libsodium's
`crypto_scalarmult_ed25519*_noclamp` assumes `s < 2^255` and diverges on
every scalar with bit 255 set (measured: 995/995 on a random sample). Every
consumer in this repo already reduces or clamps its scalar; this is a trap
for a future sixth one, not a defect in the ones here today.

**Deliberately absent:** any rejection of the output (that is the point) and any
`WeakPublicKey` check on the input point (a second error union, over a *public*
value). The caller validates the point. ristretto255 is a prime-order group, so
for a validated non-identity `P` the product `s·P` is the identity **iff
`s ≡ 0 (mod L)`** — a degenerate local secret, never something a peer can
induce. Protocol rules of the form "the shared secret MUST NOT be the identity"
are discharged by that argument rather than by a runtime branch on secret data.

**Consumers:** `voprf` (OPRF blind, `skS`, POPRF tweak, DLEQ nonce), `opaque`
(3DH), `signal` (XEdDSA key/nonce), `bulletproofs` (witness + blinding scalars,
and the finding that started this), `ecvrf` (the VRF proof's five secret-scalar
multiplications).

**Anchors.** Bit-exact against `std`'s `Edwards25519.mul`/`Ristretto255.mul` on
base and non-base points over deterministic pseudorandom scalars; RFC 8032 §7.1
TEST 1/TEST 2 public keys re-derived as `[clamp(SHA-512(sk)[0..32])]B`
byte-exactly; the two scalars std refuses (`s = 0`, `s = L`) pinned to the
neutral element as a value; the inputs std refuses outright (the identity, an
order-8 torsion point) checked against repeated addition; all 256 scalar bits
checked against a doubling chain; and scalar-additivity `(a+b)·B == a·B + b·B`
as a std-independent property over the window seams.

**The test suite is not the constant-time oracle.** A secret-dependent branch
that changes no output byte passes every test here — demonstrated, not
assumed. The property this module is named after is checked by a ctgrind-style
valgrind run — `scripts/checks/ctgrind.sh ct25519` builds and runs it — and
[SPEC.md](SPEC.md) carries the full control table, the two flags without
which it silently reports a false clean, and the limits of the claim. Read it
before trusting a green `zig build test-ct25519`.

Provenance: clean-room re-derivation of the fixed-window ladder in Zig's own
`std/crypto/25519/edwards25519.zig` (MIT, part of Zig itself) with the trailing
identity rejection removed — the algorithm is the textbook 4-bit fixed-window
scalar multiplication. The fixed-base comb follows the published description
in Bernstein, Duif, Lange, Schwabe, Yang, "High-speed high-security
signatures" (J. Cryptogr. Eng. 2012) §4; its table is generated at comptime
from std's point operations, not copied from any implementation's table. The
X25519 shared-secret field core is written from RFC 7748 §5 and the
published 4×64-bit representation (Oliveira et al., "How to (pre-)compute a
ladder", SAC 2017; Nath & Sarkar, IACR ePrint 2018/985). **Exceptions:**
the ADX squaring `fe64.sq_adx` is fiat-crypto's CryptOpt-generated assembly,
taken under the BSD-1-Clause option of its `MIT OR Apache-2.0 OR BSD-1-Clause`
licence. That licence conditions source redistribution only; a binary carries
no notice. `NOTICE` holds the copyright notice and what was changed. No other
third-party source was ported, apart from the X25519 shared secret on BMI2+ADX
targets: `src/s2n_x25519.zig` is AWS s2n-bignum's `curve25519_x25519` assembly
(`Apache-2.0 OR ISC OR MIT-0`, taken under MIT-0: no condition at all), generated
by `tools/port_s2n_x25519.py` from a pinned commit without changing an
instruction (SPEC.md § P12), and its aarch64 twin `src/s2n_x25519_arm64.zig` from
`tools/port_s2n_x25519_arm64.py` (same commit and licence choice, SPEC.md § P14). Until 2026-12-04 the squaring and the
ladder-step order came from OpenSSL (Apache-2.0); neither remains (SPEC.md § P11). The benchmark driver
`tools/c_bench/foreign_bench.c` is generated by our own tooling: our own code
that runs libsodium and OpenSSL as black-box oracles for timing; no third-party
code or data is reproduced there. The tests' vectors in
`src/verify_vectors.zig` are Wycheproof's and ed25519-speccheck's (Apache-2.0, `NOTICE`).
