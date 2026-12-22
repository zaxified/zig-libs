// SPDX-License-Identifier: MIT

//! ipa — the Inner-Product Argument (Bulletproofs §3, Bünz, Bootle, Boneh,
//! Poelstra, Wuille, Maxwell, "Bulletproofs: Short Proofs for Confidential
//! Transactions and More", IEEE S&P 2018): a logarithmic-size
//! zero-knowledge argument that a prover knows vectors `a`, `b` (length
//! `n`, a power of two) satisfying
//!
//! ```text
//! P = <a, G_vec> + <b, H_vec> + <a, b>*Q
//! ```
//!
//! for public generator vectors `G_vec`/`H_vec` (length `n`), a public
//! point `Q`, and a public point `P` — without revealing `a`/`b` beyond
//! their (already public, via `P`) inner product `<a,b>`.
//! `rangeproof.zig`'s range proof reduces its final check to exactly this
//! statement (see its own module doc comment) — this file's
//! `proveIpa`/`verifyIpa` is the shared "vector relation" argument BOTH
//! the range proof, and any future Bulletproofs-family protocol added to
//! this module, would call into.
//!
//! **THE FABLE CORE — implemented.** `proveIpa`/`verifyIpa` below carry
//! the genuinely hard
//! cryptographic content of the whole `bulletproofs` module: a
//! recursive, `log2(n)`-round vector-folding argument whose soundness
//! rests on the discrete-log assumption over Ristretto255 and whose
//! zero-knowledge property rests on each round's Fiat-Shamir challenge
//! being drawn AFTER that round's commitments are fixed (enforced by
//! `transcript.zig`'s append-then-challenge ordering). Every OTHER piece
//! here — the `InnerProductProof` struct, its byte codec, and the
//! round-count/length preconditions checked at the top of each stub — is
//! REAL, not stubbed.
//!
//! ## Protocol (§3.1, "Improving the Efficiency" — the recursive
//! logarithmic-round version; NOT §3's naive un-folded 2n-round opening)
//!
//! Setup: `n` a power of two, `g_vec`/`h_vec` length-`n` generator
//! vectors, `q` a generator such that no party knows any `log_q(g_i)`/
//! `log_q(h_i)` (the range-proof caller derives `q` from ITS OWN
//! transcript challenge — see `rangeproof.zig`), `p` the public
//! commitment, `a`/`b` the prover's secret length-`n` witness vectors
//! with `p = <a,g_vec> + <b,h_vec> + <a,b>*q`.
//!
//! One ROUND, repeated `log2(n)` times (`n'` = the current half-length,
//! starting at `n/2` and halving each round):
//!
//! 1. Split `a = a_lo || a_hi`, `b = b_lo || b_hi`, `g_vec = g_lo || g_hi`,
//!    `h_vec = h_lo || h_hi` — each half length `n'`.
//! 2. Prover computes (via `scalarvec.innerProduct`/`multiScalarMul`):
//!    ```text
//!    c_L = <a_lo, b_hi>
//!    c_R = <a_hi, b_lo>
//!    L = <a_lo, g_hi> + <b_hi, h_lo> + c_L*q
//!    R = <a_hi, g_lo> + <b_lo, h_hi> + c_R*q
//!    ```
//!    and appends `L`/`R` to the proof's `l_vec`/`r_vec`.
//! 3. Both sides: `transcript.appendPoint("L", L); transcript
//!    .appendPoint("R", R);` then `u = transcript.challengeScalar("u")`
//!    — MUST be nonzero (negligible probability of `u == 0`, but a
//!    correct implementation must not divide by zero if it ever is —
//!    same defensive posture as `bip340.sign`'s `k0 == 0` check).
//! 4. Prover folds the witness (using the scalar field's
//!    multiplicative-inverse, `u^{-1}`, via
//!    `Ristretto255.scalar.Scalar.fromBytes(u).invert().toBytes()`):
//!    ```text
//!    a' = a_lo*u + a_hi*u^{-1}
//!    b' = b_lo*u^{-1} + b_hi*u
//!    ```
//!    Both sides fold the generators identically (the verifier needs
//!    this to recompute the final check without ever seeing `a`/`b`):
//!    ```text
//!    g'_i = g_lo_i*u^{-1} + g_hi_i*u   (per-index EC point combination)
//!    h'_i = h_lo_i*u       + h_hi_i*u^{-1}
//!    ```
//! 5. Recurse with `(a', b', g', h', n')` until `n' == 1`: the FINAL
//!    round sends the two remaining scalars directly as
//!    `InnerProductProof.a`/`.b` instead of another `L`/`R` pair.
//!
//! Verifier (`verifyIpa`): does not have `a`/`b`, but reproduces every
//! `u_i` by replaying the SAME transcript operations against the proof's
//! own `l_vec`/`r_vec` (L/R MUST be appended before deriving `u` —
//! Fiat-Shamir), folds `g_vec`/`h_vec` down to two single points exactly
//! as the prover did, and checks the single final equation
//!
//! ```text
//! P + sum_i (u_i^2 * L_i + u_i^{-2} * R_i) == a*g_final + b*h_final + (a*b)*q
//! ```
//!
//! (the "single multi-exponentiation" form — §3.1's own optimization:
//! rather than recursively reconstructing a shrinking `P'` round by
//! round, the verifier can equivalently fold the ORIGINAL `P` by the
//! accumulated `u_i^{2}`/`u_i^{-2}` factors and fold the ORIGINAL
//! `g_vec`/`h_vec` by explicit per-index products of `u_j^{±1}`, checking
//! everything in one multi-scalar multiplication. A real implementation
//! SHOULD use this form for performance; the round-by-round fold above is
//! mathematically identical and simpler to state/implement first — either
//! is an acceptable `verifyIpa` implementation). Accept iff the equation
//! holds (`Ristretto255.equivalent`); reject (return `false`) otherwise —
//! NEVER panic on a malformed/adversarial `proof` in the FINAL
//! implementation (only length/struct-shape is checked by the codec;
//! anything else is simply "does not satisfy the equation").
//!
//! Soundness/zero-knowledge: §3 Theorem 1 (soundness, via a
//! `log(n)`-special-soundness/rewinding argument over the discrete-log
//! relation problem) and §3's honest-verifier zero-knowledge argument
//! (Fiat-Shamir removes interactivity at the cost of the random-oracle
//! model). No independent re-derivation of the security proof is
//! attempted here — this module matches the paper's algorithm exactly,
//! per CONVENTIONS.md's "model after a proven implementation" directive,
//! and leans on the paper's own proof.
//!
//! Provenance: see NOTICE. Cross-referenced against
//! dalek-cryptography/bulletproofs's `inner_product_proof.rs` for the
//! SHAPE of the recursive fold (which of `u`/`u^{-1}` multiplies which
//! half) — no source ported.

const std = @import("std");
const Ristretto255 = std.crypto.ecc.Ristretto255;
const scalar = Ristretto255.scalar;
const transcript_mod = @import("transcript.zig");
const Transcript = transcript_mod.Transcript;
const scalarvec = @import("scalarvec.zig");

/// `p*s` via the branch-free constant-time ladder `scalarvec.mulCt`, which
/// returns the identity element as a VALUE where `Ristretto255.mul` would
/// raise `error.IdentityElement` (i.e. when `s == 0 mod L`). Using it here
/// rather than `p.mul(s) catch identity` keeps the fold's timing
/// independent of the secret challenge/witness scalars — audit finding F2.
fn mulOrIdentity(p: Ristretto255, s: [32]u8) Ristretto255 {
    return scalarvec.mulCt(p, s);
}

/// `s^{-1} (mod L)` via std's expanded-scalar exponentiation chain.
/// `invert(0) == 0` (std's documented behavior) — there is no literal
/// division anywhere, so a (negligible-probability) zero challenge cannot
/// crash prover or verifier; it merely yields a proof that does not
/// verify (the defensive posture the module doc comment's step 3 asks
/// for).
fn invertScalar(s: [32]u8) [32]u8 {
    const inv = scalar.Scalar.fromBytes(s).invert();
    return inv.toBytes();
}

/// The label a caller SHOULD start a fresh `Transcript` with when using
/// the IPA standalone (not as a range-proof sub-step, where
/// `rangeproof.transcript_domain`'s already-started transcript is reused
/// directly instead — see `rangeproof.zig`'s step 9).
pub const transcript_domain = "bulletproofs/ipa/v1";

/// A completed Inner-Product Argument proof: one `(L, R)` pair per fold
/// round (`log2(n)` rounds total) plus the final folded scalar pair
/// `(a, b)`.
pub const InnerProductProof = struct {
    /// One `L` per fold round.
    l_vec: []Ristretto255,
    /// One `R` per fold round, `r_vec.len == l_vec.len`.
    r_vec: []Ristretto255,
    /// The final, length-1 folded `a`.
    a: [32]u8,
    /// The final, length-1 folded `b`.
    b: [32]u8,

    pub fn deinit(self: InnerProductProof, allocator: std.mem.Allocator) void {
        allocator.free(self.l_vec);
        allocator.free(self.r_vec);
    }

    pub const ToBytesError = error{ InvalidEncoding, OutOfMemory };

    /// `(L_i(32) || R_i(32)) * rounds || a(32) || b(32)` — dalek's
    /// `InnerProductProof::to_bytes`. The round count is implied by the
    /// length. A hand-built proof whose `l_vec` and `r_vec` differ in length
    /// has no encoding: `error.InvalidEncoding`.
    pub fn toBytesAlloc(self: InnerProductProof, allocator: std.mem.Allocator) ToBytesError![]u8 {
        if (self.l_vec.len != self.r_vec.len) return error.InvalidEncoding;
        const rounds = self.l_vec.len;
        const out = try allocator.alloc(u8, rounds * 64 + 64);
        var off: usize = 0;
        for (self.l_vec, self.r_vec) |l, r| {
            out[off..][0..32].* = l.toBytes();
            off += 32;
            out[off..][0..32].* = r.toBytes();
            off += 32;
        }
        out[off..][0..32].* = self.a;
        off += 32;
        out[off..][0..32].* = self.b;
        off += 32;
        return out;
    }

    pub const FromBytesError = error{ InvalidEncoding, OutOfMemory };

    /// Inverse of `toBytesAlloc`, with dalek's `from_bytes` length rules:
    /// a whole number of 32-byte elements, an even number of them, at least
    /// the two final scalars, fewer than 32 rounds. Points are decoded here
    /// (dalek defers that to verification; a non-canonical point is
    /// rejected either way).
    pub fn fromBytesAlloc(allocator: std.mem.Allocator, bytes: []const u8) FromBytesError!InnerProductProof {
        if (bytes.len % 32 != 0) return error.InvalidEncoding;
        const elements = bytes.len / 32;
        if (elements < 2 or (elements - 2) % 2 != 0) return error.InvalidEncoding;
        const rounds = (elements - 2) / 2;
        if (rounds >= 32) return error.InvalidEncoding;

        const l_vec = try allocator.alloc(Ristretto255, rounds);
        errdefer allocator.free(l_vec);
        const r_vec = try allocator.alloc(Ristretto255, rounds);
        errdefer allocator.free(r_vec);

        var off: usize = 0;
        for (l_vec, r_vec) |*l, *r| {
            l.* = Ristretto255.fromBytes(bytes[off..][0..32].*) catch return error.InvalidEncoding;
            off += 32;
            r.* = Ristretto255.fromBytes(bytes[off..][0..32].*) catch return error.InvalidEncoding;
            off += 32;
        }
        // Audit finding B1: the two POINTS above are checked for canonical
        // encoding by `Ristretto255.fromBytes` (it rejects `p + k*(2^255-19)`
        // reductions), but these two raw SCALARS were not -- `a`/`b` never
        // enter the transcript (they are the protocol's LAST values, sent
        // and immediately checked, never bound by a prior challenge), so
        // `a` and `a + k*L` (for any of the ~16 values of `k` with
        // `a + k*L < 2^256`) decode to the same accepted proof under a
        // DIFFERENT wire encoding -- 256 accepted byte-for-byte-distinct
        // encodings of one logical proof (16 `a`-variants x 16
        // `b`-variants), measured via exhaustive search over `k`. Rejecting
        // non-canonical scalars here closes it at the codec boundary, the
        // same place the point check already lives.
        const a = bytes[off..][0..32].*;
        scalar.rejectNonCanonical(a) catch return error.InvalidEncoding;
        off += 32;
        const b = bytes[off..][0..32].*;
        scalar.rejectNonCanonical(b) catch return error.InvalidEncoding;
        off += 32;

        return .{ .l_vec = l_vec, .r_vec = r_vec, .a = a, .b = b };
    }
};

/// dalek's `innerproduct_domain_sep(n)`.
fn appendDomainSep(transcript: *Transcript, n: usize) void {
    transcript.appendMessage("dom-sep", "ipp v1");
    transcript.appendU64("n", n);
}

pub const IpaError = error{
    LengthMismatch,
    NotPowerOfTwo,
    OutOfMemory,
};

/// **FABLE CORE — implemented.** See the module doc comment for the exact
/// per-round construction and recursion base case (Bulletproofs §3.1's
/// recursive logarithmic fold, implemented iteratively in place).
pub fn proveIpa(
    allocator: std.mem.Allocator,
    transcript: *Transcript,
    g_vec: []const Ristretto255,
    h_vec: []const Ristretto255,
    q: Ristretto255,
    a_in: []const [32]u8,
    b_in: []const [32]u8,
) IpaError!InnerProductProof {
    if (a_in.len != b_in.len or a_in.len != g_vec.len or g_vec.len != h_vec.len) return error.LengthMismatch;
    if (a_in.len == 0 or !std.math.isPowerOfTwo(a_in.len)) return error.NotPowerOfTwo;

    const rounds: usize = std.math.log2_int(usize, a_in.len);

    // dalek's `innerproduct_domain_sep(n)`.
    appendDomainSep(transcript, a_in.len);

    // Working copies — each round folds in place, halving the live prefix.
    // `a`/`b` are the secret witness: best-effort zeroed before free (the
    // fold arithmetic itself runs on std's constant-time scalar limbs; see
    // the constant-time note in this function's report/commit trail).
    const a = try allocator.dupe([32]u8, a_in);
    defer {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(a));
        allocator.free(a);
    }
    const b = try allocator.dupe([32]u8, b_in);
    defer {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(b));
        allocator.free(b);
    }
    const g = try allocator.dupe(Ristretto255, g_vec);
    defer allocator.free(g);
    const h = try allocator.dupe(Ristretto255, h_vec);
    defer allocator.free(h);

    const l_out = try allocator.alloc(Ristretto255, rounds);
    errdefer allocator.free(l_out);
    const r_out = try allocator.alloc(Ristretto255, rounds);
    errdefer allocator.free(r_out);

    var n = a_in.len;
    var round: usize = 0;
    while (n > 1) : (round += 1) {
        const half = n / 2;
        const a_lo = a[0..half];
        const a_hi = a[half..n];
        const b_lo = b[0..half];
        const b_hi = b[half..n];
        const g_lo = g[0..half];
        const g_hi = g[half..n];
        const h_lo = h[0..half];
        const h_hi = h[half..n];

        // Step 2: cross inner products + the round's L/R commitments.
        // Halves are equal-length by construction — LengthMismatch is
        // unreachable.
        const c_l = scalarvec.innerProduct(a_lo, b_hi) catch unreachable;
        const c_r = scalarvec.innerProduct(a_hi, b_lo) catch unreachable;
        const l_pt = (scalarvec.multiScalarMul(a_lo, g_hi) catch unreachable)
            .add(scalarvec.multiScalarMul(b_hi, h_lo) catch unreachable)
            .add(mulOrIdentity(q, c_l));
        const r_pt = (scalarvec.multiScalarMul(a_hi, g_lo) catch unreachable)
            .add(scalarvec.multiScalarMul(b_lo, h_hi) catch unreachable)
            .add(mulOrIdentity(q, c_r));

        l_out[round] = l_pt;
        r_out[round] = r_pt;

        // Step 3: Fiat-Shamir — L/R are bound BEFORE u is drawn.
        transcript.appendPoint("L", l_pt);
        transcript.appendPoint("R", r_pt);
        const u = transcript.challengeScalar("u");
        const u_inv = invertScalar(u);

        // Step 4: fold. Every write lands in the lo half at index i and
        // every read of index i happens before that write, so folding in
        // place is safe:
        //   a' = a_lo*u      + a_hi*u^{-1}
        //   b' = b_lo*u^{-1} + b_hi*u
        //   g' = g_lo*u^{-1} + g_hi*u
        //   h' = h_lo*u      + h_hi*u^{-1}
        for (0..half) |i| {
            a[i] = scalar.add(scalar.mul(a_lo[i], u), scalar.mul(a_hi[i], u_inv));
            b[i] = scalar.add(scalar.mul(b_lo[i], u_inv), scalar.mul(b_hi[i], u));
            g[i] = mulOrIdentity(g_lo[i], u_inv).add(mulOrIdentity(g_hi[i], u));
            h[i] = mulOrIdentity(h_lo[i], u).add(mulOrIdentity(h_hi[i], u_inv));
        }
        n = half;
    }

    // Step 5 base case: the two remaining scalars ARE the proof tail.
    return .{ .l_vec = l_out, .r_vec = r_out, .a = a[0], .b = b[0] };
}

/// **FABLE CORE — implemented.** See the module doc comment for the
/// fold-and-check equation (the single-multi-exponentiation form). Never
/// panics on a malformed/adversarial `proof` — every structural mismatch
/// or failed equation simply returns `false`.
///
/// ⚠ Fiat–Shamir binding is the caller's. The challenges come from
/// `transcript` as handed in; this function absorbs only its domain
/// separator, `n` and each round's `L`/`R` — never `p`, `q` or the
/// generators. A direct caller MUST absorb the statement (`p`, `q`, and
/// whatever fixes `g_vec`/`h_vec`) into `transcript` before the call, and
/// `proveIpa`'s caller the same before its call; otherwise the challenges do
/// not depend on the statement, the weak Fiat–Shamir of Bernhard, Pereira
/// and Warinschi ("How not to prove yourself", ASIACRYPT 2012), and a proof
/// can be fitted to a `p` chosen afterwards. `rangeproof` does this: `V`,
/// `A`, `S`, `T1`, `T2`, `t_x`, `t_x_blinding` and `e_blinding` are in the
/// transcript before the call, and `p` and `q = w·B` are computed from them
/// and from the challenges drawn after them — the way dalek's
/// `InnerProductProof` relies on its parent protocol's transcript.
pub fn verifyIpa(
    transcript: *Transcript,
    g_vec: []const Ristretto255,
    h_vec: []const Ristretto255,
    q: Ristretto255,
    p: Ristretto255,
    proof: InnerProductProof,
) bool {
    const sides = equationSides(transcript, g_vec, h_vec, null, q, p, proof) orelse return false;
    return sides.lhs.equivalent(sides.rhs);
}

/// The two sides of `verifyIpa`'s final equation, exactly as computed. The
/// proof is accepted iff `lhs.equivalent(rhs)`.
pub const EquationSides = struct {
    lhs: Ristretto255,
    rhs: Ristretto255,
};

/// The body of `verifyIpa`, generalised by one optional argument (audit
/// finding B8). With `h_scale == null` it is `verifyIpa` itself. With
/// `h_scale` set, it verifies against the IMPLICIT generators
/// `h'_i = h_scale[i] * h_vec[i]` without ever materialising them: the only
/// place `h_vec` enters is the final MSM, where each coefficient `c_i` is
/// replaced by `c_i * h_scale[i]` — the identity `(c*s)*H == c*(s*H)`, which
/// is exact in Ristretto255's prime-order group for EVERY scalar, zero
/// included. `rangeproof.verify` passes `h_scale[i] = y^{-i}` this way instead
/// of `n` constant-time ladders building `h'` (measured 63 % of its time at
/// n=64; there is nothing secret in `y` or `H_i`).
///
/// Returns `null` on a structural mismatch or scratch-allocation failure —
/// both are rejections. Public-data path: variable-time by design.
pub fn equationSides(
    transcript: *Transcript,
    g_vec: []const Ristretto255,
    h_vec: []const Ristretto255,
    h_scale: ?[]const [32]u8,
    q: Ristretto255,
    p: Ristretto255,
    proof: InnerProductProof,
) ?EquationSides {
    const n = g_vec.len;
    if (h_vec.len != n or n == 0 or !std.math.isPowerOfTwo(n)) return null;
    if (h_scale) |hs| if (hs.len != n) return null;
    const rounds: usize = std.math.log2_int(usize, n);
    if (proof.l_vec.len != rounds or proof.r_vec.len != rounds) return null;

    // `rounds <= 63` always (n fits in a usize), so a fixed stack array
    // keeps this verifier allocation-free (its signature has no
    // allocator).
    var u: [64][32]u8 = undefined;
    var u_inv: [64][32]u8 = undefined;
    if (!replayChallenges(transcript, n, proof, &u, &u_inv)) return null;

    // §3.1's single-multi-exponentiation form: rather than folding a
    // shrinking P' round by round, fold the ORIGINAL generators by the
    // accumulated per-index challenge products `s_i` (`challengeProducts`)
    // and check
    //   <a*s, G> + <b*s^{-1}, H> + (a*b)*Q
    //     == P + sum_j (u_j^2 * L_j + u_j^{-2} * R_j).
    //
    // This whole multi-exponentiation is over PUBLIC data (the proof, the
    // public generators/Q/P, and the challenges replayed from the proof), so
    // it uses the VARTIME Pippenger MSM (`multiScalarMulVartime`) — the
    // standard verifier speed-up. (The prover's MSMs are over secret
    // witness scalars and stay constant-time; see `proveIpa`.)
    //
    // The verifier has no allocator by signature, so this scratch comes from
    // the page allocator and every failure — including OOM — returns null,
    // i.e. rejects (fail-closed), never panics; all of it is public, so no constant-time
    // concern applies (matching `rangeproof.verify`).
    const alloc = std.heap.page_allocator; // global-alloc-ok: verifier is allocator-less by signature; scratch only, fail-closed on OOM (see doc comment above)

    const s = challengeProducts(alloc, u[0..rounds], u_inv[0..rounds], n) orelse return null;
    defer alloc.free(s);

    // lhs = <a*s, G> + <b*s^{-1}, H> + (a*b)*Q as one (2n+1)-term MSM.
    const terms = 2 * n + 1;
    const msm_scalars = alloc.alloc([32]u8, terms) catch return null;
    defer alloc.free(msm_scalars);
    const msm_points = alloc.alloc(Ristretto255, terms) catch return null;
    defer alloc.free(msm_points);
    for (0..n) |i| {
        msm_scalars[i] = scalar.mul(proof.a, s[i]);
        msm_points[i] = g_vec[i];
        const b_s = scalar.mul(proof.b, s[n - 1 - i]);
        // B8: the implicit generator h'_i = h_scale[i]*H_i enters as a
        // coefficient factor on the unscaled H_i (see this function's doc).
        msm_scalars[n + i] = if (h_scale) |hs| scalar.mul(b_s, hs[i]) else b_s;
        msm_points[n + i] = h_vec[i];
    }
    msm_scalars[2 * n] = scalar.mul(proof.a, proof.b);
    msm_points[2 * n] = q;
    const lhs = scalarvec.multiScalarMulVartime(msm_scalars, msm_points) catch return null;

    // rhs = P + sum_j (u_j^2 * L_j + u_j^{-2} * R_j) — only 2*rounds terms
    // (logarithmic in n), so a plain accumulation is already cheap.
    var rhs = p;
    for (0..rounds) |j| {
        rhs = rhs.add(mulOrIdentity(proof.l_vec[j], scalar.mul(u[j], u[j])));
        rhs = rhs.add(mulOrIdentity(proof.r_vec[j], scalar.mul(u_inv[j], u_inv[j])));
    }

    return .{ .lhs = lhs, .rhs = rhs };
}

/// Replays the verifier's half of the IPA transcript — the domain separator,
/// then per round `L`, `R` (identity refused, as dalek does) and the
/// challenge `u` — writing `u_j` and `u_j^{-1}` for the `log2(n)` rounds.
/// `false` on an identity `L`/`R`. Shared by `equationSides` and
/// `rangeproof.verifyBatch`, so the two cannot drift apart. The caller has
/// checked `proof.l_vec.len == proof.r_vec.len == log2(n)`.
pub fn replayChallenges(
    transcript: *Transcript,
    n: usize,
    proof: InnerProductProof,
    u: *[64][32]u8,
    u_inv: *[64][32]u8,
) bool {
    appendDomainSep(transcript, n);
    for (0..proof.l_vec.len) |j| {
        transcript.validateAndAppendPoint("L", proof.l_vec[j]) catch return false;
        transcript.validateAndAppendPoint("R", proof.r_vec[j]) catch return false;
        u[j] = transcript.challengeScalar("u");
        u_inv[j] = invertScalar(u[j]);
    }
    return true;
}

/// The per-index challenge products of §3.1's single-MSM check, `n` of them:
///   s_i = prod_j u_j^{+1 if bit (rounds-1-j) of i is 1, else -1}
/// (round j consumes index bit rounds-1-j: round 0 splits on the TOP bit).
/// Computed the O(n) incremental way (dalek's trick) instead of an
/// O(n·log n) per-index loop: `s_0 = prod_j u_j^{-1}`, and setting the
/// highest bit of an index multiplies by the corresponding `u_j^2`. The
/// inverse product needs no inversion: bit-complementing the index inverts
/// every factor, so `s_i^{-1} = s_{n-1-i}`. Caller frees; `null` on OOM.
pub fn challengeProducts(
    alloc: std.mem.Allocator,
    u: []const [32]u8,
    u_inv: []const [32]u8,
    n: usize,
) ?[][32]u8 {
    const rounds = u.len;
    var allinv = scalarvec.one;
    for (u_inv) |ui| allinv = scalar.mul(allinv, ui);
    const s = alloc.alloc([32]u8, n) catch return null;
    s[0] = allinv;
    for (1..n) |i| {
        const lg = std.math.log2_int(usize, i); // floor(log2 i), i >= 1
        const k = @as(usize, 1) << @intCast(lg);
        const jj = rounds - 1 - lg;
        const u_sq = scalar.mul(u[jj], u[jj]);
        s[i] = scalar.mul(s[i - k], u_sq);
    }
    return s;
}

// ── tests (codec + mechanical preconditions — REAL, ungated) ───────────────

fn fakeProof(allocator: std.mem.Allocator, rounds: usize) !InnerProductProof {
    const l_vec = try allocator.alloc(Ristretto255, rounds);
    errdefer allocator.free(l_vec);
    const r_vec = try allocator.alloc(Ristretto255, rounds);
    errdefer allocator.free(r_vec);
    var g = Ristretto255.basePoint;
    for (l_vec, r_vec) |*l, *r| {
        l.* = g;
        g = g.dbl();
        r.* = g;
        g = g.dbl();
    }
    return .{
        .l_vec = l_vec,
        .r_vec = r_vec,
        .a = [_]u8{7} ++ @as([31]u8, @splat(0)),
        .b = [_]u8{9} ++ @as([31]u8, @splat(0)),
    };
}

test "InnerProductProof: byte round-trip, rounds=3" {
    const proof = try fakeProof(std.testing.allocator, 3);
    defer proof.deinit(std.testing.allocator);

    const bytes = try proof.toBytesAlloc(std.testing.allocator);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 3 * 64 + 64), bytes.len);

    const back = try InnerProductProof.fromBytesAlloc(std.testing.allocator, bytes);
    defer back.deinit(std.testing.allocator);

    try std.testing.expectEqual(proof.l_vec.len, back.l_vec.len);
    for (proof.l_vec, back.l_vec) |a, b| try std.testing.expect(a.equivalent(b));
    for (proof.r_vec, back.r_vec) |a, b| try std.testing.expect(a.equivalent(b));
    try std.testing.expectEqualSlices(u8, &proof.a, &back.a);
    try std.testing.expectEqualSlices(u8, &proof.b, &back.b);
}

test "InnerProductProof: byte round-trip, rounds=0 (n=1 base case)" {
    const proof = try fakeProof(std.testing.allocator, 0);
    defer proof.deinit(std.testing.allocator);
    const bytes = try proof.toBytesAlloc(std.testing.allocator);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqual(@as(usize, 64), bytes.len);
    const back = try InnerProductProof.fromBytesAlloc(std.testing.allocator, bytes);
    defer back.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &proof.a, &back.a);
    try std.testing.expectEqualSlices(u8, &proof.b, &back.b);
}

test "InnerProductProof.fromBytesAlloc: rejects truncated / wrong-length input" {
    const proof = try fakeProof(std.testing.allocator, 2);
    defer proof.deinit(std.testing.allocator);
    const bytes = try proof.toBytesAlloc(std.testing.allocator);
    defer std.testing.allocator.free(bytes);

    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, bytes[0 .. bytes.len - 1]));
    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, bytes[0..2]));
    // Whole elements but an odd count: one L without its R.
    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, bytes[32..]));

    var too_long = try std.testing.allocator.alloc(u8, bytes.len + 1);
    defer std.testing.allocator.free(too_long);
    @memcpy(too_long[0..bytes.len], bytes);
    too_long[bytes.len] = 0;
    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, too_long));
}

test "InnerProductProof.fromBytesAlloc: rejects a non-canonical point encoding" {
    const proof = try fakeProof(std.testing.allocator, 1);
    defer proof.deinit(std.testing.allocator);
    const bytes = try proof.toBytesAlloc(std.testing.allocator);
    defer std.testing.allocator.free(bytes);

    var corrupt = try std.testing.allocator.dupe(u8, bytes);
    defer std.testing.allocator.free(corrupt);
    // All-0xff is not a valid canonical Ristretto255 encoding.
    @memset(corrupt[0..32], 0xff);
    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, corrupt));
}

test "InnerProductProof.fromBytesAlloc: rejects non-canonical a/b scalars (audit B1: wire malleability)" {
    // rounds=0: no L/R points in the wire layout, so `a` is the first 32
    // bytes and `b` the next 32 -- mutating those two
    // fixed offsets touches only the SCALAR fields, not a point encoding.
    const proof = try fakeProof(std.testing.allocator, 0);
    defer proof.deinit(std.testing.allocator);
    const bytes = try proof.toBytesAlloc(std.testing.allocator);
    defer std.testing.allocator.free(bytes);

    // `L` = the scalar field order (`Ristretto255.scalar`'s `L`), added to
    // the honest `a`/`b` bytes with a 32-bit little-endian add (no modular
    // reduction) -- reproduces one of the ~16 non-canonical re-encodings
    // the audit's `count.zig` found accepted (16 a-variants x 16
    // b-variants = 256 total, since `2^256 / L ~= 16`).
    const l_bytes = [_]u8{
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0,    0,    0,    0,    0,    0,    0,    0,
        0,    0,    0,    0,    0,    0,    0,    0x10,
    };

    var mutated_a = try std.testing.allocator.dupe(u8, bytes);
    defer std.testing.allocator.free(mutated_a);
    addLittleEndian(mutated_a[0..32], l_bytes);
    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, mutated_a));

    var mutated_b = try std.testing.allocator.dupe(u8, bytes);
    defer std.testing.allocator.free(mutated_b);
    addLittleEndian(mutated_b[32..64], l_bytes);
    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, mutated_b));

    // Positive control: the untampered encoding must still decode.
    const back = try InnerProductProof.fromBytesAlloc(std.testing.allocator, bytes);
    back.deinit(std.testing.allocator);
}

/// `out += addend`, both 32-byte little-endian, ignoring the final carry
/// (this module's scalars are always < 2^256 by representation, and the
/// test above only needs the low bytes to change; the point is a
/// DIFFERENT byte encoding of `a + L`, not modular correctness).
fn addLittleEndian(out: []u8, addend: [32]u8) void {
    var carry: u16 = 0;
    for (out, addend) |*o, ad| {
        const sum = @as(u16, o.*) + @as(u16, ad) + carry;
        o.* = @truncate(sum);
        carry = sum >> 8;
    }
}

test "proveIpa: length mismatch rejected before reaching the stub" {
    var t = Transcript.init("bulletproofs/ipa/v1");
    const g_vec = [_]Ristretto255{ Ristretto255.basePoint, Ristretto255.basePoint.dbl() };
    const h_vec = [_]Ristretto255{ Ristretto255.basePoint, Ristretto255.basePoint.dbl() };
    const a = [_][32]u8{[_]u8{1} ++ @as([31]u8, @splat(0))};
    const b = [_][32]u8{ [_]u8{1} ++ @as([31]u8, @splat(0)), [_]u8{1} ++ @as([31]u8, @splat(0)) };
    try std.testing.expectError(
        error.LengthMismatch,
        proveIpa(std.testing.allocator, &t, &g_vec, &h_vec, Ristretto255.basePoint, &a, &b),
    );
}

test "proveIpa: non-power-of-two length rejected before reaching the stub" {
    var t = Transcript.init("bulletproofs/ipa/v1");
    const g_vec = [_]Ristretto255{ Ristretto255.basePoint, Ristretto255.basePoint.dbl(), Ristretto255.basePoint.mul([_]u8{3} ++ @as([31]u8, @splat(0))) catch unreachable };
    const h_vec = g_vec;
    const a = [_][32]u8{ [_]u8{1} ++ @as([31]u8, @splat(0)), [_]u8{1} ++ @as([31]u8, @splat(0)), [_]u8{1} ++ @as([31]u8, @splat(0)) };
    const b = a;
    try std.testing.expectError(
        error.NotPowerOfTwo,
        proveIpa(std.testing.allocator, &t, &g_vec, &h_vec, Ristretto255.basePoint, &a, &b),
    );
}

test "proveIpa: zero length rejected before reaching the stub" {
    var t = Transcript.init("bulletproofs/ipa/v1");
    try std.testing.expectError(
        error.NotPowerOfTwo,
        proveIpa(std.testing.allocator, &t, &.{}, &.{}, Ristretto255.basePoint, &.{}, &.{}),
    );
}

// ── fuzz: untrusted-input decoder never panics ──────────────────────────────

const fuzzseed = @import("testkit").fuzz;

/// `rounds*64 + 64`, so 1024 octets is a 15-round proof — well past the
/// 6-round (n=64) proofs this module produces, and the encoding is
/// exact-length, so anything bigger could only ever be refused.
pub const ipa_fuzz_buf_len = 1024;

/// The all-zero 32 octets are the Ristretto255 IDENTITY, which
/// `Ristretto255.fromBytes` accepts — that is what lets a hand-written seed
/// be an ACCEPTED proof here without carrying a real transcript.
const ipa_identity_hex = strRepeat("00", 32);
/// 32 octets that are not a canonical Ristretto encoding.
const ipa_bad_point_hex = strRepeat("ff", 32);

pub const ipa_seeds = [_][]const u8{
    fuzzseed.seedHex(""), // the empty slice: exactly what the collapsed draw ran, for ever
    fuzzseed.seedHex(strRepeat("00", 63)), // one octet short of the two final scalars
    fuzzseed.seedHex(strRepeat("00", 64)), // ⭐ rounds = 0: the shortest ACCEPTED proof, a and b only
    fuzzseed.seedHex(strRepeat(ipa_identity_hex, 2) ++ strRepeat("00", 64)), // ⭐ rounds = 1, both points the identity: accepted
    fuzzseed.seedHex(strRepeat(ipa_identity_hex, 4) ++ strRepeat("11", 64)), // rounds = 2, non-canonical a and b scalars
    fuzzseed.seedHex(ipa_bad_point_hex ++ ipa_identity_hex ++ strRepeat("00", 64)), // ⭐ L is not a valid point: the errdefer-freed path
    fuzzseed.seedHex(ipa_identity_hex ++ ipa_bad_point_hex ++ strRepeat("00", 64)), // R is not a valid point, one loop iteration further in
    fuzzseed.seedHex(strRepeat(ipa_identity_hex, 2) ++ strRepeat("00", 63)), // not a whole number of elements (one octet short)
    fuzzseed.seedHex(strRepeat(ipa_identity_hex, 2) ++ strRepeat("00", 65)), // one octet over
    fuzzseed.seedHex(strRepeat(ipa_identity_hex, 3) ++ strRepeat("00", 64)), // an odd element count: an L without its R
    fuzzseed.seedHex(strRepeat(ipa_identity_hex, 28) ++ strRepeat("00", 64)), // ⭐ rounds = 14
};

fn fuzzFromBytesAlloc(_: void, smith: *std.testing.Smith) !void {
    var buf: [ipa_fuzz_buf_len]u8 = undefined;
    // ⚠ One `smith.slice`, never `bytes` then a ranged draw. `bytes` consumes
    // `@min(buf.len, in.len)` octets, so the ranged length that followed found
    // fewer than the eight it reads as a little-endian `u64` and returned the
    // range MINIMUM: `len` was 0 for every input this lane can carry, and the
    // decoder refused it at `bytes.len < 4` without reading an octet.
    // Measured 2026-09-07: 0 of 13 seeds arrived non-empty and 0 proofs were
    // decoded before; 12 and 4 after.
    const len: usize = smith.slice(&buf);
    const proof = InnerProductProof.fromBytesAlloc(std.testing.allocator, buf[0..len]) catch return;
    proof.deinit(std.testing.allocator);
}
test "fuzz InnerProductProof.fromBytesAlloc never panics" {
    try std.testing.fuzz({}, fuzzFromBytesAlloc, .{ .corpus = &ipa_seeds });
}

test "corpus: every IPA seed reaches the decoder, and the rounds decoded are pinned" {
    // ⭐ `accepted > 0` is nearly free here — a rounds = 0 proof is legal and
    // carries no points at all — so the second number is the total ROUNDS
    // decoded, which is the amount of attacker-declared work the decoder
    // actually performed. An empty input produces 0 of both.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var rounds_decoded: usize = 0;
    for (ipa_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [ipa_fuzz_buf_len]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const proof = InnerProductProof.fromBytesAlloc(std.testing.allocator, buf[0..len]) catch continue;
        defer proof.deinit(std.testing.allocator);
        accepted += 1;
        rounds_decoded += proof.l_vec.len;
    }
    // One seed is deliberately the empty slice.
    try std.testing.expectEqual(ipa_seeds.len - 1, nonempty);
    // Measured 2026-09-07. Before the draw was restructured both were 0.
    // The seeds were rewritten 2026-09-30 for dalek's length-implied layout
    // (no rounds field); the accepted set is the same three proofs.
    // ⭐ Re-measured 2026-09-10 after audit finding B1's fix (non-canonical
    // `a`/`b` now rejected): the `rounds=2` seed's `a`/`b` bytes are
    // `0x11` repeated 32 times, whose top byte (0x11) exceeds the scalar
    // order `L`'s top byte (0x10) -- i.e. it was exactly the kind of
    // non-canonical encoding B1 closes, so it flips from accepted to
    // rejected: accepted 4 -> 3, rounds_decoded 17 -> 15 (loses that seed's
    // 2 rounds).
    try std.testing.expectEqual(@as(usize, 3), accepted);
    try std.testing.expectEqual(@as(usize, 15), rounds_decoded);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

fn testIpaStatement(gens: anytype, a: []const [32]u8, b: []const [32]u8, q: Ristretto255) !Ristretto255 {
    const ip = try scalarvec.innerProduct(a, b);
    const term_ab = try scalarvec.multiScalarMul(a, gens.g_vec);
    const term_bh = try scalarvec.multiScalarMul(b, gens.h_vec);
    return term_ab.add(term_bh).add(scalarvec.mulCt(q, ip));
}

test "verifyIpa: refuses an identity L or R even when the statement holds (zero witness)" {
    // a = b = 0 makes every L and R the identity and P the identity: the
    // equation holds, so only the identity refusal (dalek's) rejects it.
    const generators = @import("generators.zig");
    const gens = try generators.Generators.init(std.testing.allocator, 4);
    defer gens.deinit(std.testing.allocator);
    const zeros: [4][32]u8 = @splat(scalarvec.zero);
    const q = gens.g;
    var tp = Transcript.init(transcript_domain);
    const proof = try proveIpa(std.testing.allocator, &tp, gens.g_vec, gens.h_vec, q, &zeros, &zeros);
    defer proof.deinit(std.testing.allocator);
    for (proof.l_vec, proof.r_vec) |l, r| {
        try std.testing.expect(l.equivalent(scalarvec.identity_point));
        try std.testing.expect(r.equivalent(scalarvec.identity_point));
    }
    var tv = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&tv, gens.g_vec, gens.h_vec, q, scalarvec.identity_point, proof));

    // Only L identity / only R identity: a proof whose witness makes one of
    // the two vanish in round 0 (a_lo = b_hi = 0 -> L = c_L*Q with c_L = 0;
    // R involves a_hi, b_lo which are non-zero).
    var a = [_][32]u8{ scalarvec.zero, scalarvec.zero, scalarvec.one, scalarvec.two };
    var b = [_][32]u8{ scalarvec.one, scalarvec.two, scalarvec.zero, scalarvec.zero };
    const p = try testIpaStatement(gens, &a, &b, q);
    var tp2 = Transcript.init(transcript_domain);
    const proof2 = try proveIpa(std.testing.allocator, &tp2, gens.g_vec, gens.h_vec, q, &a, &b);
    defer proof2.deinit(std.testing.allocator);
    try std.testing.expect(proof2.l_vec[0].equivalent(scalarvec.identity_point));
    try std.testing.expect(!proof2.r_vec[0].equivalent(scalarvec.identity_point));
    var tv2 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&tv2, gens.g_vec, gens.h_vec, q, p, proof2));
    // Swap the roles: b_lo = a_hi = 0 makes R the identity.
    a = .{ scalarvec.one, scalarvec.two, scalarvec.zero, scalarvec.zero };
    b = .{ scalarvec.zero, scalarvec.zero, scalarvec.one, scalarvec.two };
    const p3 = try testIpaStatement(gens, &a, &b, q);
    var tp3 = Transcript.init(transcript_domain);
    const proof3 = try proveIpa(std.testing.allocator, &tp3, gens.g_vec, gens.h_vec, q, &a, &b);
    defer proof3.deinit(std.testing.allocator);
    try std.testing.expect(proof3.r_vec[0].equivalent(scalarvec.identity_point));
    try std.testing.expect(!proof3.l_vec[0].equivalent(scalarvec.identity_point));
    var tv3 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&tv3, gens.g_vec, gens.h_vec, q, p3, proof3));
}

test "verifyIpa: an honest proof verifies, and a changed P, a, b, L or R does not" {
    const generators = @import("generators.zig");
    const gens = try generators.Generators.init(std.testing.allocator, 4);
    defer gens.deinit(std.testing.allocator);
    const a = [_][32]u8{ scalarvec.one, scalarvec.two, .{3} ++ @as([31]u8, @splat(0)), .{5} ++ @as([31]u8, @splat(0)) };
    const b = [_][32]u8{ .{7} ++ @as([31]u8, @splat(0)), scalarvec.one, .{9} ++ @as([31]u8, @splat(0)), scalarvec.two };
    const q = gens.g;
    const p = try testIpaStatement(gens, &a, &b, q);
    var tp = Transcript.init(transcript_domain);
    var proof = try proveIpa(std.testing.allocator, &tp, gens.g_vec, gens.h_vec, q, &a, &b);
    defer proof.deinit(std.testing.allocator);
    const l0 = proof.l_vec[0];
    const r1 = proof.r_vec[1];
    var t0 = Transcript.init(transcript_domain);
    try std.testing.expect(verifyIpa(&t0, gens.g_vec, gens.h_vec, q, p, proof));

    var t1 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t1, gens.g_vec, gens.h_vec, q, p.add(gens.g), proof));
    const keep = proof;
    proof.a = scalar.add(keep.a, scalarvec.one);
    var t2 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t2, gens.g_vec, gens.h_vec, q, p, proof));
    proof = keep;
    proof.b = scalar.add(keep.b, scalarvec.one);
    var t3 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t3, gens.g_vec, gens.h_vec, q, p, proof));
    proof = keep;
    proof.l_vec[0] = proof.l_vec[0].add(gens.g);
    var t4 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t4, gens.g_vec, gens.h_vec, q, p, proof));
    proof.l_vec[0] = l0;
    proof.r_vec[1] = proof.r_vec[1].add(gens.g);
    var t5 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t5, gens.g_vec, gens.h_vec, q, p, proof));
    proof.r_vec[1] = r1;

    // Shapes: each vector-length guard, one at a time.
    var t6 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t6, gens.g_vec, gens.h_vec[0..3], q, p, proof));
    var t7 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t7, gens.g_vec[0..3], gens.h_vec[0..3], q, p, proof));
    var short_l = proof;
    short_l.l_vec = proof.l_vec[0..1];
    var t8 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t8, gens.g_vec, gens.h_vec, q, p, short_l));
    var short_r = proof;
    short_r.r_vec = proof.r_vec[0..1];
    var t9 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t9, gens.g_vec, gens.h_vec, q, p, short_r));
    // A width that is not a power of two (n = 3, one round): refused, not folded.
    var one_round = proof;
    one_round.l_vec = proof.l_vec[0..1];
    one_round.r_vec = proof.r_vec[0..1];
    var t11 = Transcript.init(transcript_domain);
    try std.testing.expect(!verifyIpa(&t11, gens.g_vec[0..3], gens.h_vec[0..3], q, p, one_round));
    var t10 = Transcript.init(transcript_domain);
    try std.testing.expect(equationSides(&t10, gens.g_vec, gens.h_vec, &[_][32]u8{ scalarvec.one, scalarvec.one, scalarvec.one }, q, p, proof) == null);
}

test "proveIpa: each of the three length relations is checked on its own" {
    const generators = @import("generators.zig");
    const gens = try generators.Generators.init(std.testing.allocator, 4);
    defer gens.deinit(std.testing.allocator);
    const four: [4][32]u8 = @splat(scalarvec.one);
    var t = Transcript.init(transcript_domain);
    // a != b
    try std.testing.expectError(error.LengthMismatch, proveIpa(std.testing.allocator, &t, gens.g_vec, gens.h_vec, gens.g, &four, four[0..2]));
    // a != g (and b == a)
    try std.testing.expectError(error.LengthMismatch, proveIpa(std.testing.allocator, &t, gens.g_vec[0..2], gens.h_vec[0..2], gens.g, &four, &four));
    // g != h
    try std.testing.expectError(error.LengthMismatch, proveIpa(std.testing.allocator, &t, gens.g_vec, gens.h_vec[0..2], gens.g, &four, &four));
    // a == b == g == h but not a power of two, and empty.
    const three: [3][32]u8 = @splat(scalarvec.one);
    try std.testing.expectError(error.NotPowerOfTwo, proveIpa(std.testing.allocator, &t, gens.g_vec[0..3], gens.h_vec[0..3], gens.g, &three, &three));
    try std.testing.expectError(error.NotPowerOfTwo, proveIpa(std.testing.allocator, &t, gens.g_vec[0..0], gens.h_vec[0..0], gens.g, four[0..0], four[0..0]));
}

test "InnerProductProof.fromBytesAlloc: 31 rounds decode, 32 do not (dalek's bound)" {
    const rounds_ok = 31;
    const buf: [(2 * 32 + 2) * 32]u8 = @splat(0); // identity points, zero scalars (canonical)
    const ok_len = (2 * rounds_ok + 2) * 32;
    const p = try InnerProductProof.fromBytesAlloc(std.testing.allocator, buf[0..ok_len]);
    p.deinit(std.testing.allocator);
    try std.testing.expectError(error.InvalidEncoding, InnerProductProof.fromBytesAlloc(std.testing.allocator, &buf));
}
