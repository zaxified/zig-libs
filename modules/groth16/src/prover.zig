// SPDX-License-Identifier: MIT
//! The Groth16 PROVER — `setup` (a test-only toy CRS/trusted setup) and
//! `prove` (the 3-element proof assembly `πA ∈ G1, πB ∈ G2, πC ∈ G1`). Both
//! are IMPLEMENTED; `gate.prover_core_implemented` is `true` and there is no
//! `@panic` anywhere in this module. See `gate.zig` for why the core is
//! anchored (the sibling `bn254` Groth16 verifier is a complete deterministic
//! oracle).
//!
//! `brokenProof`: a deliberately-wrong prover
//! output used as the harness's positive control, so `bn254.groth16Verify`
//! rejecting a proof means something.
//!
//! ## Proof/key types
//!
//! The output proof type is the sibling verifier's own `bn254.Groth16Proof`
//! (`{a: G1, b: G2, c: G1}`), so `prove`'s result feeds straight into
//! `bn254.groth16Verify` — the anchor. The `VerifyingKey` is likewise
//! `bn254.Groth16VerifyingKey`. `ProvingKey` (the CRS the prover consumes) is
//! defined here.

const std = @import("std");
const bn254 = @import("bn254");
const burn = @import("burn.zig");
const gate = @import("gate.zig");
const field = @import("field.zig");
const poly = @import("poly.zig");
const fft = @import("fft.zig");
const domain = @import("domain.zig");
const msm = @import("msm.zig");
const r1cs = @import("r1cs.zig");
const Fr = field.Fr;

const G1 = bn254.G1;
const G2 = bn254.G2;

/// The verifier's proof type, re-exported — `prove` produces exactly this so
/// it can be handed to `bn254.groth16Verify` (the anchor).
pub const Proof = bn254.Groth16Proof;

/// The verifier's key type, re-exported — `setup` produces exactly this.
pub const VerifyingKey = bn254.Groth16VerifyingKey;

/// The Groth16 proving key (CRS) the prover consumes. Standard Groth-2016 /
/// snarkjs `.zkey` layout: precomputed group-element "query" vectors indexed
/// by witness variable, plus the `H(x)` bases. Populated by the toy `setup`.
/// A real ceremony's key is a snarkjs `.zkey` instead (`zkey.ZKey`, proved
/// against by `zkprove.prove`). All slices are borrowed; the prover never
/// mutates them.
pub const ProvingKey = struct {
    alpha_g1: G1.Affine,
    beta_g1: G1.Affine,
    delta_g1: G1.Affine,
    beta_g2: G2.Affine,
    delta_g2: G2.Affine,
    /// `A_i(τ)·G` bases, one per witness variable.
    a_query: []const G1.Affine,
    /// `B_i(τ)·G` bases in `G1`, one per witness variable.
    b_g1_query: []const G1.Affine,
    /// `B_i(τ)·G` bases in `G2`, one per witness variable.
    b_g2_query: []const G2.Affine,
    /// The private-witness `C` bases `((β·A_i + α·B_i + C_i)/δ)·G`.
    l_query: []const G1.Affine,
    /// `H(x)` bases `(τ^i·Z(τ)/δ)·G`, `n−1` of them for a size-`n` domain.
    h_query: []const G1.Affine,
    /// Domain size `n` this CRS was generated for.
    domain_size: usize,
};

/// Zero-knowledge randomizers `r, s ∈ Fr` for a single proof. Fixing them (as a
/// test may) makes `prove` deterministic.
///
/// One pair serves one proof: a prover zeroes the pair it used, and refuses a
/// pair with a zero in it (`error.InvalidRandomizers`). Two proofs with one
/// pair give away the difference of the two witnesses' commitments, and a zero
/// leaves an element of the proof unblinded.
pub const Randomizers = struct {
    r: Fr,
    s: Fr,

    /// Draws a fresh pair straight into `out` (`Fr.randomInto` twice, the drawn
    /// bytes wiped): the secret randomizers are never returned by value, so no
    /// copy is left in the caller's frame. A caller that burns its own frames
    /// has only `out` to wipe.
    pub fn randomInto(out: *Randomizers, io: std.Io) void {
        Fr.randomInto(&out.r, io);
        Fr.randomInto(&out.s, io);
    }

    /// Zero both scalars. A prover does this to the pair it used; a caller
    /// needs it only for a pair no prover accepted.
    pub fn wipe(self: *Randomizers) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }

    /// Whether either scalar is zero: no valid draw (probability about 2^-253)
    /// and what a used pair looks like. The answer is public (it decides
    /// between a proof and an error), so it is declassified for memcheck.
    pub fn hasZero(self: *const Randomizers) bool {
        var zero = @intFromBool(self.r.isZero()) | @intFromBool(self.s.isZero());
        std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&zero));
        return zero != 0;
    }
};

/// The five secret field elements of a Groth16 trusted setup — the "toxic
/// waste". `tau` is the evaluation point, `alpha`/`beta` blind the A/B halves
/// of the proof, and `gamma`/`delta` are the public/private query divisors.
///
/// **INSECURE — TEST ONLY.** A real deployment NEVER materialises these five
/// scalars in one place: that is exactly the knowledge that lets a holder
/// forge proofs. They are produced (and provably discarded) by a distributed
/// multi-party MPC ceremony (e.g. Powers-of-Tau + a per-circuit Phase-2), so
/// no single party ever learns them. This struct hands `setup` all five in the
/// clear purely so the end-to-end anchor is self-contained and deterministic.
/// The real path is `phase2.newZkey` over a published `.ptau` plus
/// `phase2.contribute` (see `SPEC.md` § 4).
///
/// Constraints: `gamma` and `delta` MUST be nonzero (they are inverted), and
/// `tau` MUST NOT be one of the domain's roots of unity (else `Z(tau)=0` and
/// the H-query degenerates). `setup` returns `error.DegenerateToxicWaste` for
/// any of the three.
pub const ToxicWaste = struct {
    tau: Fr,
    alpha: Fr,
    beta: Fr,
    gamma: Fr,
    delta: Fr,

    /// Securely wipe the toxic waste. Every field is secret (see this
    /// struct's doc comment — a real ceremony never materialises any of
    /// them together), fixed-size, no heap, so zeroing the struct's bytes
    /// erases all five. Call once `setup` has consumed `tw` to build the
    /// CRS. Idempotent — safe to call more than once.
    pub fn deinit(self: *ToxicWaste) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// A matched `(ProvingKey, VerifyingKey)` pair — the output of `setup`. The
/// key slices are heap-allocated with the allocator passed to `setup`; release
/// them with `freeKeyPair`.
pub const KeyPair = struct { pk: ProvingKey, vk: VerifyingKey };

/// Errors `setup` can return: allocation failure, a degenerate toxic waste
/// (`gamma` or `delta` zero, hence non-invertible, or `tau` a point of the
/// domain), a circuit larger than the domain, or `InvalidCircuit`: more public
/// inputs than the system has variables, or a constraint that names a variable
/// that does not exist (its term would be missing from the key).
pub const SetupError = std.mem.Allocator.Error || error{ DegenerateToxicWaste, DomainTooSmall, InvalidCircuit };

/// Errors `prove` can return.
///
/// `DomainTooSmall` is the same refusal `setup` makes, repeated here because
/// `prove` takes the `System` separately from the `ProvingKey`: a caller can
/// hand it a circuit that has grown since the key was generated.
///
/// `WitnessMismatch`: `witness` is not `sys.num_vars` long, or a constraint
/// names a variable it does not have. `InvalidKey`: `pk` was made for another
/// domain, circuit size or `num_public`. `InvalidRandomizers`: `r` or `s` is
/// zero, which is also what a pair used before is.
pub const ProveError = error{ DomainTooSmall, PolynomialTooLarge, WitnessMismatch, InvalidKey, InvalidRandomizers };

/// Frees the heap-allocated key slices in a `KeyPair` returned by `setup`.
// secret-api-ok: `KeyPair` here is (ProvingKey, VerifyingKey), the public CRS (curve points), not
// key material; the only secret input of this module's setup (`ToxicWaste`) goes in by pointer.
pub fn freeKeyPair(allocator: std.mem.Allocator, kp: KeyPair) void {
    allocator.free(kp.pk.a_query);
    allocator.free(kp.pk.b_g1_query);
    allocator.free(kp.pk.b_g2_query);
    allocator.free(kp.pk.l_query);
    allocator.free(kp.pk.h_query);
    allocator.free(kp.vk.ic);
}

// ── setup/prove internals ──────────────────────────────────────────────────

/// `[s]·G1` as an affine point (identity/infinity for `s == 0`).
fn g1Mul(s: Fr) G1.Affine {
    return G1.Jacobian.fromAffine(G1.Affine.generator).scalarMul(s).toAffine();
}

/// `[s]·G2` as an affine point (identity/infinity for `s == 0`).
fn g2Mul(s: Fr) G2.Affine {
    return G2.Jacobian.fromAffine(G2.Affine.generator).scalarMul(s).toAffine();
}

/// Which of the three R1CS matrices a column is drawn from.
const Matrix = enum { a, b, c };

/// Evaluates the per-wire QAP polynomial at `tau`: `col_i(tau)`, where `col_i`
/// is the polynomial interpolating (over `Domain(n)`) the `i`-th column of the
/// selected R1CS matrix — i.e. the coefficient of wire `i` in each
/// constraint's linear combination, sampled at the domain points. Constraints
/// beyond `sys.constraints.len` are the trivially-zero padding. Interpolation
/// is the anchored inverse NTT (`fft.intt`); the result is `poly.eval` at
/// `tau`. Allocation-free (stack `[n]Fr`).
fn columnEvalAtTau(comptime n: usize, sys: r1cs.System, which: Matrix, wire: usize, tau: Fr) Fr {
    var evals = @as([n]Fr, @splat(Fr.zero));
    for (sys.constraints, 0..) |con, j| {
        if (j >= n) break;
        const lc = switch (which) {
            .a => con.a,
            .b => con.b,
            .c => con.c,
        };
        for (lc) |t| {
            if (t.index == wire) evals[j] = evals[j].add(t.coeff);
        }
    }
    fft.intt(n, &evals) catch unreachable; // `n` long by its type
    return poly.eval(&evals, tau);
}

/// Toy, INSECURE trusted setup (Opus core). Builds a Groth16 CRS for `sys`
/// over `Domain(n)` from the explicit toxic-waste `tw`, producing a matched
/// `ProvingKey`/`VerifyingKey` such that a proof from `prove` verifies under
/// `bn254.groth16Verify`. `num_public` is the number of public inputs (the
/// non-constant public wires): witness wires `0..=num_public` are public
/// (wire 0 is the constant `1`), the rest are private. `tw` is the toxic
/// waste — see `ToxicWaste`'s doc comment for why materialising it is
/// test-only-insecure and what a real ceremony does instead.
///
/// The CRS elements (Groth 2016 §3), all as `[scalar]·G` with the scalar
/// computed from the toxic waste:
///   - `alpha_g1 = α·G1`, `beta_{g1,g2} = β·G`, `delta_{g1,g2} = δ·G`,
///     `gamma_g2 = γ·G2`.
///   - `a_query[i]  = uᵢ(τ)·G1`  (A-column poly at τ, per wire)
///   - `b_g1_query[i] = vᵢ(τ)·G1`, `b_g2_query[i] = vᵢ(τ)·G2`
///   - public wire `i≤num_public`: `ic[i] = (β·uᵢ(τ)+α·vᵢ(τ)+wᵢ(τ))/γ·G1`
///   - private wire `i>num_public`: `l_query = (β·uᵢ(τ)+α·vᵢ(τ)+wᵢ(τ))/δ·G1`
///   - `h_query[j] = (τʲ·Z(τ)/δ)·G1`, `j = 0..n−2` (the `H(x)` bases)
///
/// Key slices are heap-allocated with `allocator`; free with `freeKeyPair`.
///
// secret-api-ok: the returned `KeyPair` is the public CRS (ProvingKey/VerifyingKey: curve points),
// not a secret; the toxic waste `tw` goes in by pointer and the body runs under `burn.setup_burn`.
/// `tw` is read through the pointer and never copied: the caller owns the five
/// scalars and wipes them (`ToxicWaste.deinit`) once `setup` has returned. The
/// body runs one frame down and the stack it dirtied (the inverses of γ and δ,
/// every `uᵢ(τ)`/`vᵢ(τ)`/`wᵢ(τ)`, the `H` scalars) is zeroed after it.
pub fn setup(
    comptime n: usize,
    allocator: std.mem.Allocator,
    sys: r1cs.System,
    num_public: usize,
    tw: *const ToxicWaste,
) SetupError!KeyPair {
    return burn.run(burn.setup_burn + n * burn.per_point_burn, SetupError!KeyPair, setupBody, .{ n, allocator, sys, num_public, tw });
}

fn setupBody(
    comptime n: usize,
    allocator: std.mem.Allocator,
    sys: r1cs.System,
    num_public: usize,
    tw: *const ToxicWaste,
) SetupError!KeyPair {
    comptime std.debug.assert(gate.prover_core_implemented);
    // ⛔ NOT an assert. `std.debug.assert` is compiled out in ReleaseFast — the
    // mode README.md and SPEC.md both tell you to run — and past it the whole
    // pipeline SILENTLY TRUNCATES the circuit to the domain: `columnEvalAtTau`
    // `break`s at `j >= n`, `prove` and `qap.checkDivisible` only fill
    // `for (0..n) |j| if (j < sys.constraints.len)`. The CRS is then built from
    // the truncated circuit, so the dropped constraints are not merely unproven
    // — they are absent from the statement the verifier checks, and nothing at
    // any layer reports it.
    //
    // Measured on a 3-constraint circuit at `n = 2` whose third constraint the
    // witness violates: `r1cs.isSatisfied` correctly answers `false`, Debug
    // panicked here, and ReleaseFast ran on into undefined behaviour (observed
    // as SIGSEGV inside `checkDivisible` on this host; an earlier run on the
    // same code reported the QAP oracle answering `true` and
    // `bn254.groth16Verify` ACCEPTING the proof — which is what undefined means).
    // `r1cs.zig`'s own module doc says `isSatisfied` here and the divisibility
    // test there "must always agree"; above the domain size they could not.
    //
    // `n` is a plain comptime constant a caller picks once, so the ordinary way
    // in is a circuit that grew past it.
    if (sys.constraints.len > n) return error.DomainTooSmall;
    if (num_public >= sys.num_vars or !sys.isWellFormed()) return error.InvalidCircuit;
    // Z(τ) = τⁿ − 1: zero on the domain, where the H bases and every check of
    // the quotient vanish.
    const z_tau = domain.Domain(n).vanishingEval(tw.tau);
    if (z_tau.isZero()) return error.DegenerateToxicWaste;

    const gamma_inv = tw.gamma.inv() catch return error.DegenerateToxicWaste;
    const delta_inv = tw.delta.inv() catch return error.DegenerateToxicWaste;

    const m = sys.num_vars; // wire count, including the constant wire 0
    const num_priv = m - num_public - 1;

    var a_query = try allocator.alloc(G1.Affine, m);
    errdefer allocator.free(a_query);
    var b_g1_query = try allocator.alloc(G1.Affine, m);
    errdefer allocator.free(b_g1_query);
    var b_g2_query = try allocator.alloc(G2.Affine, m);
    errdefer allocator.free(b_g2_query);
    var l_query = try allocator.alloc(G1.Affine, num_priv);
    errdefer allocator.free(l_query);
    var h_query = try allocator.alloc(G1.Affine, n - 1);
    errdefer allocator.free(h_query);
    var ic = try allocator.alloc(G1.Affine, num_public + 1);
    errdefer allocator.free(ic);

    for (0..m) |i| {
        const ui = columnEvalAtTau(n, sys, .a, i, tw.tau);
        const vi = columnEvalAtTau(n, sys, .b, i, tw.tau);
        const wi = columnEvalAtTau(n, sys, .c, i, tw.tau);
        a_query[i] = g1Mul(ui);
        b_g1_query[i] = g1Mul(vi);
        b_g2_query[i] = g2Mul(vi);
        // β·uᵢ(τ) + α·vᵢ(τ) + wᵢ(τ) — the combined public/private base.
        const combined = tw.beta.mul(ui).add(tw.alpha.mul(vi)).add(wi);
        if (i <= num_public) {
            ic[i] = g1Mul(combined.mul(gamma_inv));
        } else {
            l_query[i - num_public - 1] = g1Mul(combined.mul(delta_inv));
        }
    }

    // H-query bases (τʲ·Z(τ)/δ)·G1 for j = 0..n−2, where Z(τ) = τⁿ − 1.
    {
        var tau_pow = Fr.one;
        for (0..n - 1) |j| {
            h_query[j] = g1Mul(tau_pow.mul(z_tau).mul(delta_inv));
            tau_pow = tau_pow.mul(tw.tau);
        }
    }

    return .{
        .pk = .{
            .alpha_g1 = g1Mul(tw.alpha),
            .beta_g1 = g1Mul(tw.beta),
            .delta_g1 = g1Mul(tw.delta),
            .beta_g2 = g2Mul(tw.beta),
            .delta_g2 = g2Mul(tw.delta),
            .a_query = a_query,
            .b_g1_query = b_g1_query,
            .b_g2_query = b_g2_query,
            .l_query = l_query,
            .h_query = h_query,
            .domain_size = n,
        },
        .vk = .{
            .alpha_g1 = g1Mul(tw.alpha),
            .beta_g2 = g2Mul(tw.beta),
            .gamma_g2 = g2Mul(tw.gamma),
            .delta_g2 = g2Mul(tw.delta),
            .ic = ic,
        },
    };
}

/// Produces a Groth16 proof for `witness` under `pk` (Opus core). The result
/// is a `bn254.Groth16Proof` that `bn254.groth16Verify` accepts for the
/// matching `VerifyingKey` and public inputs `witness[1..=num_public]` — the
/// end-to-end anchor. `witness` must satisfy `sys` (else the QAP quotient is
/// inexact and the proof will not verify). `num_public` must match the value
/// `setup` was called with. `rand` are the zero-knowledge randomizers `r,s`.
///
/// Proof elements (Groth 2016 §3; `L=Σ wᵢuᵢ(τ)`, `R=Σ wᵢvᵢ(τ)`, `H` the QAP
/// quotient `(A·B−C)/Z`):
///   - `πA = (α + L + r·δ)·G1`      = `alpha_g1 + Σ wᵢ·a_query[i] + r·delta_g1`
///   - `πB = (β + R + s·δ)·G2`      = `beta_g2  + Σ wᵢ·b_g2_query[i] + s·delta_g2`
///   - `πC = Σ_{priv} wᵢ·l_query[i] + Σⱼ Hⱼ·h_query[j] + s·πA + r·πB_g1 − r·s·δ·G1`
///     where `πB_g1 = (β + R + s·δ)·G1` is `B` computed in `G1`.
///
/// Neither `w[0] == 1` nor that the witness satisfies `sys` is checked; the
/// proof of one that does not is refused by the verifier.
///
/// `rand` is taken by pointer and consumed: once the arguments are accepted
/// both scalars are zeroed before `prove` returns. The body
/// runs one frame down and the stack it dirtied (the witness-derived
/// evaluations, the quotient, `r·s`, the `r·δ`/`s·δ` points and the MSM
/// frames) is zeroed after it.
pub fn prove(
    comptime n: usize,
    pk: ProvingKey,
    sys: r1cs.System,
    num_public: usize,
    witness: []const Fr,
    rand: *Randomizers,
) ProveError!Proof {
    return burn.run(burn.prove_burn + n * burn.per_point_burn, ProveError!Proof, proveBody, .{ n, pk, sys, num_public, witness, rand });
}

fn proveBody(
    comptime n: usize,
    pk: ProvingKey,
    sys: r1cs.System,
    num_public: usize,
    witness: []const Fr,
    rand: *Randomizers,
) ProveError!Proof {
    comptime std.debug.assert(gate.prover_core_implemented);
    // See `setup` for why this is a refusal and not an assert.
    if (sys.constraints.len > n) return error.DomainTooSmall;
    if (witness.len != sys.num_vars) return error.WitnessMismatch;
    if (pk.domain_size != n or num_public >= sys.num_vars or
        pk.a_query.len != sys.num_vars or pk.b_g1_query.len != sys.num_vars or pk.b_g2_query.len != sys.num_vars or
        pk.l_query.len != sys.num_vars - num_public - 1 or pk.h_query.len != n - 1) return error.InvalidKey;
    if (rand.hasZero()) return error.InvalidRandomizers;
    defer rand.wipe();

    // ── QAP quotient H(x) = (A(x)·B(x) − C(x)) / Z(x) ──────────────────────
    // Sample the aggregate A/B/C evaluations at the domain points from the
    // witness, interpolate (inverse NTT), multiply A·B via FFT, subtract C,
    // and divide by the vanishing polynomial — the same anchored stack the
    // `qap` divisibility oracle uses, but keeping the quotient coefficients.
    //
    // These evaluations/quotient coefficients are witness-derived scratch,
    // fully owned by this call (never aliased into the returned `Proof`, which
    // is built purely from the `pi_a`/`pi_b`/`pi_c` group elements below) — so
    // every one of them is wiped on exit, success or otherwise.
    var a_ev = @as([n]Fr, @splat(Fr.zero));
    var b_ev = @as([n]Fr, @splat(Fr.zero));
    var c_ev = @as([n]Fr, @splat(Fr.zero));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&a_ev));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&b_ev));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&c_ev));
    for (0..n) |j| {
        if (j < sys.constraints.len) {
            const e = sys.evalUnburned(j, witness) catch return error.WitnessMismatch;
            a_ev[j] = e.a;
            b_ev[j] = e.b;
            c_ev[j] = e.c;
        }
    }
    // The lengths from here on are fixed by `n` or were compared above, so the
    // length errors of `fft`, `poly` and `msm` cannot occur.
    fft.intt(n, &a_ev) catch unreachable;
    fft.intt(n, &b_ev) catch unreachable;
    fft.intt(n, &c_ev) catch unreachable;

    var ab = @as([2 * n - 1]Fr, @splat(Fr.zero));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ab));
    fft.mulViaFFT(2 * n, &ab, &a_ev, &b_ev) catch unreachable;
    var p = @as([2 * n - 1]Fr, @splat(Fr.zero));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&p));
    poly.sub(&p, &ab, &c_ev) catch unreachable;
    var h = @as([n - 1]Fr, @splat(Fr.zero));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&h));
    // Exact for a satisfying witness (the boolean is the satisfaction oracle);
    // for a non-satisfying one the quotient is bogus and the proof won't verify.
    // The quotient's exactness is not checked here — an unsatisfied witness
    // yields a proof the verifier rejects, which is the design. The error IS
    // propagated: a polynomial too large for the division scratch is a refusal,
    // not a stack smash.
    _ = poly.divByVanishing(&h, &p, n) catch |err| switch (err) {
        error.PolynomialTooLarge => |e| return e,
        error.LengthMismatch => unreachable,
    };

    // ── proof assembly (MSM over the proving key) ──────────────────────────
    // πA = α·G1 + Σ wᵢ·uᵢ(τ)·G1 + r·δ·G1
    var pi_a = G1.Jacobian.fromAffine(pk.alpha_g1);
    pi_a = pi_a.add(msm.msmG1(pk.a_query, witness) catch unreachable);
    pi_a = pi_a.add(G1.Jacobian.fromAffine(pk.delta_g1).scalarMul(rand.r));

    // πB = β·G2 + Σ wᵢ·vᵢ(τ)·G2 + s·δ·G2   (the proof's B, in G2)
    var pi_b = G2.Jacobian.fromAffine(pk.beta_g2);
    pi_b = pi_b.add(msm.msmG2(pk.b_g2_query, witness) catch unreachable);
    pi_b = pi_b.add(G2.Jacobian.fromAffine(pk.delta_g2).scalarMul(rand.s));

    // πB_g1 = β·G1 + Σ wᵢ·vᵢ(τ)·G1 + s·δ·G1   (same exponent as πB, in G1 —
    // needed for the r·B term of πC, which lives in G1)
    var pi_b_g1 = G1.Jacobian.fromAffine(pk.beta_g1);
    pi_b_g1 = pi_b_g1.add(msm.msmG1(pk.b_g1_query, witness) catch unreachable);
    pi_b_g1 = pi_b_g1.add(G1.Jacobian.fromAffine(pk.delta_g1).scalarMul(rand.s));

    // πC = Σ_{priv} wᵢ·l_query + Σⱼ Hⱼ·h_query + s·πA + r·πB_g1 − r·s·δ·G1
    const priv_witness = witness[num_public + 1 ..];
    var pi_c = msm.msmG1(pk.l_query, priv_witness) catch unreachable;
    pi_c = pi_c.add(msm.msmG1(pk.h_query, &h) catch unreachable);
    pi_c = pi_c.add(pi_a.scalarMul(rand.s));
    pi_c = pi_c.add(pi_b_g1.scalarMul(rand.r));
    const rs = rand.r.mul(rand.s);
    pi_c = pi_c.add(G1.Jacobian.fromAffine(pk.delta_g1).scalarMul(rs).negate());

    return .{
        .a = pi_a.toAffine(),
        .b = pi_b.toAffine(),
        .c = pi_c.toAffine(),
    };
}

/// REAL positive control: a deliberately-WRONG "proof" (the group generators,
/// which do not satisfy any real circuit's pairing equation), used to prove
/// the anchor rejects garbage. NOT a real prover — see the harness test.
pub fn brokenProof() Proof {
    return .{
        .a = G1.Affine.generator,
        .b = G2.Affine.generator,
        .c = G1.Affine.generator,
    };
}

/// REAL: a well-formed-but-bogus verifying key (generator points) for the
/// positive control. Not from any real setup — only used to show
/// `bn254.groth16Verify` returns `false` for a non-proof.
pub fn bogusVerifyingKey(ic: []const G1.Affine) VerifyingKey {
    return .{
        .alpha_g1 = G1.Affine.generator,
        .beta_g2 = G2.Affine.generator,
        .gamma_g2 = G2.Affine.generator,
        .delta_g2 = G2.Affine.generator,
        .ic = ic,
    };
}

// ── tests ────────────────────────────────────────────────────────────────

test "positive control: bn254 verifier REJECTS the broken proof (anchor has teeth)" {
    // A bogus vk with 2 IC points (1 public input) and the broken proof.
    const ic = [_]G1.Affine{ G1.Affine.generator, G1.Affine.generator };
    const vk = bogusVerifyingKey(&ic);
    const proof = brokenProof();
    const public = [_]Fr{field.frFromU64(1)};
    const ok = try bn254.groth16Verify(vk, proof, &public);
    try std.testing.expect(!ok); // MUST reject — the equation cannot hold
}

test "setup+prove+verify smoke: knowledge of a square root (1 public input)" {
    if (!gate.prover_core_implemented) return error.SkipZigTest;
    // Circuit: prove knowledge of private `x` with `x·x = out`, `out` public.
    // Witness layout puts the public wire first: w = [1, out, x] (num_public
    // = 1), constraint w[2]·w[2] = w[1].
    const alloc = std.testing.allocator;
    const cons = [_]r1cs.Constraint{.{
        .a = &[_]r1cs.Term{.{ .index = 2, .coeff = Fr.one }},
        .b = &[_]r1cs.Term{.{ .index = 2, .coeff = Fr.one }},
        .c = &[_]r1cs.Term{.{ .index = 1, .coeff = Fr.one }},
    }};
    const sys = r1cs.System{ .num_vars = 3, .constraints = &cons };
    const witness = [_]Fr{ Fr.one, field.frFromU64(25), field.frFromU64(5) };
    try std.testing.expect(sys.isSatisfied(&witness));

    const tw = ToxicWaste{
        .tau = field.frFromU64(7),
        .alpha = field.frFromU64(11),
        .beta = field.frFromU64(13),
        .gamma = field.frFromU64(17),
        .delta = field.frFromU64(19),
    };
    const kp = try setup(2, alloc, sys, 1, &tw);
    defer freeKeyPair(alloc, kp);

    var rand: Randomizers = .{ .r = field.frFromU64(3), .s = field.frFromU64(4) };
    const proof = try prove(2, kp.pk, sys, 1, &witness, &rand);
    try std.testing.expect(try bn254.groth16Verify(kp.vk, proof, witness[1..2]));
}

test "setup rejects degenerate toxic waste (gamma or delta zero)" {
    if (!gate.prover_core_implemented) return error.SkipZigTest;
    const cons = r1cs.example.constraints();
    const sys = r1cs.example.system(&cons);
    const base = ToxicWaste{
        .tau = field.frFromU64(7),
        .alpha = field.frFromU64(11),
        .beta = field.frFromU64(13),
        .gamma = field.frFromU64(17),
        .delta = field.frFromU64(19),
    };
    var zero_gamma = base;
    zero_gamma.gamma = Fr.zero;
    try std.testing.expectError(error.DegenerateToxicWaste, setup(2, std.testing.allocator, sys, 1, &zero_gamma));
    var zero_delta = base;
    zero_delta.delta = Fr.zero;
    try std.testing.expectError(error.DegenerateToxicWaste, setup(2, std.testing.allocator, sys, 1, &zero_delta));
}

test "ToxicWaste.deinit zeroes all five secret scalars" {
    var tw = ToxicWaste{
        .tau = field.frFromU64(7),
        .alpha = field.frFromU64(11),
        .beta = field.frFromU64(13),
        .gamma = field.frFromU64(17),
        .delta = field.frFromU64(19),
    };
    try std.testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&tw), 0));
    tw.deinit();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&tw), 0));
}

test "Randomizers.randomInto fills both scalars in place, distinct and canonical" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a: Randomizers = undefined;
    var b: Randomizers = undefined;
    Randomizers.randomInto(&a, io);
    Randomizers.randomInto(&b, io);
    _ = try Fr.fromBytes(a.r.toBytes());
    _ = try Fr.fromBytes(a.s.toBytes());
    try std.testing.expect(!a.r.eql(a.s));
    try std.testing.expect(!a.r.eql(b.r));
    try std.testing.expect(!a.s.eql(b.s));
}
