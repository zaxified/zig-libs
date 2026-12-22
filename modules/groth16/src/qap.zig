// SPDX-License-Identifier: MIT
//! R1CS → QAP (quadratic arithmetic program) conversion and the divisibility
//! oracle that is THE self-contained teeth-test of this module.
//!
//! Given an R1CS and a witness, the per-constraint dot products
//! `(aᵢ, bᵢ, cᵢ) = (Aᵢ·w, Bᵢ·w, Cᵢ·w)` are the evaluations, at the domain
//! points `ω^i`, of three polynomials `A(x), B(x), C(x)`. Interpolating them
//! (an inverse NTT) and forming `P(x) = A(x)·B(x) − C(x)` gives a polynomial
//! that vanishes on the ENTIRE domain — hence is divisible by the vanishing
//! polynomial `Z(x) = x^n − 1` — **iff every constraint is satisfied**
//! (`aᵢ·bᵢ = cᵢ` for all `i`). The Groth16 quotient is `H(x) = P(x)/Z(x)`.
//!
//! REAL and ungated. `checkDivisible` here MUST agree with
//! `r1cs.System.isSatisfied` on every input — the harness asserts exactly
//! that, which is what proves the FFT/interpolation/division stack correct
//! without needing the (gated) prover core.

const std = @import("std");
const field = @import("field.zig");
const poly = @import("poly.zig");
const fft = @import("fft.zig");
const r1cs = @import("r1cs.zig");
const burn = @import("burn.zig");
const Fr = field.Fr;

/// Interpolates the QAP polynomials for `sys`+`witness` over `Domain(n)`
/// (`n` a power of two `≥ sys.constraints.len`) and returns whether
/// `A·B − C` is divisible by `Z(x) = x^n − 1`. That boolean equals
/// "the witness satisfies the R1CS".
///
/// `n` must be a power of two ≥ the constraint count; slots beyond the
/// constraint count are the trivially-satisfied padding `0·0 = 0`.
/// All scratch is stack-local (sizes `n` and `2n`).
///
/// `error.InvalidCircuit`: `witness` is not `sys.num_vars` long, or a
/// constraint names a variable that does not exist. There is no polynomial to
/// test then (`isSatisfied` answers `false`).
pub const DivisibilityError = error{ DomainTooSmall, InvalidCircuit, PolynomialTooLarge };

pub fn checkDivisible(comptime n: usize, sys: r1cs.System, witness: []const Fr) DivisibilityError!bool {
    // The witness and every array below are secret: the body runs one frame
    // down and the stack it dirtied (its 3n-element arrays included) is zeroed.
    return burn.run(burn.helper_burn + n * burn.per_point_burn, DivisibilityError!bool, checkDivisibleBody, .{ n, sys, witness });
}

fn checkDivisibleBody(comptime n: usize, sys: r1cs.System, witness: []const Fr) DivisibilityError!bool {
    // ⛔ NOT an assert — see `prover.setup` for the measurement. A `false` here
    // would be the wrong answer as well as an unsafe one: the honest answer to
    // "does this witness satisfy a circuit that does not fit the domain" is
    // that the question cannot be asked, not that it does not.
    if (sys.constraints.len > n) return error.DomainTooSmall;
    if (witness.len != sys.num_vars) return error.InvalidCircuit;

    // Evaluation vectors at the domain points.
    var a_evals: [n]Fr = undefined;
    var b_evals: [n]Fr = undefined;
    var c_evals: [n]Fr = undefined;
    for (0..n) |i| {
        if (i < sys.constraints.len) {
            const e = try sys.evalUnburned(i, witness);
            a_evals[i] = e.a;
            b_evals[i] = e.b;
            c_evals[i] = e.c;
        } else {
            a_evals[i] = Fr.zero;
            b_evals[i] = Fr.zero;
            c_evals[i] = Fr.zero;
        }
    }

    // Interpolate to coefficient form (inverse NTT).
    // The lengths below are `n`, `2n - 1` and `n - 1` by construction, so the
    // length errors of `fft` and `poly` cannot occur.
    fft.intt(n, &a_evals) catch unreachable;
    fft.intt(n, &b_evals) catch unreachable;
    fft.intt(n, &c_evals) catch unreachable;

    // P = A·B − C.  A·B has degree ≤ 2n−2, so multiply over a size-2n domain.
    var ab: [2 * n - 1]Fr = undefined;
    fft.mulViaFFT(2 * n, &ab, &a_evals, &b_evals) catch unreachable;

    var p: [2 * n - 1]Fr = undefined;
    poly.sub(&p, &ab, &c_evals) catch unreachable;

    // Divide by Z(x) = x^n − 1; exact ⇔ every constraint satisfied.
    var quotient: [2 * n - 1 - n]Fr = undefined;
    return poly.divByVanishing(&quotient, &p, n) catch |err| switch (err) {
        error.PolynomialTooLarge => |e| e,
        error.LengthMismatch => unreachable,
    };
}

// ── tests ────────────────────────────────────────────────────────────────

test "QAP divisibility agrees with R1CS satisfaction (example circuit)" {
    const cons = r1cs.example.constraints();
    const sys = r1cs.example.system(&cons);
    const good = r1cs.example.goodWitness();
    const bad = r1cs.example.badWitness();

    // Domain n = 2 (1 constraint padded to the next power of two).
    try std.testing.expect(try checkDivisible(2, sys, &good));
    try std.testing.expect(sys.isSatisfied(&good));

    try std.testing.expect(!(try checkDivisible(2, sys, &bad)));
    try std.testing.expect(!sys.isSatisfied(&bad));
}

test "QAP divisibility: divisibility bool tracks satisfaction over many witnesses" {
    // Sweep several x values; out = x·x satisfies, out = x·x + k (k != 0)
    // does not. checkDivisible and isSatisfied must never disagree.
    const cons = r1cs.example.constraints();
    const sys = r1cs.example.system(&cons);
    var x: u64 = 2;
    while (x <= 6) : (x += 1) {
        const good = [_]Fr{ Fr.one, field.frFromU64(x), field.frFromU64(x * x) };
        const bad = [_]Fr{ Fr.one, field.frFromU64(x), field.frFromU64(x * x + 1) };
        try std.testing.expectEqual(sys.isSatisfied(&good), try checkDivisible(2, sys, &good));
        try std.testing.expectEqual(sys.isSatisfied(&bad), try checkDivisible(2, sys, &bad));
        try std.testing.expect(try checkDivisible(2, sys, &good));
        try std.testing.expect(!(try checkDivisible(2, sys, &bad)));
    }
}

test "TEETH: a circuit larger than the domain is REFUSED, not silently truncated" {
    // ⛔ The one failure mode a proof system exists not to have. Every walk over
    // the constraint system stops at the domain size — `columnEvalAtTau`
    // `break`s at `j >= n`, `prove` and this function fill
    // `for (0..n) |j| if (j < sys.constraints.len)` — so a circuit that does not
    // fit was silently CUT DOWN to one that does. The CRS is then built from the
    // truncated circuit, which means the dropped constraints are not merely
    // unproven: they are absent from the statement the verifier checks.
    //
    // The only thing in the way was `std.debug.assert`, compiled out in the very
    // mode README.md and SPEC.md tell you to run. Measured on the circuit below,
    // whose third constraint the witness violates: `isSatisfied` answers `false`,
    // Debug panicked, and ReleaseFast ran on into undefined behaviour — observed
    // as SIGSEGV inside this function on one host and, on another run of the same
    // code, as this oracle answering `true` with `bn254.groth16Verify` accepting
    // the proof. Undefined is undefined; both are the same missing check.
    const T = r1cs.Term;
    const sq = [_]T{.{ .index = 2, .coeff = Fr.one }};
    const out = [_]T{.{ .index = 1, .coeff = Fr.one }};
    const other = [_]T{.{ .index = 3, .coeff = Fr.one }};
    const cons = [_]r1cs.Constraint{
        .{ .a = &sq, .b = &sq, .c = &out }, // x·x = out
        .{ .a = &sq, .b = &sq, .c = &out }, // again
        .{ .a = &other, .b = &other, .c = &out }, // z·z = out — the one that gets DROPPED
    };
    const sys = r1cs.System{ .num_vars = 4, .constraints = &cons };
    // x = 5, out = 25, z = 7: the first two constraints hold, the third does not.
    const w = [_]Fr{ Fr.one, field.frFromU64(25), field.frFromU64(5), field.frFromU64(7) };

    // The honest oracle says what is true.
    try std.testing.expect(!sys.isSatisfied(&w));
    // And the QAP side now refuses to answer rather than answering wrongly —
    // "does this witness satisfy a circuit that does not fit the domain" has no
    // `false` answer, only a refusal.
    try std.testing.expectError(error.DomainTooSmall, checkDivisible(2, sys, &w));

    // Control: the SAME circuit at a domain big enough for it is answered, and
    // answered correctly. Without this, the refusal above could be any failure.
    try std.testing.expect(!try checkDivisible(4, sys, &w));
    const w_ok = [_]Fr{ Fr.one, field.frFromU64(25), field.frFromU64(5), field.frFromU64(5) };
    try std.testing.expect(sys.isSatisfied(&w_ok));
    try std.testing.expect(try checkDivisible(4, sys, &w_ok));
}

// A circuit whose A, B and C rows are three different linear combinations:
// w1*w2 = w3 and (w1+w2)*w3 = w4, witness [1, 3, 5, 15, 120]. (The
// mutation audit found that no other circuit here told a row's A from its B.)
const mix_cons = [_]r1cs.Constraint{
    .{ .a = &.{.{ .index = 1, .coeff = Fr.one }}, .b = &.{.{ .index = 2, .coeff = Fr.one }}, .c = &.{.{ .index = 3, .coeff = Fr.one }} },
    .{ .a = &.{ .{ .index = 1, .coeff = Fr.one }, .{ .index = 2, .coeff = Fr.one } }, .b = &.{.{ .index = 3, .coeff = Fr.one }}, .c = &.{.{ .index = 4, .coeff = Fr.one }} },
};
const mix_good = [_]Fr{ Fr.one, field.frFromU64(3), field.frFromU64(5), field.frFromU64(15), field.frFromU64(120) };
const mix_bad = [_]Fr{ Fr.one, field.frFromU64(3), field.frFromU64(5), field.frFromU64(15), field.frFromU64(121) };

noinline fn dirtyStack() void {
    var buf: [48 * 1024]u8 = undefined;
    for (&buf, 0..) |*byte, i| byte.* = @truncate((i *% 2654435761) >> 7); // varying: a constant offset cancels
    std.mem.doNotOptimizeAway(&buf);
}

test "checkDivisible: a circuit exactly as large as the domain, and one row short of it" {
    // Mutant: `sys.constraints.len > n` -> `>=` refuses a full domain.
    const sys = r1cs.System{ .num_vars = 5, .constraints = &mix_cons };
    try std.testing.expect(sys.isSatisfied(&mix_good));
    try std.testing.expectEqual(true, try checkDivisible(2, sys, &mix_good));
    try std.testing.expectEqual(false, try checkDivisible(2, sys, &mix_bad));
    try std.testing.expectEqual(true, try checkDivisible(4, sys, &mix_good));
    try std.testing.expectError(error.DomainTooSmall, checkDivisible(1, sys, &mix_good));
}

test "checkDivisible: A, B and C rows are told apart, and padding rows are zero over a dirty stack" {
    // Mutants: `b_evals[i] = e.b` -> `e.a`; the padding `a_evals[i] = Fr.zero` /
    // `b_evals[i] = Fr.zero` dropped (the arrays are `undefined`, and the old
    // stack happened to be zero).
    const sys = r1cs.System{ .num_vars = 5, .constraints = &mix_cons };
    @call(.never_inline, dirtyStack, .{});
    try std.testing.expectEqual(true, try checkDivisible(8, sys, &mix_good));
    @call(.never_inline, dirtyStack, .{});
    try std.testing.expectEqual(false, try checkDivisible(8, sys, &mix_bad));
}
