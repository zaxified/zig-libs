// SPDX-License-Identifier: MIT

//! mpf_test — the multi-point FSS harness.
//!
//! Labels, kept in the same vocabulary the rest of the repo uses:
//!
//!   EXTERNAL — a vector produced outside this repo. There IS one here, and it
//!              is inherited rather than newly generated: an `Mpf` key is the
//!              concatenation of `dpf` keys, and `dpf`'s keys are pinned
//!              byte-exact by `kat_vectors.zig` (an independent Python
//!              re-derivation of BGI16 Fig. 1). Composing two recorded vectors
//!              into one `Mpf` key and asserting the serialized bytes reproduce
//!              both, at the right offsets, anchors this module's Gen and its
//!              encoding against something this implementation did not compute.
//!              **No vector in this file was computed by this implementation
//!              and then presented as an anchor.**
//!   DERIVED  — computed a second, structurally different way and required to
//!              agree (e.g. the summed `eval` against the plaintext multi-point
//!              function; the `k=1` path against `dpf` directly).
//!   SELF     — a round-trip or property of this module against itself.
//!   LEAK     — an executable demonstration of a real leak, run as a negative
//!              control so the corresponding non-leak claim has teeth.
//!
//! What is NOT claimed anywhere here: that the summed multi-point *evaluation*
//! has an external anchor. It does not — there is no published vector for
//! "sum of k BGI DPFs" in this module's PRG. The components are externally
//! anchored; their sum is checked by re-derivation only, and that distinction
//! is kept visible rather than blurred into the word "KAT".

const std = @import("std");
const dpf_mod = @import("dpf.zig");
const mpf_mod = @import("mpf.zig");
const kat_vectors = @import("kat_vectors.zig");
const prg_mod = @import("prg.zig");

const testing = std.testing;
const Mpf = mpf_mod.Mpf;
const Dpf = dpf_mod.Dpf;

/// Deterministic, mutually distinct seeds, so every failure here is permanent
/// rather than a flake. NOT a production pattern: `genWithSeeds` requires
/// independent CSPRNG seeds.
fn detSeed(tag: u64) prg_mod.Seed {
    var h: [32]u8 = undefined;
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, tag, .little);
    std.crypto.hash.sha2.Sha256.hash(&buf, &h, .{});
    return h[0..16].*;
}

fn detSeeds(comptime k: usize, tag: u64) [2][k]prg_mod.Seed {
    var s0: [k]prg_mod.Seed = undefined;
    var s1: [k]prg_mod.Seed = undefined;
    for (0..k) |j| {
        s0[j] = detSeed(tag *% 1_000_003 +% @as(u64, j) *% 2 +% 0);
        s1[j] = detSeed(tag *% 1_000_003 +% @as(u64, j) *% 2 +% 1);
    }
    return .{ s0, s1 };
}

// ── correctness across awkward geometries ─────────────────────────────────

test "SELF: full-domain reconstruction for k=1..domain_size, incl. k == domain_size" {
    // The geometries the brief calls awkward, each run exhaustively over the
    // whole domain rather than at sampled points.
    const cases = .{
        .{ .n = 1, .k = 1 }, // smallest domain, one point
        .{ .n = 1, .k = 2 }, // k == domain_size: every point is a point
        .{ .n = 2, .k = 4 }, // k == domain_size again, larger
        .{ .n = 3, .k = 2 },
        .{ .n = 3, .k = 7 }, // k one below the domain size
        .{ .n = 3, .k = 8 }, // k == domain_size
        .{ .n = 4, .k = 3 },
        .{ .n = 5, .k = 5 },
        .{ .n = 6, .k = 1 }, // the single-point case, through the multi path
    };
    inline for (cases) |c| {
        const M = Mpf(c.n, 4, c.k);
        // Points spread over the domain, values distinct and non-trivial.
        var alphas: [c.k]M.Index = undefined;
        var betas: [c.k]M.Elem = undefined;
        for (0..c.k) |j| {
            alphas[j] = @intCast((j * 7 + 1) % M.domain_size);
            betas[j] = @intCast(j * 0x01010101 + 1);
        }
        const seeds = detSeeds(c.k, c.n * 31 + c.k);
        var keys: [2]M.Key = undefined;
        try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);

        var e0: [M.domain_size]M.Elem = undefined;
        var e1: [M.domain_size]M.Elem = undefined;
        try M.evalAll(0, &keys[0], &e0);
        try M.evalAll(1, &keys[1], &e1);
        try testing.expectEqual(@as(?usize, null), try M.firstMismatch(&e0, &e1, alphas, betas));
    }
}

test "SELF: repeated indices sum, and that is the shared function's definition" {
    // Two instances on the SAME point: the multi-point function takes the sum
    // of their values there. Asserted directly against a hand-written expected
    // vector rather than only through `firstMismatch`, so the semantic is
    // pinned independently of the checker that encodes it.
    const M = Mpf(3, 4, 3);
    const alphas: [3]M.Index = .{ 5, 5, 2 }; // 5 twice
    const betas: [3]M.Elem = .{ 10, 32, 7 };
    const seeds = detSeeds(3, 777);
    var keys: [2]M.Key = undefined;
    try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);

    var e0: [8]M.Elem = undefined;
    var e1: [8]M.Elem = undefined;
    try M.evalAll(0, &keys[0], &e0);
    try M.evalAll(1, &keys[1], &e1);

    const want = [8]M.Elem{ 0, 0, 7, 0, 0, 42, 0, 0 }; // 10+32 at index 5
    for (want, 0..) |w, x| try testing.expectEqual(w, e0[x] +% e1[x]);
    try testing.expectEqual(@as(?usize, null), try M.firstMismatch(&e0, &e1, alphas, betas));

    // All three points on ONE index: the extreme of the same rule.
    const M1 = Mpf(2, 4, 3);
    const a1: [3]M1.Index = .{ 3, 3, 3 };
    const b1: [3]M1.Elem = .{ 1, 2, 4 };
    const s1 = detSeeds(3, 778);
    var k1: [2]M1.Key = undefined;
    try M1.genWithSeeds(&a1, &b1, &s1[0], &s1[1], &k1);
    var f0: [4]M1.Elem = undefined;
    var f1: [4]M1.Elem = undefined;
    try M1.evalAll(0, &k1[0], &f0);
    try M1.evalAll(1, &k1[1], &f1);
    try testing.expectEqual(@as(M1.Elem, 7), f0[3] +% f1[3]);
    try testing.expectEqual(@as(M1.Elem, 0), f0[0] +% f1[0]);
}

test "SELF: k=0 is a total no-op — zero-byte key, all-zero function" {
    // A boundary case, not a use case: asserted because a zero-length key and
    // an empty instance loop are exactly where an off-by-one or a division by
    // `k` would surface.
    const M = Mpf(4, 4, 0);
    try testing.expectEqual(@as(usize, 0), M.Key.serialized_len);
    const alphas: [0]M.Index = .{};
    const betas: [0]M.Elem = .{};
    const s0: [0]prg_mod.Seed = .{};
    const s1: [0]prg_mod.Seed = .{};
    var keys: [2]M.Key = undefined;
    try M.genWithSeeds(&alphas, &betas, &s0, &s1, &keys);

    var e0: [16]M.Elem = undefined;
    var e1: [16]M.Elem = undefined;
    try M.evalAll(0, &keys[0], &e0);
    try M.evalAll(1, &keys[1], &e1);
    for (0..16) |x| {
        try testing.expectEqual(@as(M.Elem, 0), e0[x]);
        try testing.expectEqual(@as(M.Elem, 0), e1[x]);
    }
    try testing.expectEqual(@as(?usize, null), try M.firstMismatch(&e0, &e1, alphas, betas));

    // The zero-byte key still round-trips through the codec.
    var buf: [0]u8 = undefined;
    keys[0].toBytes(&buf);
    var dummy: M.Key = undefined;
    M.Key.fromBytes(&dummy, &buf);
}

test "DERIVED: k=1 is byte-for-byte the existing single-point path" {
    // The strongest possible statement of "k=1 must equal the DPF": not "it
    // retrieves the same value" but "it is the same key material and the same
    // evaluations", compared through the serialized bytes a peer would see.
    const D = Dpf(6, 8);
    const M = Mpf(6, 8, 1);
    const alpha: D.Index = 37;
    const beta: D.Elem = 0x0BADF00DDEADBEEF;
    const s0 = detSeed(4001);
    const s1 = detSeed(4002);

    var single: [2]D.Key = undefined;
    try D.genWithSeeds(&alpha, &beta, &s0, &s1, &single);
    var multi: [2]M.Key = undefined;
    try M.genWithSeeds(&.{alpha}, &.{beta}, &.{s0}, &.{s1}, &multi);

    try testing.expectEqual(@as(usize, D.Key.serialized_len), M.Key.serialized_len);
    inline for (0..2) |b| {
        var a: [D.Key.serialized_len]u8 = undefined;
        var c: [M.Key.serialized_len]u8 = undefined;
        single[b].toBytes(&a);
        multi[b].toBytes(&c);
        try testing.expectEqualSlices(u8, &a, &c);
    }
    // …and the evaluations agree at every point, both summed and per-instance.
    for (0..D.domain_size) |x| {
        const xi: D.Index = @intCast(x);
        var each: [1]M.Elem = undefined;
        M.evalEach(0, &multi[0], xi, &each);
        try testing.expectEqual(D.eval(0, &single[0], xi), M.eval(0, &multi[0], xi));
        try testing.expectEqual(D.eval(0, &single[0], xi), each[0]);
        try testing.expectEqual(D.eval(1, &single[1], xi), M.eval(1, &multi[1], xi));
    }
}

test "DERIVED: evalEach's components sum to eval, and each component is its own DPF" {
    const M = Mpf(5, 4, 4);
    const alphas: [4]M.Index = .{ 0, 17, 31, 8 };
    const betas: [4]M.Elem = .{ 1, 2, 3, 4 };
    const seeds = detSeeds(4, 909);
    var keys: [2]M.Key = undefined;
    try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);

    for (0..M.domain_size) |x| {
        const xi: M.Index = @intCast(x);
        inline for (0..2) |b| {
            var each: [4]M.Elem = undefined;
            M.evalEach(b, &keys[b], xi, &each);
            var sum: M.Elem = 0;
            for (each) |e| sum +%= e;
            try testing.expectEqual(M.eval(b, &keys[b], xi), sum);
        }
        // Component j, taken alone across both parties, IS the point function
        // f_{α_j, β_j} — the property `pir`'s k-record retrieval depends on.
        var each0: [4]M.Elem = undefined;
        var each1: [4]M.Elem = undefined;
        M.evalEach(0, &keys[0], xi, &each0);
        M.evalEach(1, &keys[1], xi, &each1);
        for (0..4) |j| {
            const want: M.Elem = if (x == @as(usize, alphas[j])) betas[j] else 0;
            try testing.expectEqual(want, each0[j] +% each1[j]);
        }
    }
}

// ── the interleaved prefix walk vs the naive per-point oracle ─────────────
//
// `evalEachFullWith` descends all `k` trees in ONE pass over the domain
// prefix. It must produce EXACTLY what the per-point path produces — bit for
// bit, instance for instance, for both parties — because `pir` swaps one for
// the other inside its server loop and the swap must be invisible.
//
// The oracle is `evalEach`, and it is deliberately left naive: it re-walks
// every tree from its root for each `x` and shares no traversal state with the
// interleaved walk. **Nothing below compares the fast path against itself.**
//
// What each test is teeth for (mutation-checked, see SPEC.md):
//   - per-instance values      → catches any cross-instance state mix-up
//                                (one tree's CW applied to another, one
//                                instance's control bit gating all of them,
//                                one instance's state not advanced).
//   - emission ORDER and count → catches a traversal-order change that is
//                                internally consistent (children visited
//                                right-first with `base` adjusted to match
//                                leaves every value correct at its own index).
//   - prefix boundaries        → catches an off-by-one in the tail pruning.

/// Collects `(x, shares)` pairs from `evalEachFullWith` in emission order.
/// Deliberately records the ORDER as well as the values: an interleaving bug
/// that reorders the walk while keeping every value at its right index is
/// invisible to a value-only comparison.
fn EachSink(comptime M: type) type {
    return struct {
        const K = M.points;
        vals: []M.Elem, // K per emission, in emission order
        xs: []usize, // the emitted index, in emission order
        n: *usize,

        fn emit(self: @This(), x: usize, shares: *const [K]M.Elem) void {
            const i = self.n.*;
            self.xs[i] = x;
            for (shares, 0..) |v, j| self.vals[i * K + j] = v;
            self.n.* = i + 1;
        }
    };
}

fn ElemSink(comptime M: type) type {
    return struct {
        vals: []M.Elem,
        xs: []usize,
        n: *usize,

        fn emit(self: @This(), x: usize, v: M.Elem) void {
            const i = self.n.*;
            self.xs[i] = x;
            self.vals[i] = v;
            self.n.* = i + 1;
        }
    };
}

test "DERIVED: evalEachFullWith == evalEach, instance for instance, both parties" {
    // Full domains, across the geometries the correctness sweep uses. Betas are
    // pairwise distinct so that a permutation of the k components — the most
    // plausible "it comes out the same either way" bug — cannot hide.
    const cases = .{
        .{ .n = 1, .k = 1 }, // smallest domain, one instance
        .{ .n = 1, .k = 2 }, // k == domain_size
        .{ .n = 2, .k = 4 },
        .{ .n = 3, .k = 2 },
        .{ .n = 4, .k = 3 },
        .{ .n = 5, .k = 5 },
        .{ .n = 6, .k = 1 }, // the single-instance case through the multi path
        .{ .n = 8, .k = 4 }, // a domain deep enough for the walk to matter
    };
    inline for (cases) |c| {
        const M = Mpf(c.n, 4, c.k);
        var alphas: [c.k]M.Index = undefined;
        var betas: [c.k]M.Elem = undefined;
        for (0..c.k) |j| {
            alphas[j] = @intCast((j * 7 + 1) % M.domain_size);
            betas[j] = @intCast(j * 0x01010101 + 1); // pairwise distinct
        }
        const seeds = detSeeds(c.k, c.n * 131 + c.k);
        var keys: [2]M.Key = undefined;
        try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);

        inline for (.{ 0, 1 }) |b| {
            var vals: [M.domain_size * c.k]M.Elem = undefined;
            var xs: [M.domain_size]usize = undefined;
            var n: usize = 0;
            const Sink = EachSink(M);
            try M.evalEachFullWith(
                b,
                &keys[b],
                M.domain_size,
                Sink{ .vals = &vals, .xs = &xs, .n = &n },
                Sink.emit,
            );

            // every domain point emitted exactly once, in ascending order
            try testing.expectEqual(M.domain_size, n);
            for (0..M.domain_size) |x| try testing.expectEqual(x, xs[x]);

            // …and each emission is the naive per-point evaluation, per instance
            for (0..M.domain_size) |x| {
                var want: [c.k]M.Elem = undefined;
                M.evalEach(b, &keys[b], @intCast(x), &want);
                try testing.expectEqualSlices(
                    M.Elem,
                    &want,
                    vals[x * c.k ..][0..c.k],
                );
            }
        }
    }
}

test "DERIVED: the interleaved walk over a PREFIX matches evalEach, and never touches the tail" {
    // The contract `pir` depends on: a domain sized generously above the
    // record count, of which only the leading `count` indices are evaluated.
    // Points placed inside the prefix, exactly at its last index, one past it,
    // and at the far end of the domain — the ones outside must simply never
    // be seen, and must not perturb the ones inside.
    const M = Mpf(10, 4, 3);
    const prefix_len = 300;
    const point_sets = [_][3]M.Index{
        .{ 0, 150, 299 }, // all inside
        .{ 299, 300, 301 }, // straddling the boundary
        .{ 1023, 512, 300 }, // all outside
        .{ 7, 1023, 7 }, // repeated index, one outside
    };
    for (point_sets, 0..) |alphas, t| {
        const betas: [3]M.Elem = .{ 1, 0xDEADBEEF, 0 }; // incl. β = 0
        const seeds = detSeeds(3, 31337 + t);
        var keys: [2]M.Key = undefined;
        try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);
        inline for (.{ 0, 1 }) |b| {
            var vals: [prefix_len * 3]M.Elem = undefined;
            var xs: [prefix_len]usize = undefined;
            var n: usize = 0;
            const Sink = EachSink(M);
            try M.evalEachFullWith(
                b,
                &keys[b],
                prefix_len,
                Sink{ .vals = &vals, .xs = &xs, .n = &n },
                Sink.emit,
            );
            try testing.expectEqual(@as(usize, prefix_len), n);
            for (0..prefix_len) |x| {
                try testing.expectEqual(x, xs[x]);
                var want: [3]M.Elem = undefined;
                M.evalEach(b, &keys[b], @intCast(x), &want);
                try testing.expectEqualSlices(M.Elem, &want, vals[x * 3 ..][0..3]);
            }
        }
    }
}

test "SELF: prefix boundaries — 0, 1, a full subtree, a straddle, and the whole domain" {
    // Where an off-by-one in the tail pruning lives. Each length is checked
    // for the exact emission count AND the exact index set, so "one too many"
    // and "one too few" are both caught, in both directions.
    const M = Mpf(9, 4, 2);
    const alphas: [2]M.Index = .{ 3, 400 };
    const betas: [2]M.Elem = .{ 9, 11 };
    const seeds = detSeeds(2, 4242);
    var keys: [2]M.Key = undefined;
    try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);

    for ([_]usize{ 0, 1, 2, 255, 256, 257, 511, 512 }) |count| {
        inline for (.{ 0, 1 }) |b| {
            var vals: [512 * 2]M.Elem = undefined;
            var xs: [512]usize = undefined;
            var n: usize = 0;
            const Sink = EachSink(M);
            try M.evalEachFullWith(
                b,
                &keys[b],
                count,
                Sink{ .vals = &vals, .xs = &xs, .n = &n },
                Sink.emit,
            );
            try testing.expectEqual(count, n);
            for (0..count) |x| {
                try testing.expectEqual(x, xs[x]);
                var want: [2]M.Elem = undefined;
                M.evalEach(b, &keys[b], @intCast(x), &want);
                try testing.expectEqualSlices(M.Elem, &want, vals[x * 2 ..][0..2]);
            }
        }
    }
}

test "DERIVED: the summed forms (evalFull / evalFullWith) equal the naive evalAll" {
    // The multi-point function's own value over the same single walk. Checked
    // against `evalAll` — the naive loop over `eval`, which is itself a loop
    // over `dpf.eval` — so the summing step is anchored independently of the
    // per-instance comparison above.
    inline for (.{ .{ .n = 4, .k = 3 }, .{ .n = 8, .k = 2 }, .{ .n = 6, .k = 5 } }) |c| {
        const M = Mpf(c.n, 4, c.k);
        var alphas: [c.k]M.Index = undefined;
        var betas: [c.k]M.Elem = undefined;
        for (0..c.k) |j| {
            alphas[j] = @intCast((j * 11 + 2) % M.domain_size);
            betas[j] = @intCast(j * 0x02020202 + 3);
        }
        const seeds = detSeeds(c.k, c.n * 977 + c.k);
        var keys: [2]M.Key = undefined;
        try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);

        inline for (.{ 0, 1 }) |b| {
            var naive: [M.domain_size]M.Elem = undefined;
            var fast: [M.domain_size]M.Elem = undefined;
            try M.evalAll(b, &keys[b], &naive);
            try M.evalFull(b, &keys[b], &fast);
            try testing.expectEqualSlices(M.Elem, &naive, &fast);

            // the streaming form emits the same values, in order, once each
            var vals: [M.domain_size]M.Elem = undefined;
            var xs: [M.domain_size]usize = undefined;
            var n: usize = 0;
            const Sink = ElemSink(M);
            try M.evalFullWith(
                b,
                &keys[b],
                M.domain_size,
                Sink{ .vals = &vals, .xs = &xs, .n = &n },
                Sink.emit,
            );
            try testing.expectEqual(M.domain_size, n);
            for (0..M.domain_size) |x| try testing.expectEqual(x, xs[x]);
            try testing.expectEqualSlices(M.Elem, &naive, &vals);
        }
        // and both parties' prefix evaluations still reconstruct f_{A,B}
        var f0: [M.domain_size]M.Elem = undefined;
        var f1: [M.domain_size]M.Elem = undefined;
        try M.evalFull(0, &keys[0], &f0);
        try M.evalFull(1, &keys[1], &f1);
        try testing.expectEqual(@as(?usize, null), try M.firstMismatch(&f0, &f1, alphas, betas));
    }
}

test "DERIVED: k=1's interleaved walk is dpf.evalFull; k=0 emits the prefix with nothing in it" {
    // The two degenerate ends of the bundle. k=1 must be the single-tree walk
    // exactly — same values, same indices — and k=0 must still be a defined,
    // total traversal rather than a special case someone forgot.
    const D = Dpf(7, 8);
    const M1 = Mpf(7, 8, 1);
    const s0 = detSeed(6001);
    const s1 = detSeed(6002);
    var single: [2]D.Key = undefined;
    try D.genWithSeeds(&55, &0x0BADF00DDEADBEEF, &s0, &s1, &single);
    var multi: [2]M1.Key = undefined;
    try M1.genWithSeeds(&.{55}, &.{0x0BADF00DDEADBEEF}, &.{s0}, &.{s1}, &multi);
    inline for (.{ 0, 1 }) |b| {
        var want: [D.domain_size]D.Elem = undefined;
        var got: [M1.domain_size]M1.Elem = undefined;
        try D.evalFull(b, &single[b], &want);
        try M1.evalFull(b, &multi[b], &got);
        try testing.expectEqualSlices(D.Elem, &want, &got);
    }

    const M0 = Mpf(5, 4, 0);
    var keys0: [2]M0.Key = undefined;
    try M0.genWithSeeds(&.{}, &.{}, &.{}, &.{}, &keys0);
    var xs: [32]usize = undefined;
    var vals: [0]M0.Elem = undefined;
    var n: usize = 0;
    const Sink = EachSink(M0);
    try M0.evalEachFullWith(0, &keys0[0], 20, Sink{ .vals = &vals, .xs = &xs, .n = &n }, Sink.emit);
    try testing.expectEqual(@as(usize, 20), n);
    for (0..20) |x| try testing.expectEqual(x, xs[x]);
}

test "SELF: the emitted index sequence is identical for every key and every party" {
    // The side-channel statement, as an executable one: the walk's shape is a
    // function of `count` alone. It prunes on the index range only, never on a
    // seed, a control bit or an evaluated share — so a server's memory access
    // pattern carries nothing about the client's points. Keys spanning the
    // domain's extremes, plus arbitrary non-key bytes decoded as a key.
    const M = Mpf(8, 4, 3);
    const count = 200;
    const alpha_sets = [_][3]M.Index{
        .{ 0, 1, 2 },
        .{ 255, 254, 253 },
        .{ 0, 128, 255 },
        .{ 77, 77, 77 },
    };
    var reference: [count]usize = undefined;
    var have_reference = false;

    for (alpha_sets, 0..) |alphas, t| {
        const seeds = detSeeds(3, 808 + t);
        var keys: [2]M.Key = undefined;
        try M.genWithSeeds(&alphas, &.{ 1, 1, 1 }, &seeds[0], &seeds[1], &keys);
        inline for (.{ 0, 1 }) |b| {
            var xs: [count]usize = undefined;
            var vals: [count * 3]M.Elem = undefined;
            var n: usize = 0;
            const Sink = EachSink(M);
            try M.evalEachFullWith(b, &keys[b], count, Sink{ .vals = &vals, .xs = &xs, .n = &n }, Sink.emit);
            try testing.expectEqual(@as(usize, count), n);
            if (have_reference) {
                try testing.expectEqualSlices(usize, &reference, &xs);
            } else {
                reference = xs;
                have_reference = true;
            }
        }
    }

    // …and for key material that is not a key at all.
    var buf: [M.Key.serialized_len]u8 = undefined;
    for (&buf, 0..) |*byte, i| byte.* = @truncate(i *% 197 +% 13);
    var junk: M.Key = undefined;
    M.Key.fromBytes(&junk, &buf);
    var xs: [count]usize = undefined;
    var vals: [count * 3]M.Elem = undefined;
    var n: usize = 0;
    const Sink = EachSink(M);
    try M.evalEachFullWith(1, &junk, count, Sink{ .vals = &vals, .xs = &xs, .n = &n }, Sink.emit);
    try testing.expectEqual(@as(usize, count), n);
    try testing.expectEqualSlices(usize, &reference, &xs);
}

// ── EXTERNAL: the inherited anchor ────────────────────────────────────────

test "EXTERNAL: an Mpf key reproduces two independently-derived DPF KAT vectors" {
    // The anchor question, answered by composition rather than by generating
    // new vectors: `kat_vectors.v0` and `.v3` were produced by an INDEPENDENT
    // Python re-derivation of BGI16 Fig. 1 (see SPEC.md). Both are n=4, L=4, so
    // they can be the two instances of one `Mpf(4,4,2)` key. If this module's
    // Gen or its encoding deviated at all — a reordered instance, a stray
    // header, a shared seed, a different offset — these bytes would not match.
    const v0 = kat_vectors.v0;
    const v3 = kat_vectors.v3;
    // The vectors are stated over the SHA-256 PRG (see kat_test.zig); the
    // construction and the encoding under test here are the same code in every
    // instantiation, so this still anchors both.
    const M = mpf_mod.MpfWith(prg_mod.Sha256Prg, 4, 4, 2);

    const alphas: [2]M.Index = .{ @intCast(v0.alpha), @intCast(v3.alpha) };
    const betas: [2]M.Elem = .{ @intCast(v0.beta), @intCast(v3.beta) };
    var keys: [2]M.Key = undefined;
    try M.genWithSeeds(
        &alphas,
        &betas,
        &.{ v0.seed0, v3.seed0 },
        &.{ v0.seed1, v3.seed1 },
        &keys,
    );

    // Gen anchor: each sub-key's correction-word portion must be the recorded
    // bytes, for BOTH parties (they share correction words).
    inline for (0..2) |party| {
        var cw_a: [M.Dpf.Key.cw_serialized_len]u8 = undefined;
        var cw_b: [M.Dpf.Key.cw_serialized_len]u8 = undefined;
        keys[party].keys[0].serializeCw(&cw_a);
        keys[party].keys[1].serializeCw(&cw_b);
        try testing.expectEqualSlices(u8, v0.cw, &cw_a);
        try testing.expectEqualSlices(u8, v3.cw, &cw_b);
    }

    // Encoding anchor: the recorded bytes must appear in the SERIALIZED multi
    // key at the offsets the layout predicts — seed, then CWs, per instance,
    // with nothing in between.
    var wire: [M.Key.serialized_len]u8 = undefined;
    keys[0].toBytes(&wire);
    const sub = M.Key.sub_serialized_len;
    try testing.expectEqualSlices(u8, &v0.seed0, wire[0..16]);
    try testing.expectEqualSlices(u8, v0.cw, wire[16..sub]);
    try testing.expectEqualSlices(u8, &v3.seed0, wire[sub..][0..16]);
    try testing.expectEqualSlices(u8, v3.cw, wire[sub + 16 ..][0 .. sub - 16]);

    // Eval anchor: the per-instance evaluations must be the recorded
    // full-domain values. The SUM is not externally anchored — no published
    // vector exists for it — so it is only checked as a re-derivation.
    for (0..M.domain_size) |x| {
        const xi: M.Index = @intCast(x);
        var each0: [2]M.Elem = undefined;
        var each1: [2]M.Elem = undefined;
        M.evalEach(0, &keys[0], xi, &each0);
        M.evalEach(1, &keys[1], xi, &each1);
        try testing.expectEqual(v0.eval0[x], @as(u64, each0[0]));
        try testing.expectEqual(v3.eval0[x], @as(u64, each0[1]));
        try testing.expectEqual(v0.eval1[x], @as(u64, each1[0]));
        try testing.expectEqual(v3.eval1[x], @as(u64, each1[1]));
        // DERIVED: the summed eval is the sum of the anchored components.
        try testing.expectEqual(
            @as(M.Elem, @truncate(v0.eval0[x])) +% @as(M.Elem, @truncate(v3.eval0[x])),
            M.eval(0, &keys[0], xi),
        );
    }
}

// ── the encoding: no length field, by construction ────────────────────────

test "SELF: the key encoding is a compile-time constant with no count field" {
    // `k` is comptime, so `serialized_len` is comptime and `fromBytes` takes a
    // fixed-size array pointer. There is no count in the bytes to trust — the
    // property `pir` depends on, preserved from `dpf` and asserted rather than
    // assumed.
    inline for (.{ 0, 1, 2, 7 }) |k| {
        const M = Mpf(8, 4, k);
        const D = Dpf(8, 4);
        try testing.expectEqual(k * D.Key.serialized_len, M.Key.serialized_len);
        // The decoder's parameter type is a pointer to an array of exactly
        // that length: a compile-time fact, so a mismatched length cannot even
        // be expressed at the call site.
        const Param = @typeInfo(@TypeOf(M.Key.fromBytes)).@"fn".param_types[1].?;
        try testing.expectEqual(
            @as(type, *const [M.Key.serialized_len]u8),
            Param,
        );
    }
}

test "SELF: key round-trips through the codec for arbitrary key material" {
    const M = Mpf(5, 8, 3);
    var key: M.Key = undefined;
    for (&key.keys, 0..) |*sub, j| {
        for (&sub.seed, 0..) |*b, i| b.* = @truncate(j * 41 + i * 7 + 1);
        for (&sub.cw, 0..) |*c, i| {
            for (&c.s_cw, 0..) |*b, q| b.* = @truncate(j * 13 + i * 5 + q);
            c.t_cw_l = @truncate(i + j);
            c.t_cw_r = @truncate(i + j + 1);
        }
        sub.cw_final = @as(u64, j) *% 0x0123456789ABCDEF +% 7;
    }
    var buf: [M.Key.serialized_len]u8 = undefined;
    key.toBytes(&buf);
    var back: M.Key = undefined;
    M.Key.fromBytes(&back, &buf);
    var buf2: [M.Key.serialized_len]u8 = undefined;
    back.toBytes(&buf2);
    try testing.expectEqualSlices(u8, &buf, &buf2);
    for (key.keys, back.keys) |a, b| {
        try testing.expectEqualSlices(u8, &a.seed, &b.seed);
        try testing.expectEqual(a.cw_final, b.cw_final);
    }
}

// ── seed independence: the guard, and the leak it guards against ──────────

test "SELF: genWithSeeds rejects byte-identical seeds anywhere among the 2k" {
    const M = Mpf(4, 4, 3);
    const alphas: [3]M.Index = .{ 1, 2, 3 };
    const betas: [3]M.Elem = .{ 1, 1, 1 };
    const good = detSeeds(3, 12345);
    var scratch: [2]M.Key = undefined;
    try M.genWithSeeds(&alphas, &betas, &good[0], &good[1], &scratch);

    // the same pair handed to two instances — the plumbing bug this catches
    var s0 = good[0];
    s0[2] = s0[0];
    var s1 = good[1];
    s1[2] = s1[0];
    try testing.expectError(error.SeedReuse, M.genWithSeeds(&alphas, &betas, &s0, &s1, &scratch));

    // a single duplicate on one side only
    var s0b = good[0];
    s0b[1] = s0b[0];
    try testing.expectError(error.SeedReuse, M.genWithSeeds(&alphas, &betas, &s0b, &good[1], &scratch));

    // a party-0 seed equal to a party-1 seed (the within-pair reuse `dpf`
    // already forbids, checked here because the bundle is where it gets lost)
    var s1c = good[1];
    s1c[0] = good[0][0];
    try testing.expectError(error.SeedReuse, M.genWithSeeds(&alphas, &betas, &good[0], &s1c, &scratch));

    // every pair of the six
    for (0..6) |i| for (0..i) |j| {
        var s = good;
        s[i / 3][i % 3] = s[j / 3][j % 3];
        try testing.expectError(error.SeedReuse, M.genWithSeeds(&alphas, &betas, &s[0], &s[1], &scratch));
    };
}

test "LEAK: with seeds REUSED across instances, the shared index prefix is readable" {
    // The negative control for the guard above, and the answer to "does the
    // relationship between the indices leak?" for the construction WITHOUT the
    // guard. Built with `dpf` directly so it demonstrates the mechanism rather
    // than testing around the rejection.
    //
    // Gen's state at level i depends on the seeds and on α's bits 1..i-1, and
    // cw[i-1] additionally on α_i. So under identical seeds, two indices
    // agreeing on their top p bits produce byte-identical correction words for
    // exactly the first p levels — a server reads the common-prefix length
    // straight out of the bytes it was sent.
    const D = Dpf(8, 4);
    const s0 = detSeed(555);
    const s1 = detSeed(556);
    const a: D.Index = 0b10110000;
    const b: D.Index = 0b10110010; // agrees with `a` on the top 6 bits
    const common_prefix = 6;

    var ka: [2]D.Key = undefined;
    try D.genWithSeeds(&a, &1, &s0, &s1, &ka);
    var kb: [2]D.Key = undefined;
    try D.genWithSeeds(&b, &1, &s0, &s1, &kb);

    var equal_levels: usize = 0;
    for (ka[0].cw, kb[0].cw) |ca, cb| {
        const same = std.mem.eql(u8, &ca.s_cw, &cb.s_cw) and
            ca.t_cw_l == cb.t_cw_l and ca.t_cw_r == cb.t_cw_r;
        if (!same) break;
        equal_levels += 1;
    }
    // Exactly the prefix length — not "at least", so the measurement is a
    // statement about the mechanism rather than a threshold.
    try testing.expectEqual(@as(usize, common_prefix), equal_levels);
}

test "SELF: with INDEPENDENT seeds, a shared index prefix leaves no matching bytes" {
    // The claim the guard buys: same two indices, same shared 6-bit prefix,
    // but one independent seed pair per instance — and now not even the first
    // correction word matches. Structural: instance j's key is a function of
    // instance j's seeds alone, so the bundle's joint distribution factorises
    // and no cross-instance relationship survives into the bytes.
    const M = Mpf(8, 4, 2);
    const alphas: [2]M.Index = .{ 0b10110000, 0b10110010 };
    const betas: [2]M.Elem = .{ 1, 1 };
    const seeds = detSeeds(2, 6161);
    var keys: [2]M.Key = undefined;
    try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);

    var any_equal_level = false;
    for (keys[0].keys[0].cw, keys[0].keys[1].cw) |ca, cb| {
        if (std.mem.eql(u8, &ca.s_cw, &cb.s_cw)) any_equal_level = true;
    }
    try testing.expect(!any_equal_level);

    // And the same for a pair of indices that are outright EQUAL — the case
    // where a seed-sharing construction would be at its most obvious.
    const M2 = Mpf(8, 4, 2);
    const same: [2]M2.Index = .{ 99, 99 };
    const s2 = detSeeds(2, 6262);
    var k2: [2]M2.Key = undefined;
    try M2.genWithSeeds(&same, &betas, &s2[0], &s2[1], &k2);
    var cw_a: [M2.Dpf.Key.cw_serialized_len]u8 = undefined;
    var cw_b: [M2.Dpf.Key.cw_serialized_len]u8 = undefined;
    k2[0].keys[0].serializeCw(&cw_a);
    k2[0].keys[1].serializeCw(&cw_b);
    try testing.expect(!std.mem.eql(u8, &cw_a, &cw_b));
}

// ── harness teeth ─────────────────────────────────────────────────────────

test "positive control: firstMismatch rejects broken multi-point sharings" {
    // Core-independent teeth for the oracle every correctness test above uses,
    // in the same shape as `kat_test.zig`'s brokenAllBeta/brokenAllZero.
    const M = Mpf(3, 4, 2);
    const alphas: [2]M.Index = .{ 1, 6 };
    const betas: [2]M.Elem = .{ 5, 9 };

    // all-zero: misses both spikes
    const zero: [8]M.Elem = @splat(0);
    try testing.expect(try M.firstMismatch(&zero, &zero, alphas, betas) != null);

    // a correct hand-built sharing passes …
    var e0: [8]M.Elem = undefined;
    var e1: [8]M.Elem = undefined;
    for (0..8) |x| {
        e0[x] = @truncate(x *% 2654435761 +% 13);
        var want: M.Elem = 0;
        for (alphas, betas) |a, b| {
            if (@as(usize, a) == x) want +%= b;
        }
        e1[x] = want -% e0[x];
    }
    try testing.expectEqual(@as(?usize, null), try M.firstMismatch(&e0, &e1, alphas, betas));

    // … and one perturbed point is caught, at exactly that point.
    e1[4] +%= 1;
    try testing.expectEqual(@as(?usize, 4), try M.firstMismatch(&e0, &e1, alphas, betas));

    // A sharing that puts only ONE of the two spikes in place must be rejected:
    // the check must not be satisfied by a subset of the points.
    for (0..8) |x| {
        const want: M.Elem = if (x == 1) 5 else 0; // β at α_0 only
        e1[x] = want -% e0[x];
    }
    try testing.expectEqual(@as(?usize, 6), try M.firstMismatch(&e0, &e1, alphas, betas));
}

test "SELF: a single key's evaluations do not spike at the shared points (heuristic)" {
    // The multi-point analogue of `kat_test.zig`'s smell test, and just as
    // heuristic: one party's full-domain evaluation must look pseudorandom —
    // in particular the k shared points must not stand out from the rest. Not
    // a proof of anything; a smoke alarm for a catastrophically broken Gen.
    const M = Mpf(8, 4, 5);
    var alphas: [5]M.Index = undefined;
    var betas: [5]M.Elem = undefined;
    for (0..5) |j| {
        alphas[j] = @intCast(j * 50 + 3);
        betas[j] = 1;
    }
    const seeds = detSeeds(5, 24680);
    var keys: [2]M.Key = undefined;
    try M.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys);
    var e0: [256]M.Elem = undefined;
    try M.evalAll(0, &keys[0], &e0);

    var distinct: usize = 0;
    for (0..256) |i| {
        var seen = false;
        for (0..i) |j| {
            if (e0[i] == e0[j]) {
                seen = true;
                break;
            }
        }
        if (!seen) distinct += 1;
    }
    try testing.expect(distinct > 128);
    // None of the shared points is zero or otherwise obviously marked.
    for (alphas) |a| try testing.expect(e0[@as(usize, a)] != 0);
}

// ── fuzz: arbitrary key material through decode + evaluate ────────────────

const FuzzMpf = Mpf(8, 4, 3);

// ── fuzz corpora ──────────────────────────────────────────────────────────
//
// ⚠ Both fuzz targets below draw with `smith.bytes` and scalar draws, never
// `smith.slice`, so a corpus entry is read RAW — there is no `u32` length
// header. A seed is exactly the octets the draws consume, in draw order:
// `bytes` takes `@min(buf.len, in.len)` of them, and each scalar draw takes a
// further eight as a little-endian `u64`.
//
// ⛔ Why these corpora exist. `std.testing.fuzz` with no corpus replays
// exactly ONE input, the empty one, and over an exhausted input `bytes`
// memsets to zero while every scalar draw returns its range minimum. Measured
// on both targets before this change, and both had a dead body rather than a
// dead knob:
//
//   * `fuzzKeyFromBytes` drew `count = 0`, so `evalEachFullWith` emitted
//     NOTHING and the `if (x < count)` comparison — the interleaved walk
//     against the naive per-point path, which is the whole reason the target
//     exists — never executed once. `party` was likewise always 0.
//   * `fuzzGenSeeds` drew eight byte-identical all-zero seeds, which
//     `requireDistinctSeeds` refuses, so `genWithSeeds` returned an error and
//     the harness took its `catch return` on every run. `evalAll` and
//     `firstMismatch` below it had never run at all.
//
// ⛔ No `testkit` import, and it is not an oversight: `fss` has no `test_deps`
// entry, and adding one enrols the module in `zig build check-testonly`. These
// builders are local for that reason, and the guard tests drive the real
// `std.testing.Smith` over what they produce, which is what stops them
// drifting from `modules/testkit/src/fuzz.zig`'s claims about the format.

const key_seed_len = FuzzMpf.Key.serialized_len + 16;

const KeyCorpus = struct {
    store: [7][key_seed_len]u8 = undefined,
    entries: [7][]const u8 = undefined,
    n: usize = 0,

    /// The key octets `smith.bytes` reads, then the `party` word, then the
    /// `count` word. ⚠ `party` is `valueRangeAtMost(u8, 0, 1)` and `count` is
    /// `valueRangeAtMost(u16, 0, domain_size)`: a `Smith` ranged draw returns
    /// the range MINIMUM for any word OUTSIDE the range rather than folding
    /// it, so these words have to be in range exactly.
    fn push(self: *KeyCorpus, key: *const [FuzzMpf.Key.serialized_len]u8, party: u64, count: u64) void {
        const s = &self.store[self.n];
        @memcpy(s[0..FuzzMpf.Key.serialized_len], key);
        std.mem.writeInt(u64, s[FuzzMpf.Key.serialized_len..][0..8], party, .little);
        std.mem.writeInt(u64, s[FuzzMpf.Key.serialized_len + 8 ..][0..8], count, .little);
        self.entries[self.n] = s;
        self.n += 1;
    }

    fn build(self: *KeyCorpus) []const []const u8 {
        const dom = FuzzMpf.domain_size;
        // A key `Gen` really produced, so the corpus is not "arbitrary bytes
        // only" — the walk has to agree on real key material too.
        const seeds = detSeeds(FuzzMpf.points, 0xF0FF);
        var alphas: [FuzzMpf.points]FuzzMpf.Index = undefined;
        var betas: [FuzzMpf.points]FuzzMpf.Elem = undefined;
        for (0..FuzzMpf.points) |j| {
            alphas[j] = @intCast(j * 37 % dom);
            betas[j] = @intCast(j + 1);
        }
        var keys: [2]FuzzMpf.Key = undefined;
        FuzzMpf.genWithSeeds(&alphas, &betas, &seeds[0], &seeds[1], &keys) catch unreachable;
        var real0: [FuzzMpf.Key.serialized_len]u8 = undefined;
        keys[0].toBytes(&real0);
        var real1: [FuzzMpf.Key.serialized_len]u8 = undefined;
        keys[1].toBytes(&real1);

        const zero: [FuzzMpf.Key.serialized_len]u8 = @splat(0);
        const ones: [FuzzMpf.Key.serialized_len]u8 = @splat(0xFF);
        var patterned: [FuzzMpf.Key.serialized_len]u8 = undefined;
        for (&patterned, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);

        self.push(&zero, 0, 0); // the input this target used to run for ever
        self.push(&real0, 0, dom); // a real key, party 0, the whole domain
        self.push(&real1, 1, dom); // the other share, party 1
        self.push(&real0, 1, 1); // a one-point prefix: the walk's shortest run
        self.push(&ones, 0, dom); // every control-bit CW octet 0xFF: the
        // encoding's truncate-to-low-bit path, which
        // is what the re-encoding check is about
        self.push(&patterned, 1, dom / 2); // arbitrary bytes, a partial prefix
        self.push(&zero, 1, dom); // the all-zero key over the whole domain
        return self.entries[0..self.n];
    }
};

const GenMpf = Mpf(6, 4, 4);
const gen_seed_len = 8 * prg_mod.seed_len + 8 * 8;

const GenCorpus = struct {
    store: [6][gen_seed_len]u8 = undefined,
    entries: [6][]const u8 = undefined,
    n: usize = 0,

    /// Eight 16-octet root seeds (`s0` then `s1`, four each), then four
    /// `alpha` words and four `beta` words. ⚠ `alpha` is `value(u8)`
    /// truncated, so its word must be 0..255; `beta` is `value(u32)`, so its
    /// word must fit 32 bits. A word outside the draw's range reads back as
    /// the range minimum, i.e. 0.
    fn push(
        self: *GenCorpus,
        s0: [4]prg_mod.Seed,
        s1: [4]prg_mod.Seed,
        alphas: [4]u64,
        betas: [4]u64,
    ) void {
        const s = &self.store[self.n];
        var at: usize = 0;
        for (s0) |sd| {
            @memcpy(s[at..][0..prg_mod.seed_len], &sd);
            at += prg_mod.seed_len;
        }
        for (s1) |sd| {
            @memcpy(s[at..][0..prg_mod.seed_len], &sd);
            at += prg_mod.seed_len;
        }
        for (alphas) |a| {
            std.mem.writeInt(u64, s[at..][0..8], a, .little);
            at += 8;
        }
        for (betas) |b| {
            std.mem.writeInt(u64, s[at..][0..8], b, .little);
            at += 8;
        }
        std.debug.assert(at == gen_seed_len);
        self.entries[self.n] = s;
        self.n += 1;
    }

    fn build(self: *GenCorpus) []const []const u8 {
        const a = detSeeds(4, 0x51D0);
        const b = detSeeds(4, 0x9E37);
        const zeros: [4]prg_mod.Seed = @splat(@splat(0));
        var collide = a[1];
        collide[2] = a[0][2]; // one pair made byte-identical, the rest are not

        self.push(zeros, zeros, .{ 0, 0, 0, 0 }, .{ 0, 0, 0, 0 }); // the input
        // this target used to run for ever: eight identical seeds, refused
        self.push(a[0], a[1], .{ 0, 1, 2, 3 }, .{ 1, 2, 3, 4 }); // accepted
        self.push(b[0], b[1], .{ 63, 17, 5, 42 }, .{
            0xFFFF_FFFF,
            0x8000_0000,
            1,
            0x7FFF_FFFF,
        }); // the top of the domain and of the group
        self.push(a[0], a[1], .{ 7, 7, 9, 11 }, .{ 5, 6, 7, 8 }); // a REPEATED
        // point: a multiset, not an error (see `genWithSeeds`' doc comment) —
        // the shared value there is the sum, and `firstMismatch` checks it
        self.push(a[0], collide, .{ 0, 1, 2, 3 }, .{ 1, 2, 3, 4 }); // ONE
        // colliding seed pair among four: the distinctness guard must refuse
        // this too, not only the all-identical case
        self.push(b[0], b[1], .{ 0, 1, 2, 3 }, .{ 0, 0, 0, 0 }); // beta = 0
        return self.entries[0..self.n];
    }
};

fn fuzzKeyFromBytes(_: void, smith: *std.testing.Smith) !void {
    // `fromBytes` takes a fixed-size array pointer, so there is no length for
    // an attacker to lie about — which is precisely why the interesting fuzz
    // target is the CONTENT: arbitrary bytes decoded as a key and then
    // evaluated, both summed and per-instance, over a domain walk.
    var buf: [FuzzMpf.Key.serialized_len]u8 = undefined;
    smith.bytes(&buf);
    var key: FuzzMpf.Key = undefined;
    FuzzMpf.Key.fromBytes(&key, &buf);

    const party: u1 = @truncate(smith.valueRangeAtMost(u8, 0, 1));

    // The interleaved walk, over a prefix the fuzzer chooses, on key material
    // that is not a key: equivalence to the naive per-point path must hold for
    // arbitrary bytes, not only for keys `Gen` produced.
    const count: usize = smith.valueRangeAtMost(u16, 0, FuzzMpf.domain_size);
    var fast: [FuzzMpf.domain_size * 3]FuzzMpf.Elem = undefined;
    var fast_xs: [FuzzMpf.domain_size]usize = undefined;
    var emitted: usize = 0;
    const Sink = EachSink(FuzzMpf);
    try FuzzMpf.evalEachFullWith(
        party,
        &key,
        count,
        Sink{ .vals = &fast, .xs = &fast_xs, .n = &emitted },
        Sink.emit,
    );
    try std.testing.expectEqual(count, emitted);

    var each: [3]FuzzMpf.Elem = undefined;
    var acc: FuzzMpf.Elem = 0;
    var x: usize = 0;
    while (x < FuzzMpf.domain_size) : (x += 1) {
        const xi: FuzzMpf.Index = @intCast(x);
        FuzzMpf.evalEach(party, &key, xi, &each);
        var sum: FuzzMpf.Elem = 0;
        for (each) |e| sum +%= e;
        try std.testing.expectEqual(FuzzMpf.eval(party, &key, xi), sum);
        if (x < count) {
            try std.testing.expectEqual(x, fast_xs[x]);
            try std.testing.expectEqualSlices(FuzzMpf.Elem, &each, fast[x * 3 ..][0..3]);
        }
        acc +%= sum;
    }
    std.mem.doNotOptimizeAway(acc);

    // Re-encoding is NOT the identity on arbitrary bytes, and asserting that it
    // is was a real mistake this fuzzer caught (see SPEC.md §"The encoding is
    // not injective"): `serializeCw` writes each control-bit CW as a whole byte
    // valued 0/1, while `fromBytes` truncates that byte to its low bit — so the
    // other seven bits are DROPPED. What must hold is the weaker, true
    // property: re-encoding produces the canonical form, and decoding that form
    // again is a fixed point.
    var out: [FuzzMpf.Key.serialized_len]u8 = undefined;
    key.toBytes(&out);
    var again: FuzzMpf.Key = undefined;
    FuzzMpf.Key.fromBytes(&again, &out);
    var out2: [FuzzMpf.Key.serialized_len]u8 = undefined;
    again.toBytes(&out2);
    try std.testing.expectEqualSlices(u8, &out, &out2);
    // …and the canonical form differs from the input in exactly the ignored
    // bits, nowhere else.
    for (buf, out, 0..) |in_byte, out_byte, i| {
        const off = i % FuzzMpf.Key.sub_serialized_len;
        const in_cw = off >= 16 and off < 16 + FuzzMpf.n * 18;
        const q = if (in_cw) (off - 16) % 18 else 0;
        if (in_cw and (q == 16 or q == 17)) {
            try std.testing.expectEqual(in_byte & 1, out_byte);
        } else {
            try std.testing.expectEqual(in_byte, out_byte);
        }
    }
}
test "fuzz Mpf key decode + evaluate never panics" {
    var corpus: KeyCorpus = .{};
    try std.testing.fuzz({}, fuzzKeyFromBytes, .{ .corpus = corpus.build() });
}

fn fuzzGenSeeds(_: void, smith: *std.testing.Smith) !void {
    // Arbitrary attacker-influenced seeds and points through Gen: the
    // distinctness guard must be total (never panic, never miss a duplicate it
    // then divides by), and Gen must survive whatever it accepts.
    const K = 4;
    const M = Mpf(6, 4, K);
    var s0: [K]prg_mod.Seed = undefined;
    var s1: [K]prg_mod.Seed = undefined;
    for (&s0) |*s| smith.bytes(s);
    for (&s1) |*s| smith.bytes(s);
    var alphas: [K]M.Index = undefined;
    var betas: [K]M.Elem = undefined;
    for (&alphas) |*a| a.* = @truncate(smith.value(u8));
    for (&betas) |*b| b.* = smith.value(u32);

    var keys: [2]M.Key = undefined;
    M.genWithSeeds(&alphas, &betas, &s0, &s1, &keys) catch return;
    // Whatever Gen accepted must still reconstruct: the guard rejects, it does
    // not silently degrade.
    var e0: [M.domain_size]M.Elem = undefined;
    var e1: [M.domain_size]M.Elem = undefined;
    try M.evalAll(0, &keys[0], &e0);
    try M.evalAll(1, &keys[1], &e1);
    try std.testing.expectEqual(@as(?usize, null), try M.firstMismatch(&e0, &e1, alphas, betas));
}
test "fuzz Mpf gen over arbitrary seeds never panics" {
    var corpus: GenCorpus = .{};
    try std.testing.fuzz({}, fuzzGenSeeds, .{ .corpus = corpus.build() });
}

test "corpus: the key seeds drive party and count, and the counts are pinned" {
    // Measured. ⛔ The load-bearing number is `emitted_total`, not
    // "it did not panic": `count` was 0 on the single input this target ever
    // ran, so `evalEachFullWith` emitted NOTHING and the interleaved walk was
    // never once compared against the naive per-point path — which is the
    // entire reason this target exists. Before: 0 emissions, 1 party, 0 keys
    // whose canonical re-encoding differed from the input bytes.
    var corpus: KeyCorpus = .{};
    var parties: [2]bool = @splat(false);
    var emitted_total: usize = 0;
    var rewritten: usize = 0;
    for (corpus.build()) |sd| {
        // The harness itself, over the real `Smith`.
        var sm: std.testing.Smith = .{ .in = sd };
        try fuzzKeyFromBytes({}, &sm);

        // …and the same draw sequence again, to count what it produced.
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [FuzzMpf.Key.serialized_len]u8 = undefined;
        smith.bytes(&buf);
        var key: FuzzMpf.Key = undefined;
        FuzzMpf.Key.fromBytes(&key, &buf);
        const party: u1 = @truncate(smith.valueRangeAtMost(u8, 0, 1));
        parties[party] = true;
        const count: usize = smith.valueRangeAtMost(u16, 0, FuzzMpf.domain_size);
        var fast: [FuzzMpf.domain_size * 3]FuzzMpf.Elem = undefined;
        var fast_xs: [FuzzMpf.domain_size]usize = undefined;
        var emitted: usize = 0;
        const Sink = EachSink(FuzzMpf);
        try FuzzMpf.evalEachFullWith(
            party,
            &key,
            count,
            Sink{ .vals = &fast, .xs = &fast_xs, .n = &emitted },
            Sink.emit,
        );
        emitted_total += emitted;
        var out: [FuzzMpf.Key.serialized_len]u8 = undefined;
        key.toBytes(&out);
        if (!std.mem.eql(u8, &buf, &out)) rewritten += 1;
    }
    // 0 + 256 + 256 + 1 + 256 + 128 + 256, the corpus's `count` words summed.
    try testing.expectEqual(@as(usize, 1153), emitted_total);
    try testing.expectEqual(@as(usize, 2), countTrue(&parties));
    // The all-0xFF key and the patterned one: every other seed is already
    // canonical, so `toBytes` reproduces it octet for octet.
    try testing.expectEqual(@as(usize, 2), rewritten);
}

test "corpus: the Gen seeds get past the distinctness guard, and the counts are pinned" {
    // Measured. ⛔ `accepted` is the load-bearing number here and
    // it was **0**: the single input this target ever ran was eight
    // byte-identical all-zero root seeds, which `requireDistinctSeeds`
    // refuses, so the harness took its `catch return` every time and
    // `evalAll`/`firstMismatch` — everything below `genWithSeeds` — had never
    // executed. `nonzero_points` is the second number, and no refused seed can
    // move it.
    var corpus: GenCorpus = .{};
    var accepted: usize = 0;
    var refused: usize = 0;
    var nonzero_points: usize = 0;
    for (corpus.build()) |sd| {
        var sm: std.testing.Smith = .{ .in = sd };
        try fuzzGenSeeds({}, &sm);

        var smith: std.testing.Smith = .{ .in = sd };
        var s0: [4]prg_mod.Seed = undefined;
        var s1: [4]prg_mod.Seed = undefined;
        for (&s0) |*s| smith.bytes(s);
        for (&s1) |*s| smith.bytes(s);
        var alphas: [4]GenMpf.Index = undefined;
        var betas: [4]GenMpf.Elem = undefined;
        for (&alphas) |*a| a.* = @truncate(smith.value(u8));
        for (&betas) |*b| b.* = smith.value(u32);
        var keys: [2]GenMpf.Key = undefined;
        GenMpf.genWithSeeds(&alphas, &betas, &s0, &s1, &keys) catch {
            refused += 1;
            continue;
        };
        accepted += 1;
        var e0: [GenMpf.domain_size]GenMpf.Elem = undefined;
        var e1: [GenMpf.domain_size]GenMpf.Elem = undefined;
        try GenMpf.evalAll(0, &keys[0], &e0);
        try GenMpf.evalAll(1, &keys[1], &e1);
        for (e0, e1) |x, y| {
            if (x +% y != 0) nonzero_points += 1;
        }
    }
    try testing.expectEqual(@as(usize, 4), accepted);
    // The all-identical seeds, and the one seed pair deliberately collided.
    try testing.expectEqual(@as(usize, 2), refused);
    // 4 + 4 + 3 (alphas 7 and 7 share one point) + 0 (every beta zero).
    try testing.expectEqual(@as(usize, 11), nonzero_points);
}

fn countTrue(flags: []const bool) usize {
    var n: usize = 0;
    for (flags) |f| {
        if (f) n += 1;
    }
    return n;
}
