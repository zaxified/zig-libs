// SPDX-License-Identifier: MIT

//! `spof` (trusted dealer, reconstructSecretKey) and `aux_info.Primes.generate` against the
//! crate built with `--features spof`: `testdata/spof.json` is written by
//! `cggmp24-oracle spof-fixtures` (`tools/cggmp24/src/spof.rs`; README § "Trusted dealer"),
//! never by hand. The crate's dealer ran on `rand_hash::HashRng<Sha256, &str>`; the Zig
//! dealer runs on `hashrng.HashRng` over the same seed, so the same stream must give the
//! same shares and aux info byte for byte.

const std = @import("std");
const testkit = @import("testkit");
const num = @import("num.zig");
const Encoder = @import("encode.zig").Encoder;
const hashrng = @import("hashrng.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const spof = @import("spof.zig");
const params = @import("params.zig");
const tv = @import("testvec_test.zig");
const Int = num.Int;
const Value = std.json.Value;
const testing = std.testing;

const json_bytes = @embedFile("testdata/spof.json");

const StrSeed = struct {
    s: []const u8,
    pub fn encode(self: *const StrSeed, e: Encoder) void {
        e.leaf(self.s);
    }
};

fn hexInt(v: Value, keys: []const []const u8) Int {
    return tv.int(v, keys);
}

/// primes.json's primes for party `j`, as recorded in spof.json.
pub fn primes(root: Value, j: usize) aux_info.Primes {
    const p = tv.get(root, &.{"primes"}).array.items[j];
    return .{ .p = hexInt(p, &.{"p"}), .q = hexInt(p, &.{"q"}), .hat_p = hexInt(p, &.{"hat_p"}), .hat_q = hexInt(p, &.{"hat_q"}) };
}

const max_n = 5;

const Dealt = struct {
    shares: [max_n]protocol.CoreKeyShare = undefined,
    aux: [3]protocol.AuxInfo = undefined,
    n: usize = 0,
    n_aux: usize = 0,

    fn deinit(d: *Dealt) void {
        for (d.shares[0..d.n]) |*s| s.deinit();
        for (d.aux[0..d.n_aux]) |*a| a.deinit();
    }
};

/// Runs the Zig dealer for one oracle case on the case's HashRng stream and checks every
/// output against the crate's.
fn dealCase(alloc: std.mem.Allocator, root: Value, c: Value, out: *Dealt) !void {
    const n: u16 = @intCast(tv.get(c, &.{"n"}).integer);
    const t: u16 = @intCast(tv.get(c, &.{"t"}).integer);
    const with_aux = tv.get(c, &.{"with_aux"}).bool;
    var sk: [32]u8 = undefined;
    const imported = tv.get(c, &.{"shared_secret_key"}) == .string;
    if (imported) sk = tv.fixed(32, c, &.{"shared_secret_key"});
    const dealer: spof.TrustedDealer = .{
        .n = n,
        .t = t,
        .shared_secret_key = if (imported) &sk else null,
        .hd_wallet = tv.get(c, &.{"hd_wallet"}).bool,
    };
    const seed: StrSeed = .{ .s = tv.str(c, &.{"rng_seed_str"}) };
    var g = hashrng.HashRng.init(.of(StrSeed, &seed));
    const rnd = std.Random.init(&g, hashrng.HashRng.fill);
    if (with_aux) {
        var pr: [3]aux_info.Primes = undefined;
        for (&pr, 0..) |*p, j| p.* = primes(root, j);
        try dealer.generateKeyShares(alloc, pr[0..n], rnd, out.shares[0..n], out.aux[0..n]);
        out.n = n;
        out.n_aux = n;
    } else {
        try dealer.generateCoreShares(alloc, rnd, out.shares[0..n]);
        out.n = n;
    }

    const pk = tv.fixed(33, c, &.{"shared_public_key"});
    const ys = tv.get(c, &.{"public_shares"}).array.items;
    for (out.shares[0..n], tv.get(c, &.{"shares"}).array.items, 0..) |*s, w, i| {
        try testing.expectEqual(@as(u16, @intCast(i)), s.i);
        try testing.expectEqual(@as(i64, s.i), tv.get(w, &.{"i"}).integer);
        try testing.expectEqual(t, s.t);
        try testing.expectEqualSlices(u8, &pk, &s.shared_public_key);
        try testing.expectEqualSlices(u8, &tv.fixed(32, w, &.{"x"}), &s.x);
        for (s.public_shares, ys) |*y, wy| {
            var b: [33]u8 = undefined;
            try testing.expectEqualSlices(u8, tv.bytes(&b, wy.string), y);
        }
        if (tv.get(w, &.{"chain_code"}) == .string) {
            try testing.expectEqualSlices(u8, &tv.fixed(32, w, &.{"chain_code"}), &s.chain_code.?);
        } else try testing.expect(s.chain_code == null);
        try s.validate();
    }
    if (with_aux) {
        const a = tv.get(c, &.{"aux"});
        for (out.aux[0..n], 0..) |*x, i| {
            const pr = primes(root, i);
            try testing.expect(x.p.eql(&pr.p) and x.q.eql(&pr.q));
            for (x.n, tv.get(a, &.{"N"}).array.items) |*nj, w| try testing.expect(nj.eql(&(try Int.fromHex(w.string))));
            for (x.pedersen, tv.get(a, &.{"pedersen"}).array.items) |*pp, w| {
                try testing.expect(pp.hat_n.eql(&hexInt(w, &.{"hat_N"})));
                try testing.expect(pp.s.eql(&hexInt(w, &.{"s"})));
                try testing.expect(pp.t.eql(&hexInt(w, &.{"t"})));
            }
            try x.validate();
            try testing.expect(x.n[i].eql(&x.p.mul(&x.q)));
        }
    }
    // the dealt key, back out of every share
    var ptrs: [max_n]*const protocol.CoreKeyShare = undefined;
    for (out.shares[0..n], ptrs[0..n]) |*s, *p| p.* = s;
    var got: [32]u8 = undefined;
    try spof.reconstructSecretKey(ptrs[0..n], &got);
    try testing.expectEqualSlices(u8, &tv.fixed(32, c, &.{"secret_key"}), &got);
    if (imported) try testing.expectEqualSlices(u8, &sk, &got);
}

fn expectedError(dbg: []const u8) spof.ReconstructError {
    const map = [_]struct { []const u8, spof.ReconstructError }{
        .{ "NoKeyShares", error.NoKeyShares },
        .{ "DifferentKeyShares", error.DifferentKeyShares },
        .{ "TooFewKeyShares", error.TooFewKeyShares },
        .{ "Interpolation", error.InvalidShareIndex },
        .{ "Subset", error.InvalidShareIndex },
        .{ "SkDoesntMatchPk", error.SkDoesntMatchPk },
    };
    for (map) |m| if (std.mem.indexOf(u8, dbg, m[0]) != null) return m[1];
    std.debug.panic("spof.json: unknown reconstruct error {s}", .{dbg});
}

test "cggmp24 spof: trusted dealer and reconstructSecretKey byte-exact against the crate (import, random key, t = n, chain code, core only)" {
    const alloc = testing.allocator;
    const parsed = try std.json.parseFromSlice(Value, alloc, json_bytes, .{});
    defer parsed.deinit();
    const root = parsed.value;
    const cases = tv.get(root, &.{"cases"}).array.items;
    try testing.expectEqual(@as(usize, 4), cases.len);
    var dealt: [4]Dealt = @splat(.{});
    defer for (&dealt) |*d| d.deinit();
    for (cases, &dealt) |c, *d| try dealCase(alloc, root, c, d);

    // reconstruct_secret_key: subsets in any order, too few, none, a duplicate, two keys
    var names: [4][]const u8 = undefined;
    for (cases, &names) |c, *nm| nm.* = tv.str(c, &.{"name"});
    for (tv.get(root, &.{"reconstruct"}).array.items) |r| {
        const case_name = tv.str(r, &.{"case"});
        var ptrs: [max_n]*const protocol.CoreKeyShare = undefined;
        var len: usize = 0;
        if (r.object.get("indices")) |idx| {
            const k = for (names, 0..) |nm, k| {
                if (std.mem.eql(u8, nm, case_name)) break k;
            } else std.debug.panic("spof.json: unknown case {s}", .{case_name});
            for (idx.array.items) |x| {
                ptrs[len] = &dealt[k].shares[@intCast(x.integer)];
                len += 1;
            }
        } else {
            // the mixed case: case 0 share 0 + case 1 share 1
            ptrs[0] = &dealt[0].shares[0];
            ptrs[1] = &dealt[1].shares[1];
            len = 2;
        }
        var got: [32]u8 = @splat(0x5a);
        if (r.object.get("secret_key")) |want| {
            try spof.reconstructSecretKey(ptrs[0..len], &got);
            var w: [32]u8 = undefined;
            try testing.expectEqualSlices(u8, tv.bytes(&w, want.string), &got);
        } else {
            try testing.expectError(expectedError(tv.str(r, &.{"error"})), spof.reconstructSecretKey(ptrs[0..len], &got));
            try testing.expect(std.mem.allEqual(u8, &got, 0x5a)); // out untouched on error
        }
    }

    // Zig-only: a share whose secret does not match its public part
    {
        const s = &dealt[2].shares[1];
        const x0 = s.x;
        defer s.x = x0;
        s.x = tv.scalarPlusOne(&s.x);
        var got: [32]u8 = undefined;
        const ptrs = [_]*const protocol.CoreKeyShare{ &dealt[2].shares[0], s, &dealt[2].shares[2] };
        try testing.expectError(error.SkDoesntMatchPk, spof.reconstructSecretKey(&ptrs, &got));
    }
}

test "cggmp24 spof: trusted dealer input checks; outputs untouched on error" {
    const alloc = testing.allocator;
    const parsed = try std.json.parseFromSlice(Value, alloc, json_bytes, .{});
    defer parsed.deinit();
    var prng = std.Random.DefaultPrng.init(0x5b0f);
    const rnd = prng.random();
    var shares: [4]protocol.CoreKeyShare = undefined;
    const bad_t = [_][2]u16{ .{ 3, 1 }, .{ 3, 4 }, .{ 1, 1 }, .{ 65, 2 } };
    for (bad_t) |nt| {
        const d: spof.TrustedDealer = .{ .n = nt[0], .t = nt[1] };
        try testing.expectError(error.InvalidInput, d.generateCoreShares(alloc, rnd, shares[0..@min(nt[0], 4)]));
    }
    // output slice of the wrong length
    try testing.expectError(error.InvalidInput, (spof.TrustedDealer{ .n = 3, .t = 2 }).generateCoreShares(alloc, rnd, shares[0..2]));
    // a zero or non-canonical key to import
    const zero: [32]u8 = @splat(0);
    try testing.expectError(error.InvalidSecretKey, (spof.TrustedDealer{ .n = 3, .t = 2, .shared_secret_key = &zero }).generateCoreShares(alloc, rnd, shares[0..3]));
    try testing.expectError(error.InvalidSecretKey, (spof.TrustedDealer{ .n = 3, .t = 2, .shared_secret_key = &params.q_be }).generateCoreShares(alloc, rnd, shares[0..3]));
    // primes: wrong count, p = q, a 1535-bit prime — refused before anything is drawn
    var aux: [3]protocol.AuxInfo = undefined;
    var pr: [3]aux_info.Primes = undefined;
    for (&pr, 0..) |*p, j| p.* = primes(parsed.value, j);
    const d3: spof.TrustedDealer = .{ .n = 3, .t = 2 };
    try testing.expectError(error.InvalidInput, d3.generateKeyShares(alloc, pr[0..2], rnd, shares[0..3], aux[0..3]));
    const q0 = pr[1].q;
    pr[1].q = pr[1].p;
    try testing.expectError(error.InvalidInput, d3.generateKeyShares(alloc, &pr, rnd, shares[0..3], aux[0..3]));
    pr[1].q = q0.shr1();
    try testing.expectError(error.InvalidInput, d3.generateKeyShares(alloc, &pr, rnd, shares[0..3], aux[0..3]));
}

test "cggmp24 Primes: the safe-prime search's shape (256-bit instance), and primes.json has that shape" {
    var prng = std.Random.DefaultPrng.init(0x5afe);
    const rnd = prng.random();
    const D = @import("montint").DynModint(1536);
    for (0..4) |_| {
        var p: Int = undefined;
        aux_info.generateSafePrime(256, rnd, &p);
        try expectSafePrime(D, &p, 256, rnd);
    }
    // the oracle's 1536-bit primes (fast-paillier generate_safe_prime) pass the same checks
    const parsed = try std.json.parseFromSlice(Value, testing.allocator, json_bytes, .{});
    defer parsed.deinit();
    for (0..3) |j| {
        const pr = primes(parsed.value, j);
        for ([_]*const Int{ &pr.p, &pr.q, &pr.hat_p, &pr.hat_q }) |x| try expectSafePrime(D, x, 1536, rnd);
    }
}

/// A `std.Random` that logs the length of every `bytes` request.
const DrawLog = struct {
    prng: std.Random.DefaultPrng,
    n: usize = 0,

    const cap = 100_000;
    var lens: [cap]u16 = undefined;

    fn fill(self: *DrawLog, buf: []u8) void {
        self.prng.random().bytes(buf);
        lens[self.n] = @intCast(buf.len);
        self.n += 1;
    }
};

test "cggmp24 generateSafePrime: the kept pair is tested with 64 Miller-Rabin rounds each, after the draw of x" {
    // bits 128: x is 16 bytes; a Miller-Rabin witness for a 127- or 128-bit modulus is
    // (bits + 64 + 7) / 8 = 24 bytes. The last x draw is the kept one: x's rounds, then p's.
    var log: DrawLog = .{ .prng = std.Random.DefaultPrng.init(0x64d5) };
    var p: Int = undefined;
    aux_info.generateSafePrime(128, std.Random.init(&log, DrawLog.fill), &p);
    try testing.expectEqual(@as(usize, 128), p.bitLen());
    var tail: usize = 0;
    while (tail < log.n and DrawLog.lens[log.n - 1 - tail] == 24) tail += 1;
    try testing.expectEqual(@as(usize, 2 * 64), tail);
    try testing.expectEqual(@as(u16, 16), DrawLog.lens[log.n - 1 - tail]);
}

/// `p` has exactly `bits` bits, `p ≡ 3 mod 4`, and `p` and `(p − 1)/2` pass Miller-Rabin.
fn expectSafePrime(comptime D: type, p: *const Int, bits: usize, rnd: std.Random) !void {
    try testing.expectEqual(bits, p.bitLen());
    try testing.expectEqual(@as(u64, 3), p.v[0] & 3);
    const x = p.shr1();
    for ([_]struct { *const Int, usize }{ .{ p, bits }, .{ &x, bits - 1 } }) |c| {
        var be: [192]u8 = undefined;
        try c[0].toBytesBE(&be);
        var v = try D.loadBE(&be);
        const m = try D.fromLimbsBits(&v, c[1]);
        try testing.expect(m.isProbablePrime(rnd, 32));
    }
}

test "cggmp24 Primes.generate: four 1536-bit safe primes (slow: minutes; set CGGMP24_PRIMES_GEN=1)" {
    if (testkit.getEnv("CGGMP24_PRIMES_GEN") == null) return error.SkipZigTest;
    var prng = std.Random.DefaultPrng.init(0x9e2e);
    const rnd = prng.random();
    var pr: aux_info.Primes = undefined;
    aux_info.Primes.generate(rnd, &pr);
    defer pr.wipe();
    const D = @import("montint").DynModint(1536);
    for ([_]*const Int{ &pr.p, &pr.q, &pr.hat_p, &pr.hat_q }) |x| try expectSafePrime(D, x, params.prime_bits, rnd);
    // aux_info accepts them: round 1 builds N, N̂ in range and Πprm
    var party: aux_info.Party = undefined;
    try aux_info.Party.init(testing.allocator, 0, 2, "primes gen", &pr, rnd, &party);
    party.deinit();
}
