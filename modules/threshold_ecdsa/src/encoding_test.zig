// SPDX-License-Identifier: MIT

//! P1 KATs: udigest encodings, the challenge PRG, hash-to-scalar and the sampling rules,
//! byte for byte against the cggmp24 0.7.0 oracle (`testdata/vectors.json`).

const std = @import("std");
const enc = @import("encode.zig");
const hashrng = @import("hashrng.zig");
const num = @import("num.zig");
const tv = @import("testvec_test.zig");
const Int = num.Int;
const Encoder = enc.Encoder;
const Secp256k1 = std.crypto.ecc.Secp256k1;
const testing = std.testing;

fn gSec1() [33]u8 {
    return Secp256k1.basePoint.toCompressedSec1();
}

fn twoG() [33]u8 {
    return Secp256k1.basePoint.dbl().toCompressedSec1();
}

fn scalarOf(x: u8) [32]u8 {
    var s: [32]u8 = @splat(0);
    s[31] = x;
    return s;
}

/// Encodes the value the oracle names `name` (`tools/cggmp24/src/main.rs`
/// `fixture_encoding`). Returns false for an unknown name.
fn encodeCase(name: []const u8, e: Encoder) bool {
    const eq = std.mem.eql;
    if (eq(u8, name, "bytes_empty")) {
        e.leaf("");
    } else if (eq(u8, name, "bytes_abc") or eq(u8, name, "str_abc")) {
        e.leaf("abc");
    } else if (eq(u8, name, "u8_0")) {
        e.uint(0);
    } else if (eq(u8, name, "u16_0102")) {
        e.uint(0x0102);
    } else if (eq(u8, name, "u64_1")) {
        e.uint(1);
    } else if (eq(u8, name, "usize_128")) {
        e.uint(128);
    } else if (eq(u8, name, "i32_0")) {
        e.sint(0);
    } else if (eq(u8, name, "i32_m5")) {
        e.sint(-5);
    } else if (eq(u8, name, "i32_p5")) {
        e.sint(5);
    } else if (eq(u8, name, "bool_true")) {
        e.boolean(true);
    } else if (eq(u8, name, "bool_false")) {
        e.boolean(false);
    } else if (eq(u8, name, "option_none")) {
        e.leaf("variant");
        e.leaf("None");
        e.listEnd(2);
    } else if (eq(u8, name, "option_some")) {
        e.leaf("variant");
        e.leaf("Some");
        e.leaf("0");
        e.uint(7);
        e.listEnd(4);
    } else if (eq(u8, name, "tuple")) {
        e.uint(1);
        e.leaf("x");
        e.listEnd(2);
    } else if (eq(u8, name, "vec_u8")) {
        e.uint(1);
        e.uint(2);
        e.listEnd(2);
    } else if (eq(u8, name, "vec_empty")) {
        e.listEnd(0);
    } else if (eq(u8, name, "tagged_leaf")) {
        e.leafTagged("abc", "tag");
    } else if (eq(u8, name, "enum_struct_variant")) {
        e.leaf("variant");
        e.leaf("Circle");
        e.leaf("radius");
        e.uint(5);
        e.listEnd(4);
    } else if (eq(u8, name, "enum_unit_variant")) {
        e.leaf("variant");
        e.leaf("Unit");
        e.listEnd(2);
    } else if (eq(u8, name, "struct_tagged")) {
        e.leaf("name");
        e.leaf("Alice");
        e.leaf("blob");
        e.leaf(&.{ 0xde, 0xad });
        e.leaf("age");
        e.uint(30);
        e.leaf("tags");
        e.leaf("a");
        e.leaf("bc");
        e.listEnd(2);
        e.structEnd(4, "example.person");
    } else if (eq(u8, name, "execution_id")) {
        e.executionId("eid");
    } else if (eq(u8, name, "scalar_2")) {
        e.scalar(&scalarOf(2));
    } else if (eq(u8, name, "scalar_0")) {
        e.scalar(&scalarOf(0));
    } else if (eq(u8, name, "point_G")) {
        e.point(&gSec1());
    } else if (eq(u8, name, "point_identity")) {
        e.point(&@as([33]u8, @splat(0)));
    } else if (eq(u8, name, "nonzero_point_2G")) {
        e.nonZeroPoint(&twoG());
    } else if (eq(u8, name, "nonzero_scalar_2")) {
        e.leaf("0");
        e.scalar(&scalarOf(2));
        e.structEnd(1, null);
    } else if (eq(u8, name, "schnorr_commit_G")) {
        e.nonZeroPoint(&gSec1());
    } else if (eq(u8, name, "integer_pos")) {
        e.int(&(Int.fromHex("0102") catch unreachable));
    } else if (eq(u8, name, "integer_neg")) {
        e.int(&(Int.fromHex("-0102") catch unreachable));
    } else if (eq(u8, name, "integer_zero")) {
        e.int(&Int.zero);
    } else if (eq(u8, name, "proof_enc_shared_state")) {
        const s = enc.proofEnc("eid", 1, 0) catch unreachable;
        e.raw(s.slice());
    } else if (eq(u8, name, "proof_psi_shared_state")) {
        const s = enc.proofPsi("eid", 1, true) catch unreachable;
        e.raw(s.slice());
    } else if (eq(u8, name, "hash_iter_1_2_3")) {
        e.uint(1);
        e.uint(2);
        e.uint(3);
        e.listEndTagged(3, "udigest.list");
    } else return false;
    return true;
}

test "cggmp24 P1: every udigest case byte-exact (encoding and SHA-256)" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const cases = tv.get(v.root(), &.{ "encoding", "cases" }).array.items;
    try testing.expectEqual(@as(usize, 35), cases.len);
    for (cases) |c| {
        const name = tv.str(c, &.{"name"});
        var b: enc.Buffer(1024) = .{};
        if (!encodeCase(name, b.encoder())) {
            std.debug.print("unknown case {s}\n", .{name});
            return error.TestUnexpectedResult;
        }
        var want: [1024]u8 = undefined;
        const w = tv.bytes(&want, tv.str(c, &.{"encoding"}));
        testing.expectEqualSlices(u8, w, b.slice()) catch |err| {
            std.debug.print("case {s}\n", .{name});
            return err;
        };
        var d: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(b.slice(), &d, .{});
        try testing.expectEqualSlices(u8, &tv.fixed(32, c, &.{"sha256"}), &d);
    }
}

const StrSeed = struct {
    s: []const u8,
    pub fn encode(self: *const StrSeed, e: Encoder) void {
        e.leaf(self.s);
    }
};

const SidSeed = struct {
    pub fn encode(_: *const SidSeed, e: Encoder) void {
        e.executionId("eid");
    }
};

const ProofEncSeed = struct {
    pub fn encode(_: *const ProofEncSeed, e: Encoder) void {
        const s = enc.proofEnc("eid", 1, 0) catch unreachable;
        e.raw(s.slice());
    }
};

/// `PresignatureRerandomization { Gamma: NonZero<Point>, message_to_sign: Scalar }`,
/// tag `dfns.cggmp24.signing.presig-rerandomization` (`cggmp24/src/signing.rs:1527-1546`).
const PresigSeed = struct {
    gamma: [33]u8,
    msg: [32]u8,
    pub fn encode(self: *const PresigSeed, e: Encoder) void {
        e.leaf("Gamma");
        e.nonZeroPoint(&self.gamma);
        e.leaf("message_to_sign");
        e.scalar(&self.msg);
        e.structEnd(2, "dfns.cggmp24.signing.presig-rerandomization");
    }
};

test "cggmp24 P1: HashRng seed encoding, block preimage and first 100 bytes" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const prg = tv.get(v.root(), &.{ "encoding", "prg" }).array.items;
    try testing.expectEqual(@as(usize, 3), prg.len);
    const s0: StrSeed = .{ .s = "foobar" };
    const s1: SidSeed = .{};
    const s2: ProofEncSeed = .{};
    const seeds = [_]hashrng.Seed{ .of(StrSeed, &s0), .of(SidSeed, &s1), .of(ProofEncSeed, &s2) };
    for (prg, seeds) |p, seed| {
        var want: [512]u8 = undefined;
        var b: enc.Buffer(512) = .{};
        seed.encodeFn(seed.ctx, b.encoder());
        try testing.expectEqualSlices(u8, tv.bytes(&want, tv.str(p, &.{"seed_encoding"})), b.slice());
        // block preimage { counter, seed } tagged dfns.rand_hash
        var bp: enc.Buffer(512) = .{};
        const e = bp.encoder();
        e.leaf("counter");
        e.uint(@intCast(tv.get(p, &.{"counter"}).integer));
        e.leaf("seed");
        seed.encodeFn(seed.ctx, e);
        e.structEnd(2, "dfns.rand_hash");
        try testing.expectEqualSlices(u8, tv.bytes(&want, tv.str(p, &.{"block_preimage_encoding"})), bp.slice());
        var g = hashrng.HashRng.init(seed);
        var out: [100]u8 = undefined;
        g.fill(out[0..7]); // split reads must give the same stream
        g.fill(out[7..]);
        try testing.expectEqualSlices(u8, tv.bytes(&want, tv.str(p, &.{"output_100_bytes"})), &out);
    }
}

test "cggmp24 P1: hash-to-scalar (Scalar::from_hash) and DataToSign::digest" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const hts = tv.get(v.root(), &.{ "encoding", "hash_to_scalar" }).array.items;
    try testing.expectEqual(@as(usize, 3), hts.len);
    const s0: StrSeed = .{ .s = "foobar" };
    const s1: SidSeed = .{};
    const s2: PresigSeed = .{ .gamma = twoG(), .msg = scalarOf(7) };
    const seeds = [_]hashrng.Seed{ .of(StrSeed, &s0), .of(SidSeed, &s1), .of(PresigSeed, &s2) };
    for (hts, seeds) |h, seed| {
        var g = hashrng.HashRng.init(seed);
        var first: [48]u8 = undefined;
        g.fill(&first);
        try testing.expectEqualSlices(u8, &tv.fixed(48, h, &.{"rng_first_48_bytes"}), &first);
        try testing.expectEqualSlices(u8, &tv.fixed(32, h, &.{"scalar"}), &hashrng.hashToScalar(seed));
    }
    const d = tv.get(v.root(), &.{ "encoding", "data_to_sign" });
    try testing.expectEqualSlices(u8, &tv.fixed(32, d, &.{"scalar"}), &hashrng.dataToSign(tv.str(d, &.{"message_ascii"})));
}

/// Serves the given blocks, one per `fill`.
const BlockSource = struct {
    blocks: []const [48]u8,
    used: usize = 0,

    pub fn fill(self: *BlockSource, out: []u8) void {
        @memcpy(out, &self.blocks[self.used]);
        self.used += 1;
    }
};

test "cggmp24 P1: scalar redraws exactly a zero result, whichever octet is non-zero" {
    const zero: [48]u8 = @splat(0);
    // q itself reduces to zero as well
    var q: [48]u8 = @splat(0);
    std.mem.writeInt(u256, q[16..], Secp256k1.scalar.field_order, .big);
    for (0..32) |k| {
        var want: [32]u8 = @splat(0);
        want[k] = 1;
        var src: BlockSource = .{ .blocks = &.{ zero, q, @as([16]u8, @splat(0)) ++ want } };
        try testing.expectEqualSlices(u8, &want, &hashrng.scalar(&src));
        try testing.expectEqual(@as(usize, 3), src.used);
    }
}

test "cggmp24 P1: sampling rules (±q/2 challenge, Πfac ±2^ℓ, mult group, Πprm bits)" {
    var v = try tv.Vectors.load(testing.allocator);
    defer v.deinit();
    const smp = tv.get(v.root(), &.{ "encoding", "sampling" }).array.items;
    try testing.expectEqual(@as(usize, 7), smp.len);
    const names = [_][]const u8{ "challenge-0", "challenge-1", "challenge-2", "fac-0", "fac-1", "mult-group", "prm-bits" };
    for (smp, names, 0..) |s, name, i| {
        const seed_s: StrSeed = .{ .s = name };
        var g = hashrng.HashRng.init(.of(StrSeed, &seed_s));
        if (i < 3) {
            const e = hashrng.challengeQ(&g);
            try testing.expect(e.eql(&tv.int(s, &.{"result"})));
        } else if (i < 5) {
            const r = Int.pow2(256);
            const e = hashrng.halfPm(&g, &r);
            try testing.expect(e.eql(&tv.int(s, &.{"result"})));
        } else if (i == 5) {
            const n_int = tv.int(s, &.{"n"});
            const n = try num.Dm.fromLimbsPublic(&(try n_int.toElem()));
            for (tv.get(s, &.{"result"}).array.items) |y| {
                const got = hashrng.multGroup(&g, &n);
                try testing.expect(got.eql(&(try Int.fromHex(y.string))));
            }
        } else {
            var bits: [128]bool = undefined;
            hashrng.prmBits(&g, &bits);
            const want = tv.str(s, &.{"result"});
            for (bits, want) |b, c| try testing.expectEqual(c == '1', b);
        }
    }
}

fn fits(sid: []const u8) bool {
    _ = enc.proofEnc(sid, 1, 0) catch return false;
    return true;
}

test "shared-state builders: an execution id that does not fit is an error, never truncated" {
    const sid: [600]u8 = @splat('s');
    const rho: [32]u8 = @splat(7);
    try testing.expectError(error.SharedStateTooLong, enc.proofEnc(&sid, 1, 0));
    try testing.expectError(error.SharedStateTooLong, enc.proofPsi(&sid, 1, true));
    try testing.expectError(error.SharedStateTooLong, enc.proofElog(&sid, 1, false));
    try testing.expectError(error.SharedStateTooLong, enc.auxProofPrm(&sid, 1));
    try testing.expectError(error.SharedStateTooLong, enc.auxProofMod(&sid, &rho, 1));
    try testing.expectError(error.SharedStateTooLong, enc.auxProofFac(&sid, &rho, 1));

    // The longest id that fits is accepted, covers the documented 256 bytes, and encodes the
    // same bytes as an unbounded buffer; one byte more is refused.
    var max_len: usize = 0;
    while (max_len < sid.len and fits(sid[0 .. max_len + 1])) max_len += 1;
    try testing.expect(max_len >= 256 and max_len < sid.len);
    const ok = try enc.proofEnc(sid[0..max_len], 1, 0);
    var big: enc.Buffer(2048) = .{};
    const e = big.encoder();
    e.leaf("sid");
    e.executionId(sid[0..max_len]);
    e.leaf("prover");
    e.uint(1);
    e.leaf("num");
    e.uint(0);
    e.structEnd(3, "dfns.cggmp24.signing.proof_enc");
    try testing.expectEqualSlices(u8, big.slice(), try ok.finish());
    try testing.expectError(error.SharedStateTooLong, enc.proofEnc(sid[0 .. max_len + 1], 1, 0));

    // a raw Buffer remembers a dropped write
    var tiny: enc.Buffer(4) = .{};
    tiny.encoder().raw("abcdef");
    try testing.expectError(error.SharedStateTooLong, tiny.finish());
}
