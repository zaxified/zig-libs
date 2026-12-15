// SPDX-License-Identifier: MIT

//! The binary codec (`codec.zig`): one sample of every kind from the committed fixtures
//! (the crate's serde transcripts in `testdata/serde.json` through `interop`, the aux-info
//! view in `testdata/protocols.json`, the primes), round trips, the size table, every
//! malformed shape refused, and the deterministic fuzz harnesses
//! `tecdsa-cggmp24-<kind>` (one per decoder; `TECDSA_FUZZ`, see `fuzz_test.zig`).

const std = @import("std");
const num = @import("num.zig");
const params = @import("params.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const keygen = @import("keygen.zig");
const signing = @import("signing.zig");
const confirmation = @import("confirmation.zig");
const feldman = @import("reshare_feldman.zig");
const spof = @import("spof.zig");
const codec = @import("codec.zig");
const interop = @import("interop.zig");
const pt = @import("protocol_test.zig");
const tv = @import("testvec_test.zig");
const fz = @import("fuzz_test.zig");
const Int = num.Int;
const Kind = codec.Kind;
const Value = std.json.Value;
const Allocator = std.mem.Allocator;
const testing = std.testing;

pub const serde_json = @embedFile("testdata/serde.json");

/// The type behind each kind.
pub fn TypeOf(comptime k: Kind) type {
    return switch (k) {
        .aux_round1 => aux_info.Round1,
        .aux_echo => aux_info.Echo,
        .aux_round2 => aux_info.Round2,
        .aux_round3 => aux_info.Round3,
        .keygen_round1 => keygen.Round1,
        .keygen_echo => keygen.Echo,
        .keygen_round2_broad => keygen.Round2Broad,
        .keygen_round2_uni => keygen.Round2Uni,
        .keygen_round3 => keygen.Round3,
        .signing_round1a => signing.Round1a,
        .signing_round1b => signing.Round1b,
        .signing_echo => signing.Echo,
        .signing_round2 => signing.Round2,
        .signing_round3 => signing.Round3,
        .signing_round4 => signing.Round4,
        .presignature_public_data => signing.PresignaturePublicData,
        .key_info => codec.KeyInfo,
        .public_aux_info => codec.PublicAuxInfo,
        .core_key_share_secret => protocol.CoreKeyShare,
        .aux_info_secret => protocol.AuxInfo,
        .primes_secret => aux_info.Primes,
        .confirmation => confirmation.Confirmation,
        .reshare_dealing => feldman.Dealing,
        .reshare_dealt_share => feldman.DealtShare,
    };
}

pub fn isSecretKind(k: Kind) bool {
    return k == .core_key_share_secret or k == .aux_info_secret or k == .primes_secret;
}

/// Encodes `x` with the right entry point for its kind (testing allocator semantics).
pub fn encodeKind(comptime k: Kind, allocator: Allocator, x: *const TypeOf(k)) ![]u8 {
    if (comptime isSecretKind(k)) {
        const buf = try allocator.alloc(u8, codec.encodedSecretLen(x));
        errdefer allocator.free(buf);
        return codec.encodeSecret(x, buf);
    }
    return codec.encodeAlloc(allocator, x);
}

pub fn decodeKind(comptime k: Kind, allocator: Allocator, bytes: []const u8, out: *TypeOf(k)) codec.DecodeError!void {
    if (comptime isSecretKind(k)) return codec.decodeSecret(TypeOf(k), allocator, bytes, out);
    return codec.decode(TypeOf(k), allocator, bytes, out);
}

pub fn release(comptime k: Kind, allocator: Allocator, x: *TypeOf(k)) void {
    const T = TypeOf(k);
    switch (T) {
        keygen.Round2Broad => allocator.free(x.f),
        feldman.Dealing => allocator.free(x.commitments),
        feldman.DealtShare => std.crypto.secureZero(u8, std.mem.asBytes(x)),
        signing.PresignaturePublicData, codec.KeyInfo, codec.PublicAuxInfo, protocol.CoreKeyShare, protocol.AuxInfo => x.deinit(),
        aux_info.Primes => x.wipe(),
        else => {},
    }
}

// ── samples ──────────────────────────────────────────────────────────────────────────

fn auxRound2(v: Value, out: *aux_info.Round2) void {
    out.n = pt.int(v, &.{"N"});
    out.hat_n = pt.int(v, &.{"hat_N"});
    out.s = pt.int(v, &.{"s"});
    out.t = pt.int(v, &.{"t"});
    out.rho_bytes = pt.hex32(tv.str(v, &.{"rho_bytes"}));
    out.decommit = pt.hex32(tv.str(v, &.{"decommit"}));
    const pp = v.object.get("params_proof").?;
    for (pp.object.get("commitment").?.array.items, &out.params_proof.commitment) |x, *a| a.* = pt.b64(x.string);
    for (pp.object.get("zs").?.array.items, &out.params_proof.zs) |x, *z| z.* = pt.b64(x.string);
}

fn auxRound3(v: Value, out: *aux_info.Round3) void {
    const m = tv.get(v, &.{"mod_proof"});
    out.mod_proof.commitment = .{ .w = pt.int(m, &.{"w"}) };
    for (tv.get(m, &.{"points"}).array.items, &out.mod_proof.points) |x, *p| {
        p.* = .{ .x = pt.int(x, &.{"x"}), .a = tv.get(x, &.{"a"}).bool, .b = tv.get(x, &.{"b"}).bool, .z = pt.int(x, &.{"z"}) };
    }
    out.fac_proof = pt.facProof(tv.get(v, &.{"fac_proof"}));
}

/// The first message of a variant in one of serde.json's transcripts.
fn serdeMessage(root: Value, comptime protocol_name: []const u8, variant: []const u8) Value {
    for (tv.get(root, &.{ protocol_name, "messages" }).array.items) |m| {
        if (std.mem.eql(u8, interop.messageVariant(m).?, variant)) return m;
    }
    @panic("serde.json: no such message");
}

/// One valid encoding of every kind, owned by `allocator`.
pub const Samples = struct {
    bytes: [std.enums.values(Kind).len][]u8 = undefined,
    count: usize = 0,

    pub fn get(self: *const Samples, k: Kind) []const u8 {
        return self.bytes[indexOf(k)];
    }

    fn indexOf(k: Kind) usize {
        for (std.enums.values(Kind), 0..) |x, j| if (x == k) return j;
        unreachable;
    }

    pub fn deinit(self: *Samples, allocator: Allocator) void {
        for (self.bytes[0..self.count]) |b| {
            std.crypto.secureZero(u8, b);
            allocator.free(b);
        }
    }

    fn put(self: *Samples, k: Kind, b: []u8) void {
        std.debug.assert(indexOf(k) == self.count); // filled in `Kind` order
        self.bytes[self.count] = b;
        self.count += 1;
    }

    pub fn build(allocator: Allocator) !Samples {
        var s: Samples = .{};
        errdefer s.deinit(allocator);
        var serde = try interop.parse(allocator, serde_json);
        defer serde.deinit();
        const sr = serde.value;
        var data = try pt.Data.load(allocator);
        defer data.deinit();
        const root = data.root();
        const view = tv.get(root, &.{"aux_view"});

        // aux info (party 1's view of the crate's run)
        {
            const r1: aux_info.Round1 = .{ .commitment = pt.hex32(tv.get(view, &.{"round1"}).array.items[0].string) };
            s.put(.aux_round1, try codec.encodeAlloc(allocator, &r1));
            const e: aux_info.Echo = .{ .hash = pt.hex32(tv.get(view, &.{"echo"}).array.items[0].string) };
            s.put(.aux_echo, try codec.encodeAlloc(allocator, &e));
            const r2 = try allocator.create(aux_info.Round2);
            defer allocator.destroy(r2);
            auxRound2(tv.get(view, &.{"round2"}).array.items[0], r2);
            s.put(.aux_round2, try codec.encodeAlloc(allocator, r2));
            const r3 = try allocator.create(aux_info.Round3);
            defer allocator.destroy(r3);
            auxRound3(tv.get(view, &.{"round3"}).array.items[0], r3);
            s.put(.aux_round3, try codec.encodeAlloc(allocator, r3));
        }
        // keygen (the crate's serde transcript)
        inline for (.{ .{ Kind.keygen_round1, "Round1" }, .{ Kind.keygen_echo, "ReliabilityCheck" }, .{ Kind.keygen_round2_broad, "Round2Broad" }, .{ Kind.keygen_round2_uni, "Round2Uni" }, .{ Kind.keygen_round3, "Round3" } }) |e| {
            try s.putSerde(allocator, e[0], sr, "keygen", e[1]);
        }
        inline for (.{ .{ Kind.signing_round1a, "Round1a" }, .{ Kind.signing_round1b, "Round1b" }, .{ Kind.signing_echo, "ReliabilityCheck" }, .{ Kind.signing_round2, "Round2" }, .{ Kind.signing_round3, "Round3" }, .{ Kind.signing_round4, "Round4" } }) |e| {
            try s.putSerde(allocator, e[0], sr, "sign", e[1]);
        }
        var public: signing.PresignaturePublicData = undefined;
        try interop.read(signing.PresignaturePublicData, allocator, tv.get(sr, &.{ "presign", "public_data" }), &public);
        defer public.deinit();
        s.put(.presignature_public_data, try codec.encodeAlloc(allocator, &public));

        var share: protocol.CoreKeyShare = undefined;
        try interop.readSecret(protocol.CoreKeyShare, allocator, tv.get(sr, &.{ "keygen", "key_shares" }).array.items[1], &share);
        defer share.deinit();
        s.put(.key_info, try codec.encodeAlloc(allocator, &codec.KeyInfo.of(&share)));
        var aux: protocol.AuxInfo = undefined;
        try pt.auxInfo(allocator, root, 1, &aux);
        defer aux.deinit();
        s.put(.public_aux_info, try codec.encodeAlloc(allocator, &codec.PublicAuxInfo.of(&aux)));
        s.put(.core_key_share_secret, try encodeKind(.core_key_share_secret, allocator, &share));
        s.put(.aux_info_secret, try encodeKind(.aux_info_secret, allocator, &aux));
        var primes = pt.primes(root, 2);
        defer primes.wipe();
        s.put(.primes_secret, try encodeKind(.primes_secret, allocator, &primes));
        try s.putMaintenance(allocator);
        return s;
    }

    /// Our own messages: a dealing (t' = 3), a dealt share and a confirmation over a
    /// trusted-dealer (2, 2) key.
    fn putMaintenance(s: *Samples, allocator: Allocator) !void {
        var old: [2]protocol.CoreKeyShare = undefined;
        var prng = std.Random.DefaultPrng.init(0xc0_dec);
        const key: spof.TrustedDealer = .{ .n = 2, .t = 2 };
        try key.generateCoreShares(allocator, prng.random(), &old);
        defer for (&old) |*x| x.deinit();
        var c: confirmation.Confirmation = undefined;
        try confirmation.make(&@as([32]u8, @splat(0x77)), 2, 1, &old[1].x, &old[1].public_shares[1], prng.random(), &c);
        s.put(.confirmation, try codec.encodeAlloc(allocator, &c));
        const params_: feldman.Params = .{ .old_t = 2, .old_public_shares = old[0].public_shares, .shared_public_key = old[0].shared_public_key, .dealers = &.{ 0, 1 }, .new_t = 3, .new_n = 3 };
        var d: feldman.Dealer = undefined;
        try feldman.Dealer.init(allocator, &old[0], &params_, "codec_test", prng.random(), &d);
        defer d.deinit();
        var out: [3]feldman.DealtShare = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&out));
        const dealing = try d.deal(&out);
        s.put(.reshare_dealing, try codec.encodeAlloc(allocator, &dealing));
        s.put(.reshare_dealt_share, try codec.encodeAlloc(allocator, &out[1]));
    }

    fn putSerde(s: *Samples, allocator: Allocator, comptime k: Kind, root: Value, comptime proto: []const u8, variant: []const u8) !void {
        const T = TypeOf(k);
        const x = try allocator.create(T);
        defer allocator.destroy(x);
        try interop.readMessage(T, allocator, serdeMessage(root, proto, variant), x);
        defer release(k, allocator, x);
        s.put(k, try codec.encodeAlloc(allocator, x));
    }
};

// ── round trips and sizes ────────────────────────────────────────────────────────────

test "cggmp24 codec: every kind round-trips byte for byte; fixed kinds have their maximum length" {
    const alloc = testing.allocator;
    var s = try Samples.build(alloc);
    defer s.deinit(alloc);
    inline for (comptime std.enums.values(Kind)) |k| {
        const b = s.get(k);
        try testing.expectEqual(@as(?Kind, k), codec.peekKind(b));
        try testing.expect(b.len <= codec.maxLen(TypeOf(k)));
        const x = try alloc.create(TypeOf(k));
        defer alloc.destroy(x);
        try decodeKind(k, alloc, b, x);
        defer release(k, alloc, x);
        const again = try encodeKind(k, alloc, x);
        defer alloc.free(again);
        try testing.expectEqualSlices(u8, b, again);
    }
    // fixed-size kinds are exactly their maximum
    inline for (.{ Kind.aux_round1, .aux_echo, .aux_round2, .aux_round3, .keygen_round1, .keygen_echo, .keygen_round2_uni, .keygen_round3, .signing_round1a, .signing_round1b, .signing_echo, .signing_round2, .signing_round3, .signing_round4, .primes_secret, .confirmation, .reshare_dealt_share }) |k| {
        try testing.expectEqual(codec.maxLen(TypeOf(k)), s.get(k).len);
    }
}

test "cggmp24 codec: the size table (documented in SPEC)" {
    const want = .{
        .{ aux_info.Round1, 34 },                  .{ aux_info.Round2, 99906 },  .{ aux_info.Round3, 103271 },
        .{ keygen.Round2Broad, 2246 },             .{ signing.Round1a, 1703 },   .{ signing.Round1b, 5194 },
        .{ signing.Round2, 13584 },                .{ signing.Round3, 263 },     .{ signing.Round4, 34 },
        .{ signing.PresignaturePublicData, 4261 }, .{ codec.KeyInfo, 2184 },     .{ codec.PublicAuxInfo, 98310 },
        .{ protocol.CoreKeyShare, 2218 },          .{ protocol.AuxInfo, 98694 }, .{ aux_info.Primes, 770 },
        .{ confirmation.Confirmation, 99 },        .{ feldman.Dealing, 2148 },   .{ feldman.DealtShare, 66 },
    };
    inline for (want) |w| try testing.expectEqual(@as(usize, w[1]), codec.maxLen(w[0]));
}

// ── malformed shapes ─────────────────────────────────────────────────────────────────

fn expectRefused(comptime k: Kind, bytes: []const u8) !void {
    const alloc = testing.allocator;
    const x = try alloc.create(TypeOf(k));
    defer alloc.destroy(x);
    if (decodeKind(k, alloc, bytes, x)) |_| {
        release(k, alloc, x);
        return error.TestUnexpectedResult;
    } else |_| {}
}

fn expectAccepted(comptime k: Kind, bytes: []const u8) !void {
    const alloc = testing.allocator;
    const x = try alloc.create(TypeOf(k));
    defer alloc.destroy(x);
    try decodeKind(k, alloc, bytes, x);
    release(k, alloc, x);
}

test "cggmp24 codec: trailing bytes, truncation, wrong version, wrong kind, oversize are refused for every kind" {
    const alloc = testing.allocator;
    var s = try Samples.build(alloc);
    defer s.deinit(alloc);
    inline for (comptime std.enums.values(Kind)) |k| {
        const b = s.get(k);
        const buf = try alloc.alloc(u8, codec.maxLen(TypeOf(k)) + 1);
        defer alloc.free(buf);
        @memcpy(buf[0..b.len], b);
        buf[b.len] = 0;
        try expectRefused(k, buf[0 .. b.len + 1]); // trailing
        try expectRefused(k, b[0 .. b.len - 1]); // truncated
        try expectRefused(k, b[0..1]);
        try expectRefused(k, "");
        buf[0] = 2; // version
        try expectRefused(k, buf[0..b.len]);
        buf[0] = codec.version;
        buf[1] = if (k == .aux_round1) @backingInt(Kind.keygen_round1) else @backingInt(Kind.aux_round1); // kind
        try expectRefused(k, buf[0..b.len]);
        @memset(buf, 0); // oversize
        buf[0] = codec.version;
        buf[1] = @backingInt(k);
        try expectRefused(k, buf);
        try testing.expectEqual(@as(?Kind, null), codec.peekKind(&.{ 2, @backingInt(k) }));
    }
}

test "cggmp24 codec: integers — sign octet, negative zero, the power-of-two bound (inclusive)" {
    const alloc = testing.allocator;
    var s = try Samples.build(alloc);
    defer s.deinit(alloc);
    const b = try alloc.dupe(u8, s.get(.signing_round1b));
    defer alloc.free(b);
    // ψ⁰'s z1: after the header and the commitment (s, t: 384, d: 768, y, z: 33)
    const at = 2 + 384 + 384 + 768 + 33 + 33;
    const mag = b[at + 1 ..][0..96];
    b[at] = 2;
    try expectRefused(.signing_round1b, b);
    b[at] = 1;
    @memset(mag, 0);
    try expectRefused(.signing_round1b, b); // −0
    b[at] = 0;
    try expectAccepted(.signing_round1b, b); // +0
    mag[0] = 0x80; // 2^767: the bound itself
    try expectAccepted(.signing_round1b, b);
    b[at] = 1;
    try expectAccepted(.signing_round1b, b); // −2^767
    mag[95] = 1; // 2^767 + 1
    try expectRefused(.signing_round1b, b);
    b[at] = 0;
    try expectRefused(.signing_round1b, b);
    @memset(mag, 0xff);
    try expectRefused(.signing_round1b, b);

    // the encoder refuses what the decoder would
    var m: signing.Round1b = undefined;
    try codec.decode(signing.Round1b, alloc, s.get(.signing_round1b), &m);
    m.psi0.z1 = Int.pow2(767).add(&Int.fromU64(1));
    var out: [codec.max_signing_round1b]u8 = undefined;
    try testing.expectError(error.InvalidValue, codec.encode(&m, &out));
    m.psi0.z1 = Int.pow2(767);
    _ = try codec.encode(&m, &out);
    try testing.expectError(error.BufferTooSmall, codec.encode(&m, out[0 .. out.len - 1]));
    // a negative value in an unsigned field
    var r1a: signing.Round1a = undefined;
    try codec.decode(signing.Round1a, alloc, s.get(.signing_round1a), &r1a);
    r1a.k = r1a.k.negate();
    var out1: [codec.max_signing_round1a]u8 = undefined;
    try testing.expectError(error.InvalidValue, codec.encode(&r1a, &out1));
}

test "cggmp24 codec: scalars, points, bools, lists, options" {
    const alloc = testing.allocator;
    var s = try Samples.build(alloc);
    defer s.deinit(alloc);
    // non-canonical scalar (σ = q) refused, q − 1 accepted
    {
        const b = try alloc.dupe(u8, s.get(.signing_round4));
        defer alloc.free(b);
        b[2..34].* = params.q_be;
        try expectRefused(.signing_round4, b);
        b[33] -= 1;
        try expectAccepted(.signing_round4, b);
    }
    // points: Round1a's Y (a `Point`): off-curve, bad prefix refused, the identity accepted
    {
        const b = try alloc.dupe(u8, s.get(.signing_round1a));
        defer alloc.free(b);
        const y = b[2 + 768 + 768 ..][0..33];
        y[0] = 0x05;
        try expectRefused(.signing_round1a, b);
        y[0] = 0x02;
        @memset(y[1..], 0xff); // x ≥ p
        try expectRefused(.signing_round1a, b);
        @memset(y, 0);
        try expectAccepted(.signing_round1a, b);
    }
    // NonZero points: Γ of the public data, the key info's key, refuse the identity
    {
        const b = try alloc.dupe(u8, s.get(.presignature_public_data));
        defer alloc.free(b);
        @memset(b[2..35], 0);
        try expectRefused(.presignature_public_data, b);
        const ki = try alloc.dupe(u8, s.get(.key_info));
        defer alloc.free(ki);
        @memset(ki[2..35], 0);
        try expectRefused(.key_info, ki);
    }
    // bool other than 0/1 (Πmod's first point's `a`)
    {
        const b = try alloc.dupe(u8, s.get(.aux_round3));
        defer alloc.free(b);
        const at = 2 + 384 + 384;
        try testing.expect(b[at] <= 1);
        b[at] = 2;
        try expectRefused(.aux_round3, b);
    }
    // lists and options: Round2Broad's F count (t = 2 in the sample) and chain-code octet
    {
        const b = try alloc.dupe(u8, s.get(.keygen_round2_broad));
        defer alloc.free(b);
        const cnt = b[34..36];
        try testing.expectEqual(@as(u16, 2), std.mem.readInt(u16, cnt, .big));
        for ([_]u16{ 0, 1, 3, 65, 0xffff }) |c| {
            std.mem.writeInt(u16, cnt, c, .big);
            try expectRefused(.keygen_round2_broad, b);
        }
        std.mem.writeInt(u16, cnt, 2, .big);
        const flag = 36 + 2 * 33 + 33;
        try testing.expectEqual(@as(u8, 0), b[flag]);
        b[flag] = 2;
        try expectRefused(.keygen_round2_broad, b);
        b[flag] = 1; // a chain code announced but missing
        try expectRefused(.keygen_round2_broad, b);
        // the encoder refuses a count outside 2..64
        var m: keygen.Round2Broad = undefined;
        try codec.decode(keygen.Round2Broad, alloc, s.get(.keygen_round2_broad), &m);
        defer alloc.free(m.f);
        const all_f = m.f;
        m.f = all_f[0..1];
        var out: [codec.max_keygen_round2_broad]u8 = undefined;
        try testing.expectError(error.InvalidValue, codec.encode(&m, &out));
        m.f = all_f;
        const cc: [32]u8 = @splat(7);
        m.chain_code = cc; // with a chain code: one octet and 32 bytes more
        const e = try codec.encode(&m, &out);
        try testing.expectEqual(s.get(.keygen_round2_broad).len + 32, e.len);
        var back: keygen.Round2Broad = undefined;
        try codec.decode(keygen.Round2Broad, alloc, e, &back);
        defer alloc.free(back.f);
        try testing.expectEqualSlices(u8, &m.chain_code.?, &back.chain_code.?);
    }
    // the aux info's two lists must have one length
    {
        const b = try alloc.dupe(u8, s.get(.public_aux_info));
        defer alloc.free(b);
        const n = std.mem.readInt(u16, b[2..4], .big);
        const ped_cnt = b[4 + n * 384 ..][0..2];
        std.mem.writeInt(u16, ped_cnt, n - 1, .big);
        try expectRefused(.public_aux_info, b[0 .. b.len - 3 * 384]);
    }
}

test "codec: the key-maintenance messages: layout, refused points, scalars and counts" {
    const alloc = testing.allocator;
    var s = try Samples.build(alloc);
    defer s.deinit(alloc);
    // confirmation = digest ‖ R ‖ z
    {
        const b = try alloc.dupe(u8, s.get(.confirmation));
        defer alloc.free(b);
        var c: confirmation.Confirmation = undefined;
        try codec.decode(confirmation.Confirmation, alloc, b, &c);
        try testing.expectEqualSlices(u8, b[2..34], &c.digest);
        try testing.expectEqualSlices(u8, b[34..67], &c.r);
        try testing.expectEqualSlices(u8, b[67..99], &c.z);
        const keep = b[34..67].*;
        @memset(b[34..67], 0); // R = the identity
        try expectRefused(.confirmation, b);
        b[34..67].* = keep;
        b[34] = 0x04;
        try expectRefused(.confirmation, b);
        b[34] = keep[0];
        b[67..99].* = params.q_be;
        try expectRefused(.confirmation, b);
    }
    // dealt share = session ‖ s
    {
        const b = try alloc.dupe(u8, s.get(.reshare_dealt_share));
        defer alloc.free(b);
        var d: feldman.DealtShare = undefined;
        try codec.decode(feldman.DealtShare, alloc, b, &d);
        try testing.expectEqualSlices(u8, b[2..34], &d.session);
        try testing.expectEqualSlices(u8, b[34..66], &d.s);
        b[34..66].* = params.q_be;
        try expectRefused(.reshare_dealt_share, b);
    }
    // dealing = session ‖ count ‖ points
    {
        const b = try alloc.dupe(u8, s.get(.reshare_dealing));
        defer alloc.free(b);
        var d: feldman.Dealing = undefined;
        try codec.decode(feldman.Dealing, alloc, b, &d);
        defer alloc.free(d.commitments);
        try testing.expectEqualSlices(u8, b[2..34], &d.session);
        try testing.expectEqual(@as(usize, 3), d.commitments.len);
        try testing.expectEqualSlices(u8, b[36..], std.mem.sliceAsBytes(d.commitments));
        for ([_]u16{ 0, 1, 2, 4, 65, 0xffff }) |c| {
            std.mem.writeInt(u16, b[34..36], c, .big);
            try expectRefused(.reshare_dealing, b);
        }
        std.mem.writeInt(u16, b[34..36], 1, .big); // one point, the length right
        try expectRefused(.reshare_dealing, b[0 .. 36 + 33]);
        std.mem.writeInt(u16, b[34..36], 3, .big);
        b[36 + 33] = 0x07;
        try expectRefused(.reshare_dealing, b);
        // a commitment may be the identity (33 zero octets, as the layout says): `Receiver.finish`
        // judges B_0 and the rest, the decoder only that each is a point
        @memset(b[36 + 33 ..][0..33], 0);
        try expectAccepted(.reshare_dealing, b);
    }
}

test "cggmp24 codec: secret kinds are validated after parsing" {
    const alloc = testing.allocator;
    var s = try Samples.build(alloc);
    defer s.deinit(alloc);
    // the key share: x = 0 (NonZero), x + 1 (x·G ≠ X_i), t > n
    {
        const b = try alloc.dupe(u8, s.get(.core_key_share_secret));
        defer {
            std.crypto.secureZero(u8, b);
            alloc.free(b);
        }
        const x = b[b.len - 32 ..];
        const keep = x[0..32].*;
        @memset(x, 0);
        try expectRefused(.core_key_share_secret, b);
        x[0..32].* = tv.scalarPlusOne(&keep);
        var out: protocol.CoreKeyShare = undefined;
        try testing.expectError(error.InvalidValue, codec.decodeSecret(protocol.CoreKeyShare, alloc, b, &out));
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&out), 0));
        x[0..32].* = keep;
        try expectAccepted(.core_key_share_secret, b);
    }
    // primes: p = q, an even p
    {
        const b = try alloc.dupe(u8, s.get(.primes_secret));
        defer {
            std.crypto.secureZero(u8, b);
            alloc.free(b);
        }
        const keep = b[2 + 192 ..][0..192].*;
        @memcpy(b[2 + 192 ..][0..192], b[2..][0..192]);
        try expectRefused(.primes_secret, b);
        b[2 + 192 ..][0..192].* = keep;
        b[2 + 191] ^= 1;
        try expectRefused(.primes_secret, b);
    }
    // aux info: a 3070-bit N_j
    {
        const b = try alloc.dupe(u8, s.get(.aux_info_secret));
        defer {
            std.crypto.secureZero(u8, b);
            alloc.free(b);
        }
        const n0 = b[2 + 384 + 2 ..][0..384];
        n0[0] = 0;
        n0[1] &= 0x3f;
        try expectRefused(.aux_info_secret, b);
    }
}

test "cggmp24 codec: the encoders refuse what the decoders refuse; public kinds are validated" {
    const alloc = testing.allocator;
    var s = try Samples.build(alloc);
    defer s.deinit(alloc);
    // points and scalars: off-curve, bad prefix, x ≥ p, a non-canonical scalar
    {
        var m: signing.Round1a = undefined;
        try codec.decode(signing.Round1a, alloc, s.get(.signing_round1a), &m);
        var out: [codec.max_signing_round1a]u8 = undefined;
        m.y[0] = 0x05;
        try testing.expectError(error.InvalidValue, codec.encode(&m, &out));
        m.y[0] = 0x02;
        @memset(m.y[1..], 0xff);
        try testing.expectError(error.InvalidValue, codec.encode(&m, &out));
        m.y = @splat(0); // the identity is a valid `Point`
        _ = try codec.encode(&m, &out);
        var r4: signing.Round4 = undefined;
        try codec.decode(signing.Round4, alloc, s.get(.signing_round4), &r4);
        r4.sigma = params.q_be;
        var o4: [codec.max_signing_round4]u8 = undefined;
        try testing.expectError(error.InvalidValue, codec.encode(&r4, &o4));
    }
    // the presignature public data: Γ and the commitments non-identity, ≥ 2 commitments
    {
        var pd: signing.PresignaturePublicData = undefined;
        try codec.decode(signing.PresignaturePublicData, alloc, s.get(.presignature_public_data), &pd);
        defer pd.deinit();
        var out: [codec.max_presignature_public_data]u8 = undefined;
        const keep_g = pd.gamma;
        pd.gamma = @splat(0);
        try testing.expectError(error.InvalidValue, codec.encode(&pd, &out));
        pd.gamma = keep_g;
        const keep_d = pd.commitments[0].tilde_delta;
        pd.commitments[0].tilde_delta = @splat(0);
        try testing.expectError(error.InvalidValue, codec.encode(&pd, &out));
        pd.commitments[0].tilde_delta = keep_d;
        _ = try codec.encode(&pd, &out);
        const b = try alloc.dupe(u8, s.get(.presignature_public_data));
        defer alloc.free(b);
        @memset(b[37..70], 0); // Δ̃_0
        try expectRefused(.presignature_public_data, b);
        @memcpy(b, s.get(.presignature_public_data));
        std.mem.writeInt(u16, b[35..37], 1, .big);
        try expectRefused(.presignature_public_data, b[0 .. 37 + 66]);
    }
    // the key info: 2 ≤ t ≤ n, the shares on one polynomial through the key
    {
        const b = try alloc.dupe(u8, s.get(.key_info));
        defer alloc.free(b);
        const n = std.mem.readInt(u16, b[35..37], .big);
        const t_at = 37 + @as(usize, n) * 33;
        try testing.expectEqual(@as(u16, 2), std.mem.readInt(u16, b[t_at..][0..2], .big));
        for ([_]u16{ 0, 1, n + 1 }) |t| {
            std.mem.writeInt(u16, b[t_at..][0..2], t, .big);
            try expectRefused(.key_info, b);
        }
        std.mem.writeInt(u16, b[t_at..][0..2], n, .big); // t = n: no consistency check left, valid
        try expectAccepted(.key_info, b);
        std.mem.writeInt(u16, b[t_at..][0..2], 2, .big);
        const s0 = b[37..70].*;
        b[37..70].* = b[70..103].*;
        b[70..103].* = s0;
        try expectRefused(.key_info, b);
        var ki: codec.KeyInfo = undefined;
        try codec.decode(codec.KeyInfo, alloc, s.get(.key_info), &ki);
        defer ki.deinit();
        ki.t = 1;
        var out: [codec.max_key_info]u8 = undefined;
        try testing.expectError(error.InvalidValue, codec.encode(&ki, &out));
    }
    // the public aux info: s_0 = 1
    {
        const b = try alloc.dupe(u8, s.get(.public_aux_info));
        defer alloc.free(b);
        const n = std.mem.readInt(u16, b[2..4], .big);
        const s0 = 4 + @as(usize, n) * 384 + 2 + 384;
        @memset(b[s0..][0..384], 0);
        b[s0 + 383] = 1;
        try expectRefused(.public_aux_info, b);
    }
    // a secret value that `decodeSecret` would refuse is not encoded; `out` is zeroed
    {
        var share: protocol.CoreKeyShare = undefined;
        try codec.decodeSecret(protocol.CoreKeyShare, alloc, s.get(.core_key_share_secret), &share);
        defer share.deinit();
        share.x = tv.scalarPlusOne(&share.x);
        const buf = try alloc.alloc(u8, codec.encodedSecretLen(&share));
        defer alloc.free(buf);
        @memset(buf, 0xaa);
        try testing.expectError(error.InvalidValue, codec.encodeSecret(&share, buf));
        try testing.expect(std.mem.allEqual(u8, buf, 0));
    }
}

// ── fuzz ─────────────────────────────────────────────────────────────────────────────

/// The fuzz corpus: every sample framed for `fz.drawInput` (u32 little-endian length
/// first). Built once per process with the page allocator (the driver calls each harness
/// many times).
const Corpus = struct {
    var frames: ?[std.enums.values(Kind).len][1][]const u8 = null;

    fn of(k: Kind) ![]const []const u8 {
        if (frames == null) {
            const pa = std.heap.page_allocator; // global-alloc-ok: process-lifetime fuzz corpus cached across driver runs, outlives testing.allocator
            var s = try Samples.build(pa);
            var f: [std.enums.values(Kind).len][1][]const u8 = undefined;
            for (std.enums.values(Kind), 0..) |kk, j| {
                const b = s.get(kk);
                const fr = try pa.alloc(u8, 4 + b.len);
                std.mem.writeInt(u32, fr[0..4], @intCast(b.len), .little);
                @memcpy(fr[4..], b);
                f[j] = .{fr};
            }
            s.deinit(pa);
            frames = f;
        }
        return &frames.?[Samples.indexOf(k)];
    }
};

fn harnessName(comptime k: Kind) []const u8 {
    comptime {
        var name: [@tagName(k).len]u8 = @tagName(k)[0..].*;
        std.mem.replaceScalar(u8, &name, '_', '-');
        const final = name;
        return "tecdsa-cggmp24-" ++ &final;
    }
}

/// The harness of one decoder. The oracle: no panic, no leak, and the codec is canonical —
/// whatever decodes re-encodes to the same bytes.
fn Harness(comptime k: Kind) type {
    return struct {
        const Mark = fz.Marker(enum { decoded, refused });
        var buf: [codec.maxLen(TypeOf(k)) + 8]u8 = undefined;

        fn run(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
            const d = fz.drawInput(S, src, &buf, try Corpus.of(k));
            const input = buf[0..d.len];
            const x = try gpa.create(TypeOf(k));
            defer gpa.destroy(x);
            decodeKind(k, gpa, input, x) catch {
                Mark.mark(.refused);
                return;
            };
            defer release(k, gpa, x);
            Mark.mark(.decoded);
            const again = try encodeKind(k, gpa, x);
            defer gpa.free(again);
            if (!std.mem.eql(u8, again, input)) return error.NotCanonical;
        }

        const options: fz.fuzz_driver.Options = .{ .prefix = "TECDSA_FUZZ", .name = harnessName(k) };
    };
}

test "fuzz driver: TECDSA_FUZZ (cggmp24 codec, one harness per kind)" {
    try fz.fuzz_driver.runAll(.{
        .{ Harness(.aux_round1).run, Harness(.aux_round1).options },
        .{ Harness(.aux_echo).run, Harness(.aux_echo).options },
        .{ Harness(.aux_round2).run, Harness(.aux_round2).options },
        .{ Harness(.aux_round3).run, Harness(.aux_round3).options },
        .{ Harness(.keygen_round1).run, Harness(.keygen_round1).options },
        .{ Harness(.keygen_echo).run, Harness(.keygen_echo).options },
        .{ Harness(.keygen_round2_broad).run, Harness(.keygen_round2_broad).options },
        .{ Harness(.keygen_round2_uni).run, Harness(.keygen_round2_uni).options },
        .{ Harness(.keygen_round3).run, Harness(.keygen_round3).options },
        .{ Harness(.signing_round1a).run, Harness(.signing_round1a).options },
        .{ Harness(.signing_round1b).run, Harness(.signing_round1b).options },
        .{ Harness(.signing_echo).run, Harness(.signing_echo).options },
        .{ Harness(.signing_round2).run, Harness(.signing_round2).options },
        .{ Harness(.signing_round3).run, Harness(.signing_round3).options },
        .{ Harness(.signing_round4).run, Harness(.signing_round4).options },
        .{ Harness(.presignature_public_data).run, Harness(.presignature_public_data).options },
        .{ Harness(.key_info).run, Harness(.key_info).options },
        .{ Harness(.public_aux_info).run, Harness(.public_aux_info).options },
        .{ Harness(.core_key_share_secret).run, Harness(.core_key_share_secret).options },
        .{ Harness(.aux_info_secret).run, Harness(.aux_info_secret).options },
        .{ Harness(.primes_secret).run, Harness(.primes_secret).options },
        .{ Harness(.confirmation).run, Harness(.confirmation).options },
        .{ Harness(.reshare_dealing).run, Harness(.reshare_dealing).options },
        .{ Harness(.reshare_dealt_share).run, Harness(.reshare_dealt_share).options },
    });
}

test "fuzz harness: cggmp24 codec, 48 seeds per kind, every harness decodes and refuses" {
    inline for (comptime std.enums.values(Kind)) |k| {
        try Harness(k).Mark.reach(Harness(k).run, harnessName(k), 48);
    }
}
