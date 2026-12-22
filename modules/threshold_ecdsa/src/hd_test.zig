// SPDX-License-Identifier: MIT

//! P5 hd-wallet, direction crate → Zig: the crate's hd-wallet transcripts
//! (`testdata/hd.json`, from the oracle's `--features hd` build via
//! `tools/cggmp24/emit_zig_vectors.py`; aux info = `protocols.json`'s). Keygen with
//! `hd_wallet(true)` and with the feature on but `hd_wallet(false)`, the SLIP-10
//! derivations, presigning with path [7] and full signing with path [1, 999, 2^31 − 1],
//! every party's view, plus the refusals and the blame of a wrong path.

const std = @import("std");
const common = @import("common.zig");
const protocol = @import("protocol.zig");
const keygen = @import("keygen.zig");
const signing = @import("signing.zig");
const hd = @import("hd.zig");
const pt = @import("protocol_test.zig");
const tv = @import("testvec_test.zig");
const testing = std.testing;
const Value = std.json.Value;

const json_bytes = @embedFile("testdata/hd.json");

const Data = struct {
    hd: std.json.Parsed(Value),
    p3: pt.Data,

    fn load(allocator: std.mem.Allocator) !Data {
        var p3 = try pt.Data.load(allocator);
        errdefer p3.deinit();
        return .{ .hd = try std.json.parseFromSlice(Value, allocator, json_bytes, .{}), .p3 = p3 };
    }

    fn deinit(self: *Data) void {
        self.hd.deinit();
        self.p3.deinit();
    }

    fn root(self: *const Data) Value {
        return self.hd.value;
    }
};

fn path(alloc: std.mem.Allocator, v: Value) ![]u32 {
    const items = v.array.items;
    const out = try alloc.alloc(u32, items.len);
    for (items, out) |x, *o| o.* = @intCast(x.integer);
    return out;
}

/// Most parties `keygenView` handles (A5 shapes: n ≤ 6).
pub const max_view_parties = 8;

/// Every party's view of a crate keygen transcript, any n ≤ `max_view_parties`, with the
/// given `KeygenOptions.hd_wallet` (the P3 keygen test with options; A5 shapes use `.off`).
pub fn keygenView(kg: Value, mode: keygen.HdWallet) !void {
    const sid = tv.str(kg, &.{"sid"});
    const n: u16 = @intCast(pt.idx(kg, "n"));
    const t: u16 = @intCast(pt.idx(kg, "t"));
    const m = max_view_parties;
    if (n > m) return error.TestUnexpectedResult;
    var f_store: [m][m][33]u8 = undefined;
    var r1: [m]keygen.Round1 = undefined;
    var ech: [m]keygen.Echo = undefined;
    var r2: [m]keygen.Round2Broad = undefined;
    var r3: [m]keygen.Round3 = undefined;
    for (0..n) |j| {
        r1[j] = .{ .commitment = pt.hex32(tv.get(kg, &.{"round1"}).array.items[j].string) };
        ech[j] = .{ .hash = pt.hex32(tv.get(kg, &.{"echo"}).array.items[j].string) };
        r2[j] = pt.kgRound2(tv.get(kg, &.{"round2"}).array.items[j], &f_store[j]);
        r3[j] = .{ .sch_proof = pt.hex32(tv.get(kg, &.{"round3"}).array.items[j].string) };
        try testing.expectEqual(mode == .on, r2[j].chain_code != null);
    }
    for (0..n) |j| {
        // the hash commitment over the decommitment with the `chain_code` field, byte-exact;
        // the feature-off encoding differs
        try testing.expectEqualSlices(u8, &r1[j].commitment, &keygen.hashCommitmentHd(sid, @intCast(j), &r2[j], mode));
        if (mode != .off) try testing.expect(!std.mem.eql(u8, &r1[j].commitment, &keygen.hashCommitment(sid, @intCast(j), &r2[j])));
        try testing.expectEqualSlices(u8, &ech[j].hash, &keygen.echoHash(sid, r1[0..n]));
    }
    var sigma: [m][m][32]u8 = undefined;
    var n_uni: usize = 0;
    for (tv.get(kg, &.{"uni"}).array.items) |u| {
        sigma[pt.idx(u, "from")][pt.idx(u, "to")] = pt.hex32(tv.str(u, &.{"sigma"}));
        n_uni += 1;
    }
    try testing.expectEqual(@as(usize, n) * (n - 1), n_uni);

    var prng = std.Random.DefaultPrng.init(0x6864);
    for (0..n) |ii| {
        const i: u16 = @intCast(ii);
        const want = tv.get(kg, &.{"outputs"}).array.items[ii];
        const x_want = pt.hex32(tv.str(want, &.{"x"}));
        var own = try protocol.scalar(&x_want);
        for (0..n) |j| {
            if (j != ii) own = own.sub(try protocol.scalar(&sigma[j][ii]));
        }
        var party: keygen.Party = undefined;
        try keygen.Party.initWith(testing.allocator, i, t, n, sid, .{ .hd_wallet = mode }, prng.random(), &party);
        defer party.deinit();
        // a fresh party samples its own contribution only when hd is on
        try testing.expectEqual(mode == .on, party.own.chain_code != null);
        @memcpy(party.fs[ii * t ..][0..t], r2[ii].f);
        party.own = r2[ii];
        party.own.f = party.fs[ii * t ..][0..t];
        party.sch_commits[ii] = r2[ii].sch_commit;
        party.commitments[ii] = r1[ii];
        party.sigmas[ii] = own.toBytes(.big);

        const e = try party.echo(r1[0..n]);
        try testing.expectEqualSlices(u8, &ech[ii].hash, &e.hash);
        var uni_out: [m]keygen.Round2Uni = undefined;
        _ = try party.round2(ech[0..n], uni_out[0..n]);
        var unis: [m]keygen.Round2Uni = undefined;
        for (0..n) |j| unis[j] = .{ .sigma = sigma[j][ii] };
        var mine: keygen.Round3 = undefined;
        try party.round3(r2[0..n], unis[0..n], &mine);
        try testing.expectEqualSlices(u8, &pt.hex32(tv.str(kg, &.{"rid"})), &party.rid);
        var share: protocol.CoreKeyShare = undefined;
        try party.finish(r3[0..n], &share);
        defer share.deinit();
        try testing.expectEqualSlices(u8, &x_want, &share.x);
        try testing.expectEqual(i, share.i);
        try testing.expectEqual(@as(usize, pt.idx(want, "min_signers")), share.t);
        try testing.expectEqualSlices(u8, &pt.hex33(tv.str(want, &.{"shared_public_key"})), &share.shared_public_key);
        for (tv.get(want, &.{"public_shares"}).array.items, share.public_shares) |w, got| {
            try testing.expectEqualSlices(u8, &pt.hex33(w.string), &got);
        }
        if (want.object.get("chain_code")) |c| {
            try testing.expectEqualSlices(u8, &pt.hex32(c.string), &share.chain_code.?);
            try testing.expectEqualSlices(u8, &pt.hex32(tv.str(kg, &.{"chain_code"})), &share.chain_code.?);
        } else try testing.expect(share.chain_code == null);
        try share.validate();
    }
}

test "cggmp24 hd keygen: every party's view of the crate's hd_wallet(true) transcript (chain code contributions, HashCom, key chain code)" {
    var d = try Data.load(testing.allocator);
    defer d.deinit();
    try keygenView(tv.get(d.root(), &.{"keygen"}), .on);
}

test "cggmp24 hd keygen: every party's view of the crate's feature-on hd_wallet(false) transcript (chain_code: None committed)" {
    var d = try Data.load(testing.allocator);
    defer d.deinit();
    try keygenView(tv.get(d.root(), &.{"keygen_off_with_field"}), .off_with_field);
}

test "cggmp24 hd keygen: a missing or altered chain code and a feature-off party are blamed" {
    var d = try Data.load(testing.allocator);
    defer d.deinit();
    const kg = tv.get(d.root(), &.{"keygen"});
    const sid = tv.str(kg, &.{"sid"});
    var f_store: [3][4][33]u8 = undefined;
    var r1: [3]keygen.Round1 = undefined;
    var r2: [3]keygen.Round2Broad = undefined;
    for (0..3) |j| {
        r1[j] = .{ .commitment = pt.hex32(tv.get(kg, &.{"round1"}).array.items[j].string) };
        r2[j] = pt.kgRound2(tv.get(kg, &.{"round2"}).array.items[j], &f_store[j]);
    }
    var sigma: [3][3][32]u8 = undefined;
    for (tv.get(kg, &.{"uni"}).array.items) |u| sigma[pt.idx(u, "from")][pt.idx(u, "to")] = pt.hex32(tv.str(u, &.{"sigma"}));
    var unis: [3]keygen.Round2Uni = undefined;
    for (0..3) |j| unis[j] = .{ .sigma = sigma[j][0] };
    var prng = std.Random.DefaultPrng.init(2);

    const Case = enum { missing, altered, mode_off, mode_off_with_field };
    for ([_]Case{ .missing, .altered, .mode_off, .mode_off_with_field }) |case| {
        const mode: keygen.HdWallet = switch (case) {
            .mode_off => .off,
            .mode_off_with_field => .off_with_field,
            else => .on,
        };
        var party: keygen.Party = undefined;
        try keygen.Party.initWith(testing.allocator, 0, 2, 3, sid, .{ .hd_wallet = mode }, prng.random(), &party);
        defer party.deinit();
        var c1 = r1;
        var dd = r2;
        switch (case) {
            // party 2 commits to (and opens) a decommitment without chain code
            .missing => {
                dd[2].chain_code = null;
                c1[2].commitment = keygen.hashCommitmentHd(sid, 2, &dd[2], .on);
            },
            .altered => dd[1].chain_code.?[7] ^= 1,
            else => {},
        }
        party.commitments[0] = c1[0];
        party.own = dd[0];
        const e = try party.echo(&c1);
        const ech: [3]keygen.Echo = @splat(e);
        var uni_out: [3]keygen.Round2Uni = undefined;
        _ = try party.round2(&ech, &uni_out);
        var out: keygen.Round3 = undefined;
        const err = party.round3(&dd, &unis, &out);
        switch (case) {
            .missing => {
                try testing.expectError(error.MissingChainCode, err);
                try testing.expectEqual(protocol.bit(2), party.blame);
            },
            .altered => {
                try testing.expectError(error.InvalidDecommitment, err);
                try testing.expectEqual(protocol.bit(1), party.blame);
            },
            // a feature-off party cannot open any peer's commitment (no `chain_code` field)
            .mode_off => {
                try testing.expectError(error.InvalidDecommitment, err);
                try testing.expectEqual(protocol.bit(1) | protocol.bit(2), party.blame);
            },
            // a feature-on hd_wallet(false) party hashes the peers' chain codes and ignores
            // them, as the crate does (threshold.rs:355 runs only when hd is enabled)
            .mode_off_with_field => try err,
        }
    }
}

test "cggmp24 hd: SLIP-10 derivations from the crate's extended public key, step by step" {
    const alloc = testing.allocator;
    var d = try Data.load(alloc);
    defer d.deinit();
    const der = tv.get(d.root(), &.{"derivations"});
    const parent: hd.ExtendedPublicKey = .{
        .public_key = pt.hex33(tv.str(der, &.{ "parent", "public_key" })),
        .chain_code = pt.hex32(tv.str(der, &.{ "parent", "chain_code" })),
    };
    var key: protocol.CoreKeyShare = undefined;
    try pt.keyShare(alloc, d.root(), 0, &key);
    defer key.deinit();
    try testing.expect(std.meta.eql(parent, key.extendedPublicKey().?));
    const paths = tv.get(der, &.{"paths"}).array.items;
    try testing.expect(paths.len >= 5);
    var max_depth: usize = 0;
    for (paths) |p| {
        const pth = try path(alloc, tv.get(p, &.{"path"}));
        defer alloc.free(pth);
        max_depth = @max(max_depth, pth.len);
        const got = try hd.deriveShift(&parent, pth);
        try testing.expectEqualSlices(u8, &pt.hex32(tv.str(p, &.{"additive_shift"})), &got.shift);
        try testing.expectEqualSlices(u8, &pt.hex33(tv.str(p, &.{"child_public_key"})), &got.child.public_key);
        try testing.expectEqualSlices(u8, &pt.hex32(tv.str(p, &.{"child_chain_code"})), &got.child.chain_code);
        const via_key = try key.deriveChildPublicKey(pth);
        try testing.expect(std.meta.eql(got.child, via_key));
        var cur = parent;
        for (tv.get(p, &.{"steps"}).array.items) |st| {
            const s = try hd.derivePublicShift(&cur, @intCast(pt.idx(st, "index")));
            try testing.expectEqualSlices(u8, &pt.hex32(tv.str(st, &.{"shift"})), &s.shift);
            try testing.expectEqualSlices(u8, &pt.hex33(tv.str(st, &.{"child_public_key"})), &s.child.public_key);
            try testing.expectEqualSlices(u8, &pt.hex32(tv.str(st, &.{"child_chain_code"})), &s.child.chain_code);
            cur = s.child;
        }
    }
    try testing.expect(max_depth >= 2);
    try testing.expectError(error.InvalidDerivationPath, key.deriveChildPublicKey(&.{hd.hardened}));
    key.chain_code = null;
    try testing.expectError(error.HdDisabled, key.deriveChildPublicKey(&.{1}));
}

fn signingPath(alloc: std.mem.Allocator, d: *const Data, label: []const u8) ![]u32 {
    return path(alloc, tv.get(d.root(), &.{ label, "derivation", "path" }));
}

test "cggmp24 hd presign: both signers' views of the crate's presigning with derivation path [7]" {
    const alloc = testing.allocator;
    var d = try Data.load(alloc);
    defer d.deinit();
    const pth = try signingPath(alloc, &d, "presign");
    defer alloc.free(pth);
    try testing.expectEqual(@as(usize, 1), pth.len);
    const tr = tv.get(d.root(), &.{"presign"});
    try pt.signingViewIn(d.root(), d.p3.root(), tr, 0, .{ .derivation_path = pth });
    try pt.signingViewIn(d.root(), d.p3.root(), tr, 1, .{ .derivation_path = pth });
}

test "cggmp24 hd sign: both signers' views of the crate's full signing with derivation path [1, 999, 2^31-1]" {
    const alloc = testing.allocator;
    var d = try Data.load(alloc);
    defer d.deinit();
    const pth = try signingPath(alloc, &d, "sign");
    defer alloc.free(pth);
    try testing.expectEqual(@as(usize, 3), pth.len);
    const tr = tv.get(d.root(), &.{"sign"});
    try pt.signingViewIn(d.root(), d.p3.root(), tr, 0, .{ .derivation_path = pth });
    try pt.signingViewIn(d.root(), d.p3.root(), tr, 1, .{ .derivation_path = pth });
}

test "cggmp24 hd signing: a signer on another path (or none) blames signer 0's ψ̂; bad paths and keys without chain code are refused" {
    const alloc = testing.allocator;
    var d = try Data.load(alloc);
    defer d.deinit();
    const tr = tv.get(d.root(), &.{"presign"});
    const sid = tv.str(tr, &.{"sid"});
    var signers: [2]u16 = undefined;
    for (tv.get(tr, &.{"signers"}).array.items, &signers) |s, *o| o.* = @intCast(s.integer);
    var key: protocol.CoreKeyShare = undefined;
    try pt.keyShare(alloc, d.root(), signers[1], &key);
    defer key.deinit();
    var aux: protocol.AuxInfo = undefined;
    try pt.auxInfo(alloc, d.p3.root(), signers[1], &aux);
    defer aux.deinit();
    const r2 = try alloc.alloc(signing.Round2, 2);
    defer alloc.free(r2);
    for (tv.get(tr, &.{"round2"}).array.items) |m| {
        if (pt.idx(m, "to") == 1) pt.round2Msg(m, &r2[0]);
    }
    const r2_p: [2]*const signing.Round2 = .{ &r2[0], &r2[1] };
    const my1b = try alloc.alloc(signing.Round1b, 2);
    defer alloc.free(my1b);
    var my1b_p: [2]*signing.Round1b = .{ &my1b[0], &my1b[1] };
    var prng = std.Random.DefaultPrng.init(11);

    const Case = struct { path: ?[]const u32, ok: bool };
    const cases = [_]Case{
        .{ .path = &.{7}, .ok = true },
        .{ .path = &.{8}, .ok = false },
        .{ .path = &.{ 7, 0 }, .ok = false },
        .{ .path = null, .ok = false },
    };
    for (cases) |c| {
        var signer: signing.Signer = undefined;
        var my1a: signing.Round1a = undefined;
        try signing.Signer.initWith(alloc, 1, &signers, &key, &aux, sid, null, .{ .derivation_path = c.path }, prng.random(), &signer, &my1a, &my1b_p);
        defer signer.deinit();
        signer.r1a[0] = pt.round1a(tv.get(tr, &.{"round1a"}).array.items[0]);
        signer.r1a[1] = pt.round1a(tv.get(tr, &.{"round1a"}).array.items[1]);
        signer.stage = .round2; // the transcript's round 1 put in place by hand
        if (c.ok) {
            try signer.verifyRound2(&r2_p);
        } else {
            try testing.expectError(error.InvalidPsi, signer.verifyRound2(&r2_p));
            try testing.expectEqual(protocol.bit(0), signer.blame);
        }
    }

    // refusals before anything is allocated or sampled; `out` stays invalid (no leak under
    // the testing allocator, nothing to deinit)
    var signer: signing.Signer = undefined;
    var my1a: signing.Round1a = undefined;
    try testing.expectError(error.InvalidDerivationPath, signing.Signer.initWith(alloc, 1, &signers, &key, &aux, sid, null, .{ .derivation_path = &.{ 1, hd.hardened } }, prng.random(), &signer, &my1a, &my1b_p));
    key.chain_code = null;
    try testing.expectError(error.HdDisabled, signing.Signer.initWith(alloc, 1, &signers, &key, &aux, sid, null, .{ .derivation_path = &.{} }, prng.random(), &signer, &my1a, &my1b_p));
    // without a path a key without chain code signs as before
    try signing.Signer.initWith(alloc, 1, &signers, &key, &aux, sid, null, .{}, prng.random(), &signer, &my1a, &my1b_p);
    signer.deinit();
}

test "cggmp24 hd signing: signer 0 carries the shift in x_0 and X_0, the others only in X_0" {
    const alloc = testing.allocator;
    var d = try Data.load(alloc);
    defer d.deinit();
    const tr = tv.get(d.root(), &.{"presign"});
    const sid = tv.str(tr, &.{"sid"});
    var signers: [2]u16 = undefined;
    for (tv.get(tr, &.{"signers"}).array.items, &signers) |s, *o| o.* = @intCast(s.integer);
    const pth = [_]u32{7};
    const want_shift = pt.hex32(tv.str(tr, &.{ "derivation", "additive_shift" }));
    const shift_g = common.mulPublic(protocol.Secp256k1.basePoint, &want_shift);
    var prng = std.Random.DefaultPrng.init(12);
    for (0..2) |me| {
        var key: protocol.CoreKeyShare = undefined;
        try pt.keyShare(alloc, d.root(), signers[me], &key);
        defer key.deinit();
        var aux: protocol.AuxInfo = undefined;
        try pt.auxInfo(alloc, d.p3.root(), signers[me], &aux);
        defer aux.deinit();
        const my1b = try alloc.alloc(signing.Round1b, 2);
        defer alloc.free(my1b);
        var my1b_p: [2]*signing.Round1b = .{ &my1b[0], &my1b[1] };
        var plain: signing.Signer = undefined;
        var a1: signing.Round1a = undefined;
        try signing.Signer.init(alloc, @intCast(me), &signers, &key, &aux, sid, null, prng.random(), &plain, &a1, &my1b_p);
        defer plain.deinit();
        var derived: signing.Signer = undefined;
        try signing.Signer.initWith(alloc, @intCast(me), &signers, &key, &aux, sid, null, .{ .derivation_path = &pth }, prng.random(), &derived, &a1, &my1b_p);
        defer derived.deinit();
        // X_0 + δ·G, X_1 unchanged
        const x0 = (try protocol.point(&plain.big_x[0])).add(shift_g);
        try testing.expectEqualSlices(u8, &common.toSec1(x0), &derived.big_x[0]);
        try testing.expectEqualSlices(u8, &plain.big_x[1], &derived.big_x[1]);
        const xi = (try protocol.scalar(&plain.x_i)).add(if (me == 0) try protocol.scalar(&want_shift) else protocol.Fq.zero);
        try testing.expectEqualSlices(u8, &xi.toBytes(.big), &derived.x_i);
        try testing.expectEqualSlices(u8, &pt.hex33(tv.str(tr, &.{ "derivation", "child_public_key" })), &derived.pk);
    }
}
