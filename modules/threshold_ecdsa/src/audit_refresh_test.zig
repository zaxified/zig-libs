// SPDX-License-Identifier: MIT

//! Negative tests for `refresh`, `reshare`, `reshare_feldman` and `presig_store`
//! (mutation audit 2026-12-08): malformed peer messages, wrong lengths and stages, tampered
//! records, public tables that the crate's `validate` refuses. Same rules as
//! `audit_protocol_test.zig`: every test names its mutant ids, expected values come from
//! the specification (polynomial arithmetic done here, the documented record layout) or
//! from corrupting ONE field of an honest input, never from what the code under test
//! returns under a mutant.
//!
//! Ids without a test (see the verdict table): 380 / 397 (the null store after the wipe
//! poisons the payload), 377 (the dealer's coefficients are wiped by `Dealer.deal` before
//! any abort can happen and again by `Dealer.deinit`: shadowed), 396 /
//! 585 (a wipe of a stack buffer; `burn.stack` wipes the frame after the call), 433 / 591 /
//! 592 / 594 (a wipe immediately before `Allocator.free`, which poisons the buffer itself:
//! unobservable in a safe build), 408 / 411 / 412 / 597 / 563 / 580 (subsumed by a
//! neighbouring check), 426 (`holds`: the key follows from the table), 443 / 450 / 451
//! (unreachable after `Params.validate` and the per-dealer checks).

const std = @import("std");
const common = @import("common.zig");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const signing = @import("signing.zig");
const ps = @import("presig_store.zig");
const feldman = @import("reshare_feldman.zig");
const er = @import("refresh.zig");
const ers = @import("reshare.zig");
const sr = @import("share_refresh.zig");
const Shapes = @import("shapes_test.zig").Shapes;
const pt = @import("protocol_test.zig");
const Int = @import("num.zig").Int;
const Primes = aux_info.Primes;
const AuxInfo = protocol.AuxInfo;
const Fq = protocol.Fq;
const Allocator = std.mem.Allocator;
const CoreKeyShare = protocol.CoreKeyShare;
const Sha256 = std.crypto.hash.sha2.Sha256;
const testing = std.testing;

// ── helpers ──────────────────────────────────────────────────────────────────────────

fn fq(x: u64) Fq {
    return protocol.scalarFromU64(x);
}

fn sc(x: Fq) [32]u8 {
    return x.toBytes(.big);
}

/// `x·G` as compressed SEC1 (33 zero bytes for `x = 0`).
fn ptOf(x: Fq) [33]u8 {
    const b = sc(x);
    return common.toSec1(protocol.gTimes(&b));
}

// ── presig_store ─────────────────────────────────────────────────────────────────────

const signers = [_]u16{ 2, 0 };
const path = [_]u32{ 3, 0x7fff_fffe };

/// A synthetic two-signer presignature, built from the relation the store checks
/// (`k̃_i·Γ = Δ̃_i`, `χ̃_i·Γ = S̃_i`): Γ = 7·G, signer i holds k̃ = k_i and χ̃ = c_i, the
/// public data holds `(7·k_i)·G` and `(7·c_i)·G`. No Paillier work.
const Pfix = struct {
    const ks = [2]u64{ 11, 17 };
    const cs = [2]u64{ 13, 19 };
    gamma: [33]u8,
    comm: [2]signing.PresignatureCommitment,
    pk: [33]u8,

    fn init() Pfix {
        var f: Pfix = undefined;
        f.gamma = ptOf(fq(7));
        for (0..2) |i| f.comm[i] = .{ .tilde_delta = ptOf(fq(7 * ks[i])), .tilde_s = ptOf(fq(7 * cs[i])) };
        f.pk = ptOf(fq(5));
        return f;
    }

    fn public(f: *Pfix) signing.PresignaturePublicData {
        return .{ .allocator = testing.allocator, .gamma = f.gamma, .commitments = &f.comm };
    }

    fn presig(f: *const Pfix, i: usize) signing.Presignature {
        return .{ .gamma = f.gamma, .tilde_k = sc(fq(ks[i])), .tilde_chi = sc(fq(cs[i])) };
    }

    fn binding(f: *const Pfix, i: u16) ps.Binding {
        return .{ .shared_public_key = f.pk, .i = i, .signers = &signers, .derivation_path = &path, .key_epoch = @splat(0x42) };
    }
};

// byte offsets of the record (t = 2, depth 2): tag, version, pk, epoch, i, t, 2 signers,
// depth, 2 path elements, Γ, k̃, χ̃
const off_pk = 2;
const off_i = 67;
const off_t = 69;
const off_signer0 = 71;
const off_path0 = 76;
const off_gamma = 84;
const off_k = 117;
const off_chi = 149;
const rec_len = 181;

fn honestRecord(f: *Pfix, i: u16, buf: *[ps.max_record_len]u8) ![]u8 {
    var p = f.presig(i);
    const b = f.binding(i);
    const rec = try ps.dangerousToBytes(&p, &b, buf);
    try testing.expectEqual(@as(usize, rec_len), rec.len);
    return rec;
}

fn expectDecodeError(want: anyerror, rec: []const u8, public: *const signing.PresignaturePublicData, b: *const ps.Binding) !void {
    var out: signing.Presignature = undefined;
    if (ps.dangerousFromBytes(rec, public, b, &out)) |_| return error.TestUnexpectedResult else |e| try testing.expectEqual(want, e);
}

test "audit_refresh presig_store record: malformed header fields are InvalidEncoding (ids 565 566 567 568 569 572)" {
    var f = Pfix.init();
    var pub_data = f.public();
    const b = f.binding(0);
    var buf: [ps.max_record_len]u8 = undefined;
    const rec = try honestRecord(&f, 0, &buf);
    // the honest record restores (the fixture itself is sound)
    var ok: signing.Presignature = undefined;
    try ps.dangerousFromBytes(rec, &pub_data, &b, &ok);
    try testing.expect(!ok.used);

    var bad: [ps.max_record_len]u8 = undefined;
    // 565: t = 1 (a record of one signer, path depth 1 so that the total length is plausible)
    {
        var n: usize = 0;
        @memcpy(bad[n..][0..off_t], rec[0..off_t]);
        n += off_t;
        std.mem.writeInt(u16, bad[n..][0..2], 1, .big);
        n += 2;
        @memcpy(bad[n..][0..2], rec[off_signer0..][0..2]);
        n += 2;
        bad[n] = 1;
        n += 1;
        @memcpy(bad[n..][0..4], rec[off_path0..][0..4]);
        n += 4;
        @memcpy(bad[n..][0..97], rec[off_gamma..][0..97]);
        n += 97;
        try expectDecodeError(error.InvalidEncoding, bad[0..n], &pub_data, &b);
    }
    // 566: t = 65 (more signers than parties), length consistent with 65 signers, no path
    {
        var n: usize = 0;
        @memcpy(bad[n..][0..off_t], rec[0..off_t]);
        n += off_t;
        std.mem.writeInt(u16, bad[n..][0..2], 65, .big);
        n += 2;
        @memset(bad[n..][0..130], 0);
        n += 130;
        bad[n] = 0;
        n += 1;
        @memcpy(bad[n..][0..97], rec[off_gamma..][0..97]);
        n += 97;
        try expectDecodeError(error.InvalidEncoding, bad[0..n], &pub_data, &b);
    }
    // 567: the position equals the signer count
    @memcpy(bad[0..rec_len], rec);
    std.mem.writeInt(u16, bad[off_i..][0..2], 2, .big);
    try expectDecodeError(error.InvalidEncoding, bad[0..rec_len], &pub_data, &b);
    // 568: t = 64 announced over the shortest accepted length (fixed part + 4), every
    // byte after the header zero: the signers would read past the end if the length were
    // not checked first
    {
        @memset(bad[0..173], 0);
        bad[0] = rec[0];
        bad[1] = rec[1];
        std.mem.writeInt(u16, bad[off_t..][0..2], 64, .big);
        try expectDecodeError(error.InvalidEncoding, bad[0..173], &pub_data, &b);
    }
    // 569: a signer index of 64 (the first index past the largest party)
    @memcpy(bad[0..rec_len], rec);
    std.mem.writeInt(u16, bad[off_signer0..][0..2], 64, .big);
    try expectDecodeError(error.InvalidEncoding, bad[0..rec_len], &pub_data, &b);
    // 572: a hardened path index
    @memcpy(bad[0..rec_len], rec);
    std.mem.writeInt(u32, bad[off_path0..][0..4], 0x8000_0000, .big);
    try expectDecodeError(error.InvalidEncoding, bad[0..rec_len], &pub_data, &b);
}

test "audit_refresh presig_store record: identity points and non-canonical scalars are InvalidEncoding (ids 573 574 575 576)" {
    var f = Pfix.init();
    var pub_data = f.public();
    const b = f.binding(0);
    var buf: [ps.max_record_len]u8 = undefined;
    const rec = try honestRecord(&f, 0, &buf);
    var bad: [rec_len]u8 = undefined;
    // 573: Γ = identity (33 zero bytes)
    @memcpy(&bad, rec);
    @memset(bad[off_gamma..][0..33], 0);
    try expectDecodeError(error.InvalidEncoding, &bad, &pub_data, &b);
    // 574: the shared public key = identity
    @memcpy(&bad, rec);
    @memset(bad[off_pk..][0..33], 0);
    try expectDecodeError(error.InvalidEncoding, &bad, &pub_data, &b);
    // 575 / 576: k̃ / χ̃ = 2^256 − 1 (≥ the group order)
    @memcpy(&bad, rec);
    @memset(bad[off_k..][0..32], 0xff);
    try expectDecodeError(error.InvalidEncoding, &bad, &pub_data, &b);
    @memcpy(&bad, rec);
    @memset(bad[off_chi..][0..32], 0xff);
    try expectDecodeError(error.InvalidEncoding, &bad, &pub_data, &b);
}

test "audit_refresh presig_store record: public data of another size or another Γ is PublicDataMismatch (ids 579 581)" {
    var f = Pfix.init();
    var pub_data = f.public();
    const b = f.binding(0);
    var buf: [ps.max_record_len]u8 = undefined;
    const rec = try honestRecord(&f, 0, &buf);
    // 579: three commitments for a two-signer record (the first two are the honest ones)
    var three: [3]signing.PresignatureCommitment = undefined;
    three[0..2].* = f.comm;
    three[2] = f.comm[0];
    var big = pub_data;
    big.commitments = &three;
    try expectDecodeError(error.PublicDataMismatch, rec, &big, &b);
    // 581: the same commitments, a different (valid) Γ in the public data
    var other = pub_data;
    other.gamma = ptOf(fq(9));
    try expectDecodeError(error.PublicDataMismatch, rec, &other, &b);
    // and the honest data restores
    var out: signing.Presignature = undefined;
    try ps.dangerousFromBytes(rec, &pub_data, &b, &out);
}

test "audit_refresh presig_store Binding.valid: one signer, signer index 64, path depth 256 (ids 547 596 599)" {
    var f = Pfix.init();
    var b = f.binding(0);
    try testing.expect(b.valid());
    // 596: a single signer
    b.signers = &.{0};
    try testing.expect(!b.valid());
    // 599: signer index 64 (the parties are 0..63)
    b = f.binding(0);
    b.signers = &.{ 0, 64 };
    try testing.expect(!b.valid());
    b.signers = &.{ 0, 63 };
    try testing.expect(b.valid());
    // 547: 256 derivation steps (BIP-32's depth is one byte), 255 is the limit
    b = f.binding(0);
    const deep: [256]u32 = @splat(1);
    b.derivation_path = &deep;
    try testing.expect(!b.valid());
    b.derivation_path = deep[0..255];
    try testing.expect(b.valid());
}

test "audit_refresh presig_store keyEpoch: the layout with a chain code (id 554)" {
    var table: [2][33]u8 = .{ ptOf(fq(21)), ptOf(fq(22)) };
    const cc: [32]u8 = @splat(0x5a);
    var share: CoreKeyShare = .{ .allocator = testing.allocator, .i = 0, .t = 2, .shared_public_key = ptOf(fq(20)), .public_shares = &table, .x = @splat(0), .chain_code = cc };
    // the documented preimage: label, t (u16), n (u64), key, public shares, chain code
    // flagged by a 1 byte (a 0 byte and nothing when there is none)
    var h = Sha256.init(.{});
    h.update("zig-libs cggmp24 key epoch v1");
    h.update(&.{ 0, 2 });
    h.update(&.{ 0, 0, 0, 0, 0, 0, 0, 2 });
    h.update(&share.shared_public_key);
    for (&table) |*x| h.update(x);
    h.update(&.{1});
    h.update(&cc);
    try testing.expectEqualSlices(u8, &h.finalResult(), &ps.keyEpoch(&share));
    share.chain_code = null;
    var h2 = Sha256.init(.{});
    h2.update("zig-libs cggmp24 key epoch v1");
    h2.update(&.{ 0, 2 });
    h2.update(&.{ 0, 0, 0, 0, 0, 0, 0, 2 });
    h2.update(&share.shared_public_key);
    for (&table) |*x| h2.update(x);
    h2.update(&.{0});
    try testing.expectEqualSlices(u8, &h2.finalResult(), &ps.keyEpoch(&share));
}

test "audit_refresh presig_store pool.put: an invalid binding / a non-canonical scalar is refused before the public-data check (ids 587 588 589)" {
    var f = Pfix.init();
    var pub_data = f.public();
    var mem = ps.MemoryPresignatureStore.init(testing.allocator);
    defer mem.deinit();
    const pool: ps.PresignaturePool = .{ .store = mem.store() };
    // 587: a position past the signer count
    var p = f.presig(0);
    var b = f.binding(0);
    b.i = 2;
    try testing.expectError(error.InvalidBinding, pool.put(&p, &pub_data, &b));
    try testing.expect(p.used); // wiped on every return
    // 588 / 589: k̃ / χ̃ not canonical
    b = f.binding(0);
    p = f.presig(0);
    @memset(&p.tilde_k, 0xff);
    try testing.expectError(error.InvalidPresignature, pool.put(&p, &pub_data, &b));
    p = f.presig(0);
    @memset(&p.tilde_chi, 0xff);
    try testing.expectError(error.InvalidPresignature, pool.put(&p, &pub_data, &b));
    try testing.expectEqual(@as(usize, 0), mem.count());
    // the honest presignature goes in
    p = f.presig(0);
    _ = try pool.put(&p, &pub_data, &b);
    try testing.expectEqual(@as(usize, 1), mem.count());
}

// ── reshare_feldman ──────────────────────────────────────────────────────────────────

const cc_a: [32]u8 = @splat(0xa1);
const cc_b: [32]u8 = @splat(0xb2);

/// An old committee of `n` (t = 2) from the line f(z) = a0 + a1·z, share m = f(m + 1):
/// every value is computed here, not by the code under test.
const Old = struct {
    n: usize,
    x: [4]Fq = undefined,
    table: [4][33]u8 = undefined,
    pk: [33]u8,
    a0: Fq,

    fn make(a0: Fq, a1: Fq, n: usize) Old {
        var o: Old = .{ .n = n, .pk = ptOf(a0), .a0 = a0 };
        for (0..n) |m| {
            o.x[m] = a0.add(a1.mul(fq(m + 1)));
            o.table[m] = ptOf(o.x[m]);
        }
        return o;
    }

    fn share(o: *const Old, i: u16, t: u16, cc: ?[32]u8) CoreKeyShare {
        return .{ .allocator = testing.allocator, .i = i, .t = t, .shared_public_key = o.pk, .public_shares = @constCast(o.table[0..o.n]), .x = sc(o.x[i]), .chain_code = cc };
    }

    fn params(o: *const Old, dealers: []const u16, cc: ?[32]u8) feldman.Params {
        return .{ .old_t = 2, .old_public_shares = o.table[0..o.n], .shared_public_key = o.pk, .chain_code = cc, .dealers = dealers, .new_t = 2, .new_n = 3 };
    }
};

fn baseOld() Old {
    return Old.make(fq(1000), fq(77), 3);
}

test "audit_refresh feldman Params.validate: a table past the party limit, t = 1, an identity share, an identity key (ids 409 410 420 421)" {
    const o = baseOld();
    const dealers = [_]u16{ 0, 1 };
    try o.params(&dealers, null).validate();
    // 409: 65 public shares
    {
        const many: [65][33]u8 = @splat(o.pk);
        var p = o.params(&dealers, null);
        p.old_public_shares = &many;
        try testing.expectError(error.InvalidInput, p.validate());
    }
    // 410: a threshold of 1 over a constant table (every share = the key): consistent
    // with t = 1, refused all the same because t < 2
    {
        const flat: [3][33]u8 = @splat(o.pk);
        var p = o.params(&.{0}, null);
        p.old_t = 1;
        p.old_public_shares = &flat;
        try testing.expectError(error.InvalidInput, p.validate());
    }
    // 420: f(3) = 0 (a1 = −a0/3): a genuine table whose last share is the identity
    {
        const a1 = fq(1000).mul(fq(3).invert()).neg();
        const z = Old.make(fq(1000), a1, 3);
        try testing.expect(std.mem.allEqual(u8, &z.table[2], 0));
        try testing.expect(!std.mem.allEqual(u8, &z.table[0], 0) and !std.mem.allEqual(u8, &z.table[1], 0));
        try testing.expectError(error.InvalidInput, z.params(&dealers, null).validate());
    }
    // 421: a0 = 0: the key is the identity, every share a genuine non-identity point
    {
        const z = Old.make(Fq.zero, fq(77), 3);
        try testing.expect(std.mem.allEqual(u8, &z.pk, 0));
        try testing.expectError(error.InvalidInput, z.params(&dealers, null).validate());
    }
}

test "audit_refresh feldman Dealer.init: a share that is not the params' old key is InvalidKeyShare (ids 424 425 427 429)" {
    const o = baseOld();
    const dealers = [_]u16{ 0, 1 };
    var prng = std.Random.DefaultPrng.init(0xfe1d);
    var d: feldman.Dealer = undefined;
    const params = o.params(&dealers, cc_a);
    // the honest share is accepted
    {
        const s = o.share(0, 2, cc_a);
        try feldman.Dealer.init(testing.allocator, &s, &params, audit_sid, prng.random(), &d);
        d.deinit();
    }
    // 424: the same table and key, but t = 3 (a degree-1 table also satisfies t = 3)
    {
        const s = o.share(0, 3, cc_a);
        try s.validate();
        try testing.expectError(error.InvalidKeyShare, feldman.Dealer.init(testing.allocator, &s, &params, audit_sid, prng.random(), &d));
    }
    // 425: a four-party table of the same line
    {
        const o4 = Old.make(fq(1000), fq(77), 4);
        const s = o4.share(0, 2, cc_a);
        try s.validate();
        try testing.expectError(error.InvalidKeyShare, feldman.Dealer.init(testing.allocator, &s, &params, audit_sid, prng.random(), &d));
    }
    // 427: same key and t, another line through it (another table)
    {
        const o2 = Old.make(fq(1000), fq(78), 3);
        const s = o2.share(0, 2, cc_a);
        try s.validate();
        try testing.expectEqualSlices(u8, &o.pk, &s.shared_public_key);
        try testing.expectError(error.InvalidKeyShare, feldman.Dealer.init(testing.allocator, &s, &params, audit_sid, prng.random(), &d));
    }
    // 429: another chain code
    {
        const s = o.share(0, 2, cc_b);
        try testing.expectError(error.InvalidKeyShare, feldman.Dealer.init(testing.allocator, &s, &params, audit_sid, prng.random(), &d));
    }
}

const audit_sid = "audit-feldman";

/// The dealings of the old parties `dealers` with `g_d(z) = x_d + c_d·z`.
const Deal = struct {
    /// `feldman.sessionId` (pinned by its own test) of the params they are dealt for.
    session: [32]u8,
    c: [4]Fq,
    b: [4][2][33]u8 = undefined,
    dealings: [4]feldman.Dealing = undefined,

    fn make(o: *const Old, p: *const feldman.Params, c: [4]Fq) Deal {
        var d: Deal = .{ .session = feldman.sessionId(audit_sid, p), .c = c };
        for (0..o.n) |i| {
            d.b[i] = .{ ptOf(o.x[i]), ptOf(c[i]) };
        }
        return d;
    }

    fn view(d: *Deal, n: usize) []const feldman.Dealing {
        for (0..n) |i| d.dealings[i] = .{ .session = d.session, .commitments = &d.b[i] };
        return d.dealings[0..n];
    }

    /// `s_dj = g_d(j + 1)`
    fn dealt(d: *const Deal, o: *const Old, i: usize, j: usize) feldman.DealtShare {
        return .{ .session = d.session, .s = sc(o.x[i].add(d.c[i].mul(fq(j + 1)))) };
    }
};

test "audit_refresh feldman newPublicShares: slice lengths and an identity new share (ids 437 438 439)" {
    const o = baseOld();
    const dealers = [_]u16{ 1, 2 };
    const p = o.params(&dealers, null);
    var deal = Deal.make(&o, &p, .{ fq(5), fq(6), fq(7), fq(0) });
    const full = deal.view(3);
    var blame: protocol.Blame = 0;
    var out: [4][33]u8 = undefined;
    // the honest call: F'(z) = Σ λ_d·g_d(z) with the Lagrange coefficients of the points 2, 3
    try feldman.newPublicShares(&p, audit_sid, full, &blame, out[0..3]);
    {
        const xs = [_]Fq{ fq(2), fq(3) };
        const l0 = protocol.lagrangeAtZero(0, &xs).?;
        const l1 = protocol.lagrangeAtZero(1, &xs).?;
        for (0..3) |j| {
            const z = fq(j + 1);
            const want = l0.mul(o.x[1].add(deal.c[1].mul(z))).add(l1.mul(o.x[2].add(deal.c[2].mul(z))));
            try testing.expectEqualSlices(u8, &ptOf(want), &out[j]);
        }
    }
    // 437: one dealing too few (dealer 2's slot is missing)
    try testing.expectError(error.InvalidInput, feldman.newPublicShares(&p, audit_sid, full[0..2], &blame, out[0..3]));
    // 438: an output slice one too long
    try testing.expectError(error.InvalidInput, feldman.newPublicShares(&p, audit_sid, full, &blame, out[0..4]));
    try testing.expectError(error.InvalidInput, feldman.newPublicShares(&p, audit_sid, full, &blame, out[0..2]));

    // 439: dealers {0, 1}, c_1 = 0 and c_0 = −a0 / (2·λ_0): F'(z) = a0·(1 − z/2), so the
    // new public share of party index 1 (z = 2) is the identity
    {
        const ds = [_]u16{ 0, 1 };
        const xs = [_]Fq{ fq(1), fq(2) };
        const l0 = protocol.lagrangeAtZero(0, &xs).?;
        const c0 = o.a0.mul(fq(2).invert()).mul(l0.invert()).neg();
        const pz = o.params(&ds, null);
        var z = Deal.make(&o, &pz, .{ c0, Fq.zero, Fq.zero, Fq.zero });
        try testing.expectError(error.ZeroShare, feldman.newPublicShares(&pz, audit_sid, z.view(3), &blame, out[0..3]));
    }
}

test "audit_refresh feldman Receiver.finish: wrong lengths leave the receiver ready (ids 446 447)" {
    const o = baseOld();
    const dealers = [_]u16{ 1, 2 };
    const p = o.params(&dealers, null);
    var deal = Deal.make(&o, &p, .{ fq(5), fq(6), fq(7), fq(0) });
    const full = deal.view(3);
    var rx: feldman.Receiver = undefined;
    try feldman.Receiver.init(testing.allocator, &p, audit_sid, 2, &rx);
    defer rx.deinit();
    var shares: [3]feldman.DealtShare = undefined;
    for (0..3) |i| shares[i] = deal.dealt(&o, i, 2);
    var out: CoreKeyShare = undefined;
    // 446: one dealing too few: a caller error, not an abort
    try testing.expectError(error.InvalidInput, rx.finish(full[0..2], &shares, &out));
    try testing.expectEqual(feldman.ReceiverStage.ready, rx.stage);
    // 447: one dealt share too few (dealer 2's is missing)
    try testing.expectError(error.InvalidInput, rx.finish(full, shares[0..2], &out));
    try testing.expectEqual(feldman.ReceiverStage.ready, rx.stage);
    // and the honest call still works: x'_2 = F'(3) = Σ λ_d·s_d2
    try rx.finish(full, &shares, &out);
    defer out.deinit();
    const xs = [_]Fq{ fq(2), fq(3) };
    const want = protocol.lagrangeAtZero(0, &xs).?.mul(o.x[1].add(deal.c[1].mul(fq(3)))).add(protocol.lagrangeAtZero(1, &xs).?.mul(o.x[2].add(deal.c[2].mul(fq(3)))));
    try testing.expectEqualSlices(u8, &sc(want), &out.x);
    try testing.expectEqual(@as(u16, 2), out.i);
}

// ── refresh / reshare fixtures ───────────────────────────────────────────────────────

/// Primes `first .. first + out.len` of the committed shapes data (six safe-prime sets).
fn loadPrimes(out: []Primes, first: usize) !void {
    var d = try Shapes.committed(testing.allocator);
    defer d.deinit();
    for (out, first..) |*p, k| p.* = pt.primes(d.root(), k);
}

fn rng(tag: u64, k: u64) std.Random.DefaultPrng {
    return std.Random.DefaultPrng.init(0xa0d1_7100_0000 + tag * 64 + k);
}

/// Old aux info of a committee that used `old` as its primes: `p`, `q` of party 0 and every
/// party's `N`, `N̂` (what `refresh` and `reshare` read; `s`, `t` are not used).
fn oldAux(old: []const Primes, who: usize, n_buf: []Int, ped_buf: []protocol.PedersenParams) AuxInfo {
    for (old, 0..) |p, k| {
        n_buf[k] = p.p.mul(&p.q);
        ped_buf[k] = .{ .hat_n = p.hat_p.mul(&p.hat_q), .s = Int.fromU64(1), .t = Int.fromU64(1) };
    }
    return .{ .allocator = testing.allocator, .p = old[who].p, .q = old[who].q, .n = n_buf[0..old.len], .pedersen = ped_buf[0..old.len] };
}

// ── refresh: pure helpers ────────────────────────────────────────────────────────────

test "audit_refresh refresh.keyDigest binds the chain code (id 345)" {
    const o = Old.make(fq(1000), fq(77), 2);
    const a = er.keyDigest(&o.share(0, 2, cc_a));
    const b = er.keyDigest(&o.share(0, 2, cc_b));
    const none = er.keyDigest(&o.share(0, 2, null));
    try testing.expect(!std.mem.eql(u8, &a, &b));
    try testing.expect(!std.mem.eql(u8, &a, &none));
    try testing.expect(!std.mem.eql(u8, &b, &none));
    // deterministic, and the same key data gives the same digest at every party
    try testing.expectEqualSlices(u8, &a, &er.keyDigest(&o.share(1, 2, cc_a)));
}

test "audit_refresh refresh.ownReuse: an old N, an old N̂, an old prime (ids 346 347 348)" {
    var pr: [3]Primes = undefined;
    try loadPrimes(&pr, 0);
    const old_n = [_]Int{pr[0].p.mul(&pr[0].q)};
    const old_hat = [_]Int{pr[0].hat_p.mul(&pr[0].hat_q)};
    // all fresh: no reuse
    try testing.expect(!er.ownReuse(&pr[2], &old_n, &pr[0].p, &pr[0].q));
    // 346: N is an old modulus, N̂ is not
    const n_only: Primes = .{ .p = pr[0].p, .q = pr[0].q, .hat_p = pr[2].hat_p, .hat_q = pr[2].hat_q };
    try testing.expect(er.ownReuse(&n_only, &old_n, null, null));
    // 347: N̂ is an old modulus, N is not
    const hat_only: Primes = .{ .p = pr[2].p, .q = pr[2].q, .hat_p = pr[0].hat_p, .hat_q = pr[0].hat_q };
    try testing.expect(er.ownReuse(&hat_only, &old_hat, null, null));
    // 348: one new prime is the party's old Paillier prime p, no modulus is old
    var one_prime = pr[2];
    one_prime.hat_q = pr[0].p;
    try testing.expect(er.ownReuse(&one_prime, &.{}, &pr[0].p, null));
    try testing.expect(!er.ownReuse(&one_prime, &.{}, null, null));
}

test "audit_refresh refresh.Party.init: aux info of another committee size, either table (ids 353 354)" {
    var pr: [4]Primes = undefined;
    try loadPrimes(&pr, 0);
    const o = Old.make(fq(1000), fq(77), 2);
    const share = o.share(0, 2, cc_a);
    var n_buf: [3]Int = undefined;
    var ped_buf: [3]protocol.PedersenParams = undefined;
    const aux3 = oldAux(pr[0..3], 0, &n_buf, &ped_buf);
    var prng = rng(1, 0);
    var p: er.Party = undefined;
    // the table of N has the right size, the ring-Pedersen table does not
    var a = aux3;
    a.n = aux3.n[0..2];
    try testing.expectError(error.InvalidInput, er.Party.init(testing.allocator, &share, &a, &pr[3], "sid", prng.random(), &p));
    // and the other way round
    a = aux3;
    a.pedersen = aux3.pedersen[0..2];
    try testing.expectError(error.InvalidInput, er.Party.init(testing.allocator, &share, &a, &pr[3], "sid", prng.random(), &p));
}

test "audit_refresh refresh.peerReuse: own slot skipped, only an opening decommitment is blamed, N̂ counts (ids 350 351 352)" {
    const alloc = testing.allocator;
    var pr: [3]Primes = undefined;
    try loadPrimes(&pr, 0);
    // party 0 runs aux info on the OLD primes of the committee (bypassing refresh's own
    // check); party 1 keeps a fresh N but reuses the old N̂
    const a1_primes: Primes = .{ .p = pr[2].p, .q = pr[2].q, .hat_p = pr[0].hat_p, .hat_q = pr[0].hat_q };
    var prng = rng(2, 0);
    var a0: aux_info.Party = undefined;
    try aux_info.Party.init(alloc, 0, 2, "audit-peer-reuse", &pr[0], prng.random(), &a0);
    defer a0.deinit();
    var a1: aux_info.Party = undefined;
    try aux_info.Party.init(alloc, 1, 2, "audit-peer-reuse", &a1_primes, prng.random(), &a1);
    defer a1.deinit();
    const r1 = [2]aux_info.Round1{ a0.round1(), a1.round1() };
    const e = [2]aux_info.Echo{ try a0.echo(&r1), try a1.echo(&r1) };
    const d0 = try a0.round2(&e);
    const d1 = try a1.round2(&e);
    // the committee's old moduli: N and N̂ of party 0
    const old = [_]Int{ pr[0].p.mul(&pr[0].q), pr[0].hat_p.mul(&pr[0].hat_q) };

    // 352: party 1's N is fresh, its N̂ is old, and the decommitment opens: blamed
    try testing.expectEqual(protocol.bit(1), er.peerReuse(&a0, &.{ d0, d1 }, &old));
    // 350: the own slot (party 0, old N and N̂, opens its own commitment) is never blamed;
    // 351: a decommitment that does not open is not blamed either, however old its N
    const bent = try alloc.create(aux_info.Round2);
    defer alloc.destroy(bent);
    bent.* = d1.*;
    bent.n = old[0];
    try testing.expect(!std.mem.eql(u8, &aux_info.hashCommitment(a0.sid, 1, bent), &a0.commitments[1].commitment));
    try testing.expectEqual(@as(protocol.Blame, 0), er.peerReuse(&a0, &.{ d0, bent }, &old));
}

// ── refresh: the rounds ──────────────────────────────────────────────────────────────

test "audit_refresh refresh.Party: stages and slice lengths are refused without moving a part (ids 358 361 363 364 365 366 369 370 371)" {
    const alloc = testing.allocator;
    var pr: [4]Primes = undefined;
    try loadPrimes(&pr, 0);
    const o = Old.make(fq(1000), fq(77), 2);
    const shares = [2]CoreKeyShare{ o.share(0, 2, cc_a), o.share(1, 2, cc_a) };
    var n_buf: [2]Int = undefined;
    var ped_buf: [2]protocol.PedersenParams = undefined;
    const aux0 = oldAux(pr[0..2], 0, &n_buf, &ped_buf);
    var n_buf1: [2]Int = undefined;
    var ped_buf1: [2]protocol.PedersenParams = undefined;
    const aux1 = oldAux(pr[0..2], 1, &n_buf1, &ped_buf1);
    var prngs = [2]std.Random.DefaultPrng{ rng(3, 0), rng(3, 1) };
    var p: [2]er.Party = undefined;
    try er.Party.init(alloc, &shares[0], &aux0, &pr[2], "audit-refresh-rounds", prngs[0].random(), &p[0]);
    defer p[0].deinit();
    try er.Party.init(alloc, &shares[1], &aux1, &pr[3], "audit-refresh-rounds", prngs[1].random(), &p[1]);
    defer p[1].deinit();
    const r1 = [2]er.Round1{ p[0].round1(), p[1].round1() };
    var ec: [2]er.Echo = undefined;
    ec[0] = try p[0].echo(&r1);
    // 358: a second echo
    try testing.expectError(error.WrongStage, p[0].echo(&r1));
    try testing.expectEqual(er.Stage.echoed, p[0].stage);
    try testing.expect(p[0].failed_part == null);
    ec[1] = try p[1].echo(&r1);
    // 361: one echo too few
    try testing.expectError(error.InvalidInput, p[0].round2(ec[0..1]));
    try testing.expectEqual(er.Stage.echoed, p[0].stage);
    try testing.expect(p[0].failed_part == null);
    var r2: [2]er.Round2 = undefined;
    r2[0] = try p[0].round2(&ec);
    r2[1] = try p[1].round2(&ec);

    var proofs: [1][32]u8 = undefined;
    var unis: [2]sr.Round3Unicast = undefined;
    const aux3 = try alloc.alloc(aux_info.Round3, 2);
    defer alloc.free(aux3);
    const ptrs = [2]*aux_info.Round3{ &aux3[0], &aux3[1] };
    const random = prngs[0].random();
    // 363 / 364 / 365 / 366: one decommitment, one unicast slot, one aux slot, no proof slot
    try testing.expectError(error.InvalidInput, p[0].round3(r2[0..1], random, &proofs, &unis, &ptrs));
    try testing.expectError(error.InvalidInput, p[0].round3(&r2, random, &proofs, unis[0..1], &ptrs));
    try testing.expectError(error.InvalidInput, p[0].round3(&r2, random, &proofs, &unis, ptrs[0..1]));
    try testing.expectError(error.InvalidInput, p[0].round3(&r2, random, proofs[0..0], &unis, &ptrs));
    // none of them moved a part: the party is where it was and nobody is blamed
    try testing.expectEqual(er.Stage.decommitted, p[0].stage);
    try testing.expect(p[0].failed_part == null);
    try testing.expectEqual(@as(protocol.Blame, 0), p[0].blame);
    try p[0].round3(&r2, random, &proofs, &unis, &ptrs);
    try testing.expectEqual(er.Stage.sent, p[0].stage);

    // 369 / 370 / 371: one broadcast, one unicast, one aux message too few
    const bc = [2]sr.Round3Broadcast{ .{ .sch_proofs = &proofs }, .{ .sch_proofs = &proofs } };
    const un = [2]sr.Round3Unicast{ .{ .c = @splat(0) }, .{ .c = @splat(0) } };
    const rx = [2]*const aux_info.Round3{ &aux3[0], &aux3[1] };
    var out_s: CoreKeyShare = undefined;
    var out_a: AuxInfo = undefined;
    try testing.expectError(error.InvalidInput, p[0].finish(bc[0..1], &un, &rx, random, &out_s, &out_a));
    try testing.expectError(error.InvalidInput, p[0].finish(&bc, un[0..1], &rx, random, &out_s, &out_a));
    try testing.expectError(error.InvalidInput, p[0].finish(&bc, &un, rx[0..1], random, &out_s, &out_a));
    try testing.expectEqual(er.Stage.sent, p[0].stage);
    try testing.expect(p[0].failed_part == null);
}

// ── reshare ──────────────────────────────────────────────────────────────────────────

const dealers01 = [_]u16{ 0, 1 };

/// Old (2, 3) → new (2, 2), dealers {0, 1}.
fn reshareParams(o: *const Old) ers.Params {
    var p = o.params(&dealers01, cc_a);
    p.new_n = 2;
    return .{ .feldman = p };
}

fn contains(hay: []const u8, needle: []const u8) bool {
    return std.mem.find(u8, hay, needle) != null;
}

test "audit_refresh reshare.Party.init: a seat past the new committee is InvalidInput before the reused-modulus check (id 375)" {
    var pr: [1]Primes = undefined;
    try loadPrimes(&pr, 0);
    const o = Old.make(fq(1000), fq(77), 3);
    var params = reshareParams(&o);
    const old_n = [_]Int{pr[0].p.mul(&pr[0].q)};
    params.old_moduli = .{ .n = &old_n, .pedersen = &.{} };
    var prng = rng(5, 0);
    var x: ers.Party = undefined;
    // the control: a valid seat with old primes IS a reused modulus
    try testing.expectError(error.ReusedModulus, ers.Party.init(testing.allocator, &params, "sid", null, .{ .index = 1, .primes = &pr[0] }, prng.random(), &x));
    // a seat past the new committee, with the same old primes: the index is refused first
    try testing.expectError(error.InvalidInput, ers.Party.init(testing.allocator, &params, "sid", null, .{ .index = 2, .primes = &pr[0] }, prng.random(), &x));
}

test "audit_refresh reshare.Party rounds: stages and lengths are refused without moving the party; an abort leaves no copy of the own dealt share (ids 381 382 384 385 386 387 388 389 390)" {
    const alloc = testing.allocator;
    var pr: [3]Primes = undefined;
    try loadPrimes(&pr, 0);
    const o = Old.make(fq(1000), fq(77), 3);
    const params = reshareParams(&o);
    const share0 = o.share(0, 2, cc_a);
    var prng = rng(5, 1);
    const random = prng.random();
    var x: ers.Party = undefined;
    try ers.Party.init(alloc, &params, "audit-reshare-rounds", &share0, .{ .index = 0, .primes = &pr[2] }, random, &x);
    defer x.deinit();
    try testing.expectEqual(ers.Stage.init, x.stage);

    // a peer that never speaks: the messages below stand in for party 1's
    var fake: aux_info.Round1 = undefined;
    random.bytes(&fake.commitment);
    var out: [2]feldman.DealtShare = undefined;
    const aux3 = try alloc.alloc(aux_info.Round3, 2);
    defer alloc.free(aux3);
    const ptrs = [2]*aux_info.Round3{ &aux3[0], &aux3[1] };

    // 384 / 386 / 388: echo, round2 and round3 before round 1
    const any_r1 = [2]aux_info.Round1{ fake, fake };
    const any_e = [2]aux_info.Echo{ .{ .hash = @splat(0) }, .{ .hash = @splat(0) } };
    try testing.expectError(error.WrongStage, x.echo(&any_r1));
    try testing.expectError(error.WrongStage, x.round2(&any_e));
    const no_d: [2]*const aux_info.Round2 = .{ undefined, undefined };
    try testing.expectError(error.WrongStage, x.round3(&no_d, random, &ptrs));
    try testing.expectEqual(ers.Stage.init, x.stage);
    try testing.expect(x.failed_part == null);

    // 382: a dealer's share buffer one slot short
    try testing.expectError(error.InvalidInput, x.round1(out[0..1]));
    try testing.expectEqual(ers.Stage.init, x.stage);
    const m = try x.round1(&out);
    try testing.expectEqual(ers.Stage.round1, x.stage);
    // 381: round 1 twice
    try testing.expectError(error.WrongStage, x.round1(&out));
    try testing.expectEqual(ers.Stage.round1, x.stage);

    const r1 = [2]aux_info.Round1{ m.aux.?, fake };
    // 385: one commitment too few
    try testing.expectError(error.InvalidInput, x.echo(r1[0..1]));
    try testing.expectEqual(ers.Stage.round1, x.stage);
    try testing.expect(x.failed_part == null);
    const e = try x.echo(&r1);
    // 388: round 3 straight after the echo
    try testing.expectError(error.WrongStage, x.round3(&no_d, random, &ptrs));
    try testing.expectEqual(ers.Stage.echoed, x.stage);
    // 387: one echo too few
    try testing.expectError(error.InvalidInput, x.round2(&.{e}));
    try testing.expectEqual(ers.Stage.echoed, x.stage);
    try testing.expect(x.failed_part == null);
    const d = try x.round2(&.{ e, e });
    try testing.expectEqual(ers.Stage.decommitted, x.stage);

    // 389 / 390: one decommitment, one output slot too few
    const ds = [2]*const aux_info.Round2{ d, d };
    try testing.expectError(error.InvalidInput, x.round3(ds[0..1], random, &ptrs));
    try testing.expectError(error.InvalidInput, x.round3(&ds, random, ptrs[0..1]));
    try testing.expectEqual(ers.Stage.decommitted, x.stage);
    try testing.expect(x.failed_part == null);
    try testing.expectEqual(@as(protocol.Blame, 0), x.blame_new);

    // (380 is not killed by this: assigning null poisons the payload in a safe build, so
    // the wipe before it is unobservable; the check guards the property all the same)
    // the silent peer's slot holds this party's own decommitment, which does not open
    // the peer's commitment: the aux part aborts the party, and the dealt share it kept for
    // its own seat is wiped (the secret appears nowhere in the party any more)
    const own = out[0].s;
    try testing.expect(contains(std.mem.asBytes(&x), &own)); // the control: it was there
    if (x.round3(&ds, random, &ptrs)) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expectEqual(ers.Stage.failed, x.stage);
    try testing.expectEqual(ers.Part.aux_info, x.failed_part.?);
    try testing.expectEqual(protocol.bit(1), x.blame_new);
    try testing.expect(!contains(std.mem.asBytes(&x), &own));
}

test "audit_refresh reshare.Party finish and confirm: lengths, wipes of the aux primes and of the own share, own confirmation slot (ids 393 394 395 398 399 401 402)" {
    const alloc = testing.allocator;
    var pr: [4]Primes = undefined;
    try loadPrimes(&pr, 0);
    const o = Old.make(fq(1000), fq(77), 3);
    const params = reshareParams(&o);
    const shares = [2]CoreKeyShare{ o.share(0, 2, cc_a), o.share(1, 2, cc_a) };
    var prngs = [2]std.Random.DefaultPrng{ rng(6, 0), rng(6, 1) };
    var x: [2]ers.Party = undefined;
    try ers.Party.init(alloc, &params, "audit-reshare-finish", &shares[0], .{ .index = 0, .primes = &pr[2] }, prngs[0].random(), &x[0]);
    defer x[0].deinit();
    try ers.Party.init(alloc, &params, "audit-reshare-finish", &shares[1], .{ .index = 1, .primes = &pr[3] }, prngs[1].random(), &x[1]);
    defer x[1].deinit();
    // dealt[from][to]
    var dealt: [2][2]feldman.DealtShare = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&dealt));
    const m = [2]ers.Round1{ try x[0].round1(&dealt[0]), try x[1].round1(&dealt[1]) };
    const dealings = [3]feldman.Dealing{ m[0].dealing.?, m[1].dealing.?, .{ .session = @splat(0), .commitments = &.{} } };
    const r1 = [2]aux_info.Round1{ m[0].aux.?, m[1].aux.? };
    const ec = [2]aux_info.Echo{ try x[0].echo(&r1), try x[1].echo(&r1) };
    const d = [2]*const aux_info.Round2{ try x[0].round2(&ec), try x[1].round2(&ec) };
    const aux3 = try alloc.alloc(aux_info.Round3, 4);
    defer alloc.free(aux3);
    for (0..2) |i| {
        const ptrs = [2]*aux_info.Round3{ &aux3[i * 2], &aux3[i * 2 + 1] };
        try x[i].round3(&d, prngs[i].random(), &ptrs);
    }
    var mine: [2][3]feldman.DealtShare = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&mine));
    var recv: [2][2]*const aux_info.Round3 = undefined;
    for (0..2) |j| {
        mine[j] = .{ dealt[0][j], dealt[1][j], .{ .session = @splat(0), .s = @splat(0) } };
        recv[j] = .{ &aux3[j], &aux3[2 + j] };
    }

    // 393 / 394 / 395: one dealing, one dealt share (the committee had three parties),
    // one aux message too few
    try testing.expectError(error.InvalidInput, x[0].finish(dealings[0..2], &mine[0], &recv[0], prngs[0].random()));
    try testing.expectError(error.InvalidInput, x[0].finish(&dealings, mine[0][0..2], &recv[0], prngs[0].random()));
    try testing.expectError(error.InvalidInput, x[0].finish(&dealings, &mine[0], recv[0][0..1], prngs[0].random()));
    try testing.expectEqual(ers.Stage.proved, x[0].stage);
    try testing.expect(x[0].failed_part == null);
    try testing.expect(x[0].new_share == null);

    // the party's own dealt share is in the party until it finishes
    const own = dealt[0][0].s;
    try testing.expect(contains(std.mem.asBytes(&x[0]), &own));
    const c0 = (try x[0].finish(&dealings, &mine[0], &recv[0], prngs[0].random())).?;
    const c1 = (try x[1].finish(&dealings, &mine[1], &recv[1], prngs[1].random())).?;
    try testing.expectEqualSlices(u8, &c0.digest, &c1.digest);
    // (397: see 380 above) 398 / 399: the aux part's primes are wiped as well
    try testing.expect(!contains(std.mem.asBytes(&x[0]), &own));
    try testing.expect(x[0].aux.?.p.isZero());
    try testing.expect(x[0].aux.?.q.isZero());
    try testing.expect(x[1].aux.?.p.isZero());
    try testing.expect(x[1].aux.?.q.isZero());

    // 401: one confirmation too few
    var c = [2]?ers.Confirmation{ c0, c1 };
    try testing.expectError(error.InvalidInput, x[0].confirm(c[0..1]));
    try testing.expectEqual(ers.Stage.finished, x[0].stage);
    // 402: the own slot is ignored, whatever it holds (nothing / another digest)
    c = .{ null, c1 };
    try x[0].confirm(&c);
    try testing.expectEqual(ers.Stage.done, x[0].stage);
    c = .{ c0, .{ .digest = @splat(0), .r = @splat(0), .z = @splat(0) } };
    try x[1].confirm(&c);
    try testing.expectEqual(ers.Stage.done, x[1].stage);
    // the outputs are the new committee's: same key, each its own index
    for (&x, 0..) |*p, j| {
        var s: CoreKeyShare = undefined;
        var a: AuxInfo = undefined;
        try p.takeKeyShare(&s, &a);
        defer s.deinit();
        defer a.deinit();
        try s.validate();
        try testing.expectEqual(@as(u16, @intCast(j)), s.i);
        try testing.expectEqualSlices(u8, &o.pk, &s.shared_public_key);
    }
}
