// SPDX-License-Identifier: MIT

//! Fuzz harnesses for the bytes the composed drivers take from their peers:
//! `refresh.Party` (`tecdsa-refresh-party`, this file's first half) and `reshare.Party`
//! (`tecdsa-reshare-party`, second half). Both are a DELTA over one honest (2,3) run, the
//! same shape as `share_refresh_fuzz_test.zig` (read its header for the oracle rules: the
//! blame is exactly the set of senders whose message differs from the honest one, ignored
//! bytes give the honest result, an abort is terminal and wipes, a wrong-length slice is
//! `InvalidInput` and a wrong-order call `WrongStage`, both leaving the stage).
//!
//! COST. The aux part runs on 3072-bit moduli: in ReleaseSafe one party's `init` takes
//! about 0.8 s, `round3` about 5 s and `finish` about 2.3 s. So the world is built in two
//! tiers, once per process, and a run clones the party it needs (deep copy; the pristine
//! snapshots are never advanced):
//!   - tier 0 (always, about 2.5 s per world): every party after `init`, and the honest
//!     round-1/echo/round-2 messages. It serves every refusal up to and including the
//!     decommitment check, which runs before any Paillier work: damage to any peer message
//!     of those rounds, a forged peer (its aux decommitment altered AND its commitment
//!     recomputed, echoed consistently, so only the later checks can catch it: reused
//!     modulus, ring-Pedersen parameters) and the whole life of an old-only resharing
//!     process (it has no aux info);
//!   - tier 1 (`heavy_enabled`, the driver only, about 25 s per world): the honest round 3
//!     and the party snapshots after it, so `finish` / `confirm` runs start from there, and
//!     the honest outputs. A run whose honest continuation needs it, but which finds
//!     `heavy_enabled` false, stops there and counts `skipped_heavy`.
//! The seed tests of the ordinary test run use tier 0 only. Labels that need tier 1 are
//! named in `heavy_labels`; they are reached by the driver (`TECDSA_FUZZ=<n>`), not by the
//! ordinary seeds, and the reach test does not require them.
//!
//! Driver: `TECDSA_FUZZ=<runs>[,<first seed>]`, `TECDSA_FUZZ_ONLY=refresh-party|reshare-party`.

const std = @import("std");
const aux_info = @import("aux_info.zig");
const protocol = @import("protocol.zig");
const spof = @import("spof.zig");
const er = @import("refresh.zig");
const ers = @import("reshare.zig");
const sr = @import("share_refresh.zig");
const feldman = @import("reshare_feldman.zig");
const confirmation = @import("confirmation.zig");
const Shapes = @import("shapes_test.zig").Shapes;
const pt = @import("protocol_test.zig");
const sf = @import("share_refresh_fuzz_test.zig");
const fz = @import("fuzz_test.zig");
const Int = @import("num.zig").Int;
const testing = std.testing;
const Allocator = std.mem.Allocator;
const CoreKeyShare = protocol.CoreKeyShare;
const AuxInfo = protocol.AuxInfo;
const Primes = aux_info.Primes;
const Blame = protocol.Blame;
const need = sf.need;
const expectErr = sf.expectErr;
const hashEql = sf.hashEql;
const otherParty = sf.otherParty;

const n = 3;
const t = 2;
const tm1 = t - 1;
const slots = n + 1;
const peers_of = [n]Blame{ 0b110, 0b101, 0b011 };

/// Worlds live here and are never freed.
const wa = std.heap.page_allocator; // global-alloc-ok: the honest runs are built once per process and outlive every testing.allocator

/// Set by the driver tests (and only while they run): build and use tier 1.
var heavy_enabled = false;

fn flipInt(comptime S: type, src: *S, x: *Int) void {
    const b = src.index(@max(x.bitLen(), 1));
    x.v[b / 64] ^= @as(u64, 1) << @intCast(b % 64);
}

fn leafCount(comptime T: type) usize {
    if (T == Int) return 1;
    return switch (@typeInfo(T)) {
        .@"struct" => |s| blk: {
            comptime var c: usize = 0;
            inline for (s.field_types) |ft| c += comptime leafCount(ft);
            break :blk c;
        },
        .array => |a| a.len * leafCount(a.child),
        else => 1,
    };
}

/// Flips one bit of leaf `k` (in field order) of any plain value: an `Int` loses a bit
/// within its length, a byte or bool is changed.
fn damageLeaf(comptime S: type, src: *S, ptr: anytype, k: usize) void {
    const T = @TypeOf(ptr.*);
    if (T == Int) return flipInt(S, src, ptr);
    switch (@typeInfo(T)) {
        .@"struct" => |s| {
            var rest = k;
            inline for (s.field_names, s.field_types) |fname, ft| {
                const c = comptime leafCount(ft);
                if (rest < c) return damageLeaf(S, src, &@field(ptr.*, fname), rest);
                rest -= c;
            }
        },
        .array => |a| damageLeaf(S, src, &ptr.*[k / leafCount(a.child)], k % leafCount(a.child)),
        .bool => ptr.* = !ptr.*,
        else => ptr.* ^= @as(T, @intCast(src.valueRangeAtMost(u8, 1, 255))),
    }
}

fn damageAny(comptime S: type, src: *S, ptr: anytype) void {
    damageLeaf(S, src, ptr, src.index(leafCount(@TypeOf(ptr.*))));
}

// ── the keys of the world ────────────────────────────────────────────────────────────

/// The old (2,3) key with aux info from committed primes 0..2, and fresh primes 3..5.
const KeyWorld = struct {
    shares: [n]CoreKeyShare,
    aux: [n]AuxInfo,
    fresh: [n]Primes,

    fn build(self: *KeyWorld) !void {
        var d = try Shapes.committed(wa);
        defer d.deinit();
        var old_primes: [n]Primes = undefined;
        for (0..n) |k| {
            old_primes[k] = pt.primes(d.root(), k);
            self.fresh[k] = pt.primes(d.root(), n + k);
        }
        defer for (&old_primes) |*p| p.wipe();
        var prng = std.Random.DefaultPrng.init(0x7ec1_0001);
        const dealer: spof.TrustedDealer = .{ .n = n, .t = t, .hd_wallet = true };
        try dealer.generateKeyShares(wa, &old_primes, prng.random(), &self.shares, &self.aux);
    }
};

var key_storage: KeyWorld = undefined;
var key_state: enum { none, ok, failed } = .none;

fn keyWorld() !*const KeyWorld {
    switch (key_state) {
        .ok => return &key_storage,
        .failed => return error.WorldBuildFailed,
        .none => {},
    }
    key_storage.build() catch |e| {
        key_state = .failed;
        return e;
    };
    key_state = .ok;
    return &key_storage;
}

/// Scratch for the aux round-3 output of a call that refuses before it writes.
var scratch3: ?[]aux_info.Round3 = null;

fn scratchOut() ![]aux_info.Round3 {
    if (scratch3 == null) scratch3 = try wa.alloc(aux_info.Round3, slots);
    return scratch3.?;
}

// ── deep copies of parties (a party is consumed by its rounds) ───────────────────────

fn cloneSr(a: Allocator, s: *const sr.Party, sid: []const u8) !sr.Party {
    var c = s.*;
    c.allocator = a;
    c.sid = sid;
    c.public_shares = try a.dupe([33]u8, s.public_shares);
    c.y = try a.dupe([32]u8, s.y);
    c.coefs = try a.dupe([32]u8, s.coefs);
    c.tau = try a.dupe([32]u8, s.tau);
    c.own_s = try a.dupe([33]u8, s.own_s);
    c.own_y = try a.dupe([33]u8, s.own_y);
    c.own_a = try a.dupe([33]u8, s.own_a);
    c.commitments = try a.dupe(sr.Round1, s.commitments);
    c.s_all = try a.dupe([33]u8, s.s_all);
    c.a_all = try a.dupe([33]u8, s.a_all);
    c.y_to_me = try a.dupe([33]u8, s.y_to_me);
    c.own = .{ .rid = s.own.rid, .s_points = c.own_s, .y_points = c.own_y, .sch_commits = c.own_a, .decommit = s.own.decommit };
    return c;
}

fn cloneAux(a: Allocator, s: *const aux_info.Party, sid: []const u8) !aux_info.Party {
    var c = s.*;
    c.allocator = a;
    c.sid = sid;
    c.own = try a.create(aux_info.Round2);
    c.own.* = s.own.*;
    c.commitments = try a.dupe(aux_info.Round1, s.commitments);
    c.n_list = try a.dupe(Int, s.n_list);
    c.pedersen = try a.dupe(protocol.PedersenParams, s.pedersen);
    return c;
}

fn cloneEr(a: Allocator, s: *const er.Party) !er.Party {
    std.debug.assert(s.new_share == null and s.new_aux == null);
    var c = s.*;
    c.allocator = a;
    c.share_sid = try a.dupe(u8, s.share_sid);
    c.aux_sid = try a.dupe(u8, s.aux_sid);
    c.share = try cloneSr(a, &s.share, c.share_sid);
    c.aux = try cloneAux(a, &s.aux, c.aux_sid);
    c.old_moduli = try a.dupe(Int, s.old_moduli);
    c.new_table = try a.dupe([33]u8, s.new_table);
    return c;
}

/// One to three damages of a set of confirmations (or none): a flipped octet of any field, a
/// missing one, another party's, a digest of nothing.
fn damageConfirmations(comptime S: type, src: *S, c: *[n]?confirmation.Confirmation) void {
    if (src.index(2) == 0) return;
    const honest = c.*;
    for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        switch (src.index(6)) {
            0 => if (c[j]) |*x| sf.flipByte(S, src, &x.digest),
            1 => if (c[j]) |*x| sf.flipByte(S, src, &x.r),
            2 => if (c[j]) |*x| sf.flipByte(S, src, &x.z),
            3 => c[j] = null,
            4 => c[j] = honest[otherParty(S, src, j)],
            else => if (c[j]) |*x| {
                x.digest = @splat(0);
            },
        }
    }
}

/// The oracle: every octet of a confirmation is bound, so a slot is right only unchanged.
fn verdictOf(c: *const [n]?confirmation.Confirmation, honest: *const [n]?confirmation.Confirmation, own: ?usize) struct { bent: Blame, missing: Blame } {
    var bent: Blame = 0;
    var missing: Blame = 0;
    for (c, honest, 0..) |x, h, j| if (own == null or own.? != j) {
        if (x) |y| {
            if (!std.meta.eql(y, h.?)) bent |= protocol.bit(j);
        } else missing |= protocol.bit(j);
    };
    return .{ .bent = bent, .missing = missing };
}

// ═════════════════════════════════════════════════════════════════════════════════════
// refresh.Party
// ═════════════════════════════════════════════════════════════════════════════════════

const RLabel = enum {
    honest,
    ignored_damage,
    caller_error,
    wrong_stage,
    echo_refused,
    decommit_refused,
    decommit_late,
    replay_refused,
    reused_refused,
    params_refused,
    prm_refused,
    masked_refused,
    proof_refused,
    mod_refused,
    fac_refused,
    confirm_mismatch,
    confirm_missing,
    terminal,
    skipped_heavy,
};
const RMark = fz.Marker(RLabel);
const r_heavy_labels = [_]RLabel{ .honest, .ignored_damage, .prm_refused, .masked_refused, .proof_refused, .mod_refused, .fac_refused, .confirm_mismatch, .confirm_missing, .skipped_heavy };

const ROut = struct { share: CoreKeyShare, aux: AuxInfo, rid: [32]u8, conf: er.Confirmation };

/// One run of the three parties under one `sid`.
const RWorld = struct {
    kw: *const KeyWorld,
    sid: []const u8,
    seed: u64,
    init: [n]er.Party = undefined,
    r1: [n]er.Round1 = undefined,
    ec: [n]er.Echo = undefined,
    r2: [n]er.Round2 = undefined,
    /// after round 2 (the own decommitment borrows these)
    decom: [n]er.Party = undefined,
    heavy: bool = false,
    sent: [n]er.Party = undefined,
    proofs: [n][tm1][32]u8 = undefined,
    unis: [n][n]sr.Round3Unicast = undefined,
    /// aux3[from * n + to]
    aux3: []aux_info.Round3 = &.{},
    outs: [n]?ROut = @splat(null),

    fn build(self: *RWorld) !void {
        for (0..n) |i| {
            var prng = std.Random.DefaultPrng.init(self.seed + i);
            try er.Party.init(wa, &self.kw.shares[i], &self.kw.aux[i], &self.kw.fresh[i], self.sid, prng.random(), &self.init[i]);
            self.r1[i] = self.init[i].round1();
        }
        for (0..n) |i| {
            self.decom[i] = try cloneEr(wa, &self.init[i]);
            self.ec[i] = try self.decom[i].echo(&self.r1);
        }
        for (0..n) |i| self.r2[i] = try self.decom[i].round2(&self.ec);
        self.unis = @splat(@splat(.{ .c = @splat(0) }));
    }

    /// The honest round 3 of every party, and the snapshots after it.
    fn buildHeavy(self: *RWorld) !void {
        if (self.heavy) return;
        self.aux3 = try wa.alloc(aux_info.Round3, n * n);
        var prng = std.Random.DefaultPrng.init(self.seed ^ 0x5ca1e);
        for (0..n) |i| {
            self.sent[i] = try cloneEr(wa, &self.decom[i]);
            var ptrs: [n]*aux_info.Round3 = undefined;
            for (0..n) |k| ptrs[k] = &self.aux3[i * n + k];
            try self.sent[i].round3(&self.r2, prng.random(), &self.proofs[i], &self.unis[i], &ptrs);
        }
        self.heavy = true;
    }

    fn finishArgs(self: *const RWorld, i: usize, bc: *[n]sr.Round3Broadcast, un: *[n]sr.Round3Unicast, ax: *[n]*const aux_info.Round3) void {
        for (0..n) |j| {
            bc[j] = .{ .sch_proofs = &self.proofs[j] };
            un[j] = self.unis[j][i];
            ax[j] = &self.aux3[j * n + i];
        }
    }

    /// The honest output of party `i` (computed once, from its snapshot after round 3).
    fn honestOut(self: *RWorld, i: usize) !*const ROut {
        if (self.outs[i] == null) {
            var c = try cloneEr(wa, &self.sent[i]);
            defer c.deinit();
            var bc: [n]sr.Round3Broadcast = undefined;
            var un: [n]sr.Round3Unicast = undefined;
            var ax: [n]*const aux_info.Round3 = undefined;
            self.finishArgs(i, &bc, &un, &ax);
            var o: ROut = undefined;
            var prng = std.Random.DefaultPrng.init(self.seed ^ (0xc0_4f00 + i));
            o.conf = try c.finish(&bc, &un, &ax, prng.random(), &o.share, &o.aux);
            o.rid = c.rid;
            try o.share.validate();
            try o.aux.validate();
            self.outs[i] = o;
        }
        return &self.outs[i].?;
    }
};

var rw_a: RWorld = undefined;
var rw_b: RWorld = undefined;
var rw_state: enum { none, ok, failed } = .none;

/// World A (the run under test) and world B (the same key under another session id: the
/// source of replayed messages), tier 0. Tier 1 of A on demand.
fn rworld(heavy: bool) !*RWorld {
    if (rw_state == .failed) return error.WorldBuildFailed;
    if (rw_state == .none) {
        errdefer rw_state = .failed;
        const kw = try keyWorld();
        rw_a = .{ .kw = kw, .sid = "zig-libs tecdsa fuzz refresh-party session A", .seed = 0x7ec2_0000 };
        rw_b = .{ .kw = kw, .sid = "zig-libs tecdsa fuzz refresh-party session B", .seed = 0x7ec2_1000 };
        try rw_a.build();
        try rw_b.build();
        rw_state = .ok;
    }
    if (heavy) rw_a.buildHeavy() catch |e| {
        rw_state = .failed;
        return e;
    };
    return &rw_a;
}

fn r1Eql(a: er.Round1, b: er.Round1) struct { share: bool, aux: bool } {
    return .{ .share = hashEql(a.share.commitment, b.share.commitment), .aux = hashEql(a.aux.commitment, b.aux.commitment) };
}

const RProbe = struct {
    w: *RWorld,
    i: usize,

    fn wrongCall(self: RProbe, p: *er.Party, which: usize) !void {
        const w = self.w;
        const stage = p.stage;
        const blame = p.blame;
        const part = p.failed_part;
        var proofs: [tm1][32]u8 = @splat(@splat(0xab));
        var uni: [n]sr.Round3Unicast = @splat(.{ .c = @splat(0xab) });
        var os = sf.sentinel();
        var oa: AuxInfo = sentinelAux();
        var prng = std.Random.DefaultPrng.init(1);
        const sc = try scratchOut();
        var ptrs: [n]*aux_info.Round3 = .{ &sc[0], &sc[1], &sc[2] };
        switch (which) {
            0 => try expectErr(p.echo(&w.r1), error.WrongStage, "echo out of order"),
            1 => try expectErr(p.round2(&w.ec), error.WrongStage, "round2 out of order"),
            2 => try expectErr(p.round3(&w.r2, prng.random(), &proofs, &uni, &ptrs), error.WrongStage, "round3 out of order"),
            4 => {
                const cf: [n]?er.Confirmation = @splat(null);
                try expectErr(p.confirm(&cf), error.WrongStage, "confirm out of order");
            },
            else => {
                var bc: [n]sr.Round3Broadcast = undefined;
                var un: [n]sr.Round3Unicast = undefined;
                var ax: [n]*const aux_info.Round3 = undefined;
                for (0..n) |j| {
                    bc[j] = .{ .sch_proofs = &proofs };
                    un[j] = uni[j];
                    ax[j] = &sc[0];
                }
                try expectErr(p.finish(&bc, &un, &ax, prng.random(), &os, &oa), error.WrongStage, "finish out of order");
            },
        }
        try need(p.stage == stage and p.blame == blame and p.failed_part == part, "a wrong-stage call moved the party");
        try need(proofs[0][0] == 0xab and uni[0].c[0] == 0xab, "a wrong-stage call wrote its output");
        try need(sf.sentinelUntouched(&os) and auxUntouched(&oa), "a wrong-stage finish wrote its output");
    }

    fn wrongCalls(self: RProbe, p: *er.Party) !void {
        const right: ?usize = switch (p.stage) {
            .round1 => 0,
            .echoed => 1,
            .decommitted => 2,
            .sent => 3,
            .finished => 4,
            .done, .failed => null,
        };
        for (0..5) |k| if (right == null or right.? != k) try self.wrongCall(p, k);
    }

    fn terminal(self: RProbe, p: *er.Party, part: er.Part, blame: Blame, what: []const u8) !void {
        try need(p.stage == .failed and p.failed_part != null and p.failed_part.? == part, what);
        try need(p.blame == blame, what);
        try need(p.share.stage == .failed and sf.Probe.secretsWiped(&p.share), "the share part is not wiped after an abort");
        try need(p.aux.p.isZero() and p.aux.q.isZero(), "aux primes not wiped after an abort");
        try need(p.new_share == null and p.new_aux == null, "an abort left outputs held");
        try self.wrongCalls(p);
        try need(p.blame == blame and p.stage == .failed, "blame moved after an abort");
        RMark.mark(.terminal);
    }
};

fn sentinelAux() AuxInfo {
    return .{ .allocator = testing.allocator, .p = Int.fromU64(0xbeef), .q = Int.fromU64(0xcafe), .n = &.{}, .pedersen = &.{} };
}

fn auxUntouched(o: *const AuxInfo) bool {
    return o.p.eql(&Int.fromU64(0xbeef)) and o.q.eql(&Int.fromU64(0xcafe)) and o.n.len == 0 and o.pedersen.len == 0;
}

/// A mutable composed decommitment: the share part by value, the aux part by pointer
/// (a private heap copy once damaged).
const Slot2 = struct {
    sh: sf.Dec,
    aux: *const aux_info.Round2,
};

const ForgeKind = enum { old_n, old_hat_n, n_even, hat_n_even, hat_n_bit, s_bit, t_bit, prm_commit, prm_z };

fn auxSame(a: *const aux_info.Round2, b: *const aux_info.Round2) bool {
    return a == b or std.meta.eql(a.*, b.*);
}

pub fn harnessRefresh(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const heavy = heavy_enabled;
    const w = try rworld(heavy);
    const wb = &rw_b;
    const kw = w.kw;
    const i: usize = src.index(n);
    const pr: RProbe = .{ .w = w, .i = i };
    // the plan
    const forge_plan = src.index(6) == 0;
    const forge_kind: ForgeKind = @fromBackingInt(@intCast(src.index(@typeInfo(ForgeKind).@"enum".field_names.len)));
    const forge_peer = (i + 1 + src.index(n - 1)) % n;
    const dmg_r1 = !forge_plan and src.index(3) == 0;
    const dmg_echo = !forge_plan and src.index(3) == 0;
    const dmg_dec = !forge_plan and src.index(2) == 0;
    const dmg_fin = src.index(2) == 0;
    const forge_r1 = !forge_plan and src.index(2) == 0; // a damaged commitment forged into every echo
    const len_at = src.index(7);
    const misuse = src.index(3) == 0;
    const real_round3 = src.index(16) == 0;
    var replay = false;

    var p = try cloneEr(gpa, &w.init[i]);
    defer p.deinit();
    try need(std.meta.eql(p.round1().share, w.r1[i].share) and std.meta.eql(p.round1().aux, w.r1[i].aux), "the clone's round 1 differs from the honest one");

    // ── round 1 → echo ────────────────────────────────────────────────────────────
    var r1_in: [slots]er.Round1 = undefined;
    @memcpy(r1_in[0..n], &w.r1);
    r1_in[n] = .{ .share = .{ .commitment = @splat(0xee) }, .aux = .{ .commitment = @splat(0xee) } };
    var forged: ?*aux_info.Round2 = null;
    defer if (forged) |f| gpa.destroy(f);
    if (forge_plan) {
        // the forged peer: its aux decommitment altered, its commitment recomputed
        const f = try gpa.create(aux_info.Round2);
        forged = f;
        f.* = w.r2[forge_peer].aux.*;
        switch (forge_kind) {
            .old_n => f.n = kw.aux[src.index(n)].n[src.index(n)],
            .old_hat_n => f.hat_n = kw.aux[src.index(n)].pedersen[src.index(n)].hat_n,
            .n_even => f.n.v[0] ^= 1,
            .hat_n_even => f.hat_n.v[0] ^= 1,
            .hat_n_bit => flipInt(S, src, &f.hat_n),
            .s_bit => flipInt(S, src, &f.s),
            .t_bit => flipInt(S, src, &f.t),
            .prm_commit => flipInt(S, src, &f.params_proof.commitment[src.index(f.params_proof.commitment.len)]),
            .prm_z => flipInt(S, src, &f.params_proof.zs[src.index(f.params_proof.zs.len)]),
        }
        r1_in[forge_peer].aux.commitment = aux_info.hashCommitment(p.aux_sid, @intCast(forge_peer), f);
    }
    if (dmg_r1) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        switch (src.index(6)) {
            0 => sf.flipByte(S, src, &r1_in[j].share.commitment),
            1 => sf.flipByte(S, src, &r1_in[j].aux.commitment),
            2 => r1_in[j] = w.r1[otherParty(S, src, j)],
            3 => {
                r1_in[j] = wb.r1[j];
                replay = replay or j != i;
            },
            4 => r1_in[j] = .{ .share = .{ .commitment = @splat(0) }, .aux = .{ .commitment = @splat(0) } },
            else => r1_in[j].aux = w.r1[otherParty(S, src, j)].aux,
        }
    };
    var d1s: Blame = 0;
    var d1a: Blame = 0;
    for (0..n) |j| if (j != i) {
        const eq = r1Eql(r1_in[j], w.r1[j]);
        if (!eq.share) d1s |= protocol.bit(j);
        if (!eq.aux) d1a |= protocol.bit(j);
    };
    if (misuse) {
        try pr.wrongCalls(&p);
        RMark.mark(.wrong_stage);
    }
    if (len_at == 0) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| try expectErr(p.echo(r1_in[0..l]), error.InvalidInput, "echo with a wrong-length slice");
        try need(p.stage == .round1, "InvalidInput moved the stage");
        RMark.mark(.caller_error);
    }
    const e = try p.echo(r1_in[0..n]);
    try need(p.stage == .echoed, "echo did not advance");
    try need(hashEql(e.share.hash, w.ec[i].share.hash) == (d1s == 0), "the share echo hash does not follow the commitments");
    try need(hashEql(e.aux.hash, w.ec[i].aux.hash) == (d1a == 0), "the aux echo hash does not follow the commitments");

    // ── echo → round 2 ────────────────────────────────────────────────────────────
    var ec_in: [slots]er.Echo = undefined;
    const consistent = (forge_plan or forge_r1) and (d1s | d1a) != 0;
    for (0..n) |j| ec_in[j] = if (consistent) e else w.ec[j];
    ec_in[n] = .{ .share = .{ .hash = @splat(0xee) }, .aux = .{ .hash = @splat(0xee) } };
    if (dmg_echo) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        switch (src.index(5)) {
            0 => sf.flipByte(S, src, &ec_in[j].share.hash),
            1 => sf.flipByte(S, src, &ec_in[j].aux.hash),
            2 => ec_in[j] = w.ec[otherParty(S, src, j)],
            3 => {
                ec_in[j] = wb.ec[j];
                replay = replay or j != i;
            },
            else => ec_in[j] = .{ .share = .{ .hash = @splat(0) }, .aux = .{ .hash = @splat(0) } },
        }
    };
    var b2s: Blame = 0;
    var b2a: Blame = 0;
    for (0..n) |j| if (j != i) {
        if (!hashEql(ec_in[j].share.hash, e.share.hash)) b2s |= protocol.bit(j);
        if (!hashEql(ec_in[j].aux.hash, e.aux.hash)) b2a |= protocol.bit(j);
    };
    if (!dmg_echo and !consistent) {
        try need(b2s == (if (d1s != 0) peers_of[i] else 0), "share echo split does not follow the commitments");
        try need(b2a == (if (d1a != 0) peers_of[i] else 0), "aux echo split does not follow the commitments");
    }
    if (consistent and !dmg_echo) try need(b2s == 0 and b2a == 0, "a consistent echo set was refused");
    if (misuse) try pr.wrongCalls(&p);
    if (len_at == 1) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| try expectErr(p.round2(ec_in[0..l]), error.InvalidInput, "round2 with a wrong-length slice");
        try need(p.stage == .echoed, "InvalidInput moved the stage");
        RMark.mark(.caller_error);
    }
    if (b2s != 0 or b2a != 0) {
        try expectErr(p.round2(ec_in[0..n]), error.Round1NotReliable, "a split echo");
        if (b2s != 0) try pr.terminal(&p, .share_refresh, b2s, "round2 share blame") else try pr.terminal(&p, .aux_info, b2a, "round2 aux blame");
        if (replay) RMark.mark(.replay_refused) else RMark.mark(.echo_refused);
        return;
    }
    const own_r2 = try p.round2(ec_in[0..n]);
    try need(sf.Dec.of(own_r2.share).same(&sf.Dec.of(w.r2[i].share)) and auxSame(own_r2.aux, w.r2[i].aux), "the receiver's decommitment differs from the honest one");

    // ── round 2 → round 3 ─────────────────────────────────────────────────────────
    var sl: [slots]Slot2 = undefined;
    var honest_sh: [n]sf.Dec = undefined;
    for (0..n) |j| {
        honest_sh[j] = sf.Dec.of(w.r2[j].share);
        sl[j] = .{ .sh = honest_sh[j], .aux = w.r2[j].aux };
    }
    sl[n] = .{ .sh = sf.Dec.of(w.r2[0].share), .aux = w.r2[0].aux };
    var owned: [slots]?*aux_info.Round2 = @splat(null);
    defer for (owned) |o| if (o) |x| gpa.destroy(x);
    if (forged) |f| sl[forge_peer].aux = f;
    if (dmg_dec) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        const d = &sl[j].sh;
        switch (src.index(11)) {
            0 => sf.flipByte(S, src, &d.rid),
            1 => sf.flipByte(S, src, std.mem.sliceAsBytes(d.s[0..@max(d.sl, 1)])),
            2 => sf.flipByte(S, src, std.mem.sliceAsBytes(d.y[0..@max(d.yl, 1)])),
            3 => sf.flipByte(S, src, std.mem.sliceAsBytes(d.a[0..@max(d.al, 1)])),
            4 => d.sl = if (src.index(2) == 0) 0 else d.s.len, // a list of the wrong length
            5 => d.yl = if (src.index(2) == 0) 0 else @min(d.yl + 1, d.y.len),
            6 => sl[j].sh = honest_sh[otherParty(S, src, j)], // another sender's share part
            7 => {
                sl[j].sh = sf.Dec.of(wb.r2[j].share); // the same sender, another session
                replay = replay or j != i;
            },
            8, 9 => { // the aux part: one flipped leaf of a private copy, or another sender's, or another session's
                const c = owned[j] orelse try gpa.create(aux_info.Round2);
                owned[j] = c;
                c.* = w.r2[j].aux.*;
                switch (src.index(3)) {
                    0 => damageAny(S, src, c),
                    1 => c.* = w.r2[otherParty(S, src, j)].aux.*,
                    else => {
                        c.* = wb.r2[j].aux.*;
                        replay = replay or j != i;
                    },
                }
                sl[j].aux = c;
            },
            else => sl[j] = .{ .sh = honest_sh[otherParty(S, src, j)], .aux = w.r2[otherParty(S, src, j)].aux }, // a whole slot of another sender
        }
    };
    // the oracle: every byte is committed, so a slot is refused iff it differs from the honest one
    var bshare: Blame = 0;
    var baux: Blame = 0;
    for (0..n) |j| if (j != i) {
        if (!sl[j].sh.same(&honest_sh[j]) or !r1Eql(r1_in[j], w.r1[j]).share) bshare |= protocol.bit(j);
        if (!forge_plan and (!auxSame(sl[j].aux, w.r2[j].aux) or !r1Eql(r1_in[j], w.r1[j]).aux)) baux |= protocol.bit(j);
    };
    var views: [slots]er.Round2 = undefined;
    for (&sl, &views) |*s, *v| v.* = .{ .share = s.sh.view(), .aux = s.aux };
    var proofs: [tm1][32]u8 = @splat(@splat(0xab));
    var uni: [slots]sr.Round3Unicast = @splat(.{ .c = @splat(0xab) });
    const sc = try scratchOut();
    var aux_out: [slots]*aux_info.Round3 = .{ &sc[0], &sc[1], &sc[2], &sc[3] };
    var prng = std.Random.DefaultPrng.init(0x7ec3_0000 + i);
    if (misuse) try pr.wrongCalls(&p);
    if (len_at == 2) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| try expectErr(p.round3(views[0..l], prng.random(), &proofs, uni[0..n], aux_out[0..n]), error.InvalidInput, "round3 with wrong-length decommitments");
        try expectErr(p.round3(views[0..n], prng.random(), &proofs, uni[0 .. n - 1], aux_out[0..n]), error.InvalidInput, "round3 with a short unicast buffer");
        try expectErr(p.round3(views[0..n], prng.random(), &proofs, uni[0..n], aux_out[0 .. n - 1]), error.InvalidInput, "round3 with a short aux buffer");
        try expectErr(p.round3(views[0..n], prng.random(), proofs[0..0], uni[0..n], aux_out[0..n]), error.InvalidInput, "round3 with no proof slot");
        try need(p.stage == .decommitted, "InvalidInput moved the stage");
        RMark.mark(.caller_error);
    }
    if (bshare != 0 or baux != 0) {
        try expectErr(p.round3(views[0..n], prng.random(), &proofs, uni[0..n], aux_out[0..n]), error.InvalidDecommitment, "a damaged decommitment");
        const late = (d1s | d1a) != 0;
        if (bshare != 0) try pr.terminal(&p, .share_refresh, bshare, "round3 share blame") else try pr.terminal(&p, .aux_info, baux, "round3 aux blame");
        if (replay) RMark.mark(.replay_refused) else if (late) RMark.mark(.decommit_late) else RMark.mark(.decommit_refused);
        return;
    }
    if (forge_plan) {
        // the forged peer opens its commitment: only the checks after it can refuse it
        const cheap = switch (forge_kind) {
            .old_n, .old_hat_n, .n_even, .hat_n_even => true,
            else => false,
        };
        if (!cheap and !heavy) {
            RMark.mark(.skipped_heavy);
            return;
        }
        const jf = protocol.bit(forge_peer);
        switch (forge_kind) {
            .old_n, .old_hat_n => {
                try expectErr(p.round3(views[0..n], prng.random(), &proofs, uni[0..n], aux_out[0..n]), error.ReusedModulus, "a peer presenting an old modulus");
                try pr.terminal(&p, .reused_modulus, jf, "reused-modulus blame");
                RMark.mark(.reused_refused);
            },
            .n_even, .hat_n_even => {
                try expectErr(p.round3(views[0..n], prng.random(), &proofs, uni[0..n], aux_out[0..n]), error.InvalidRingPedersenParameters, "a peer with an even modulus");
                try pr.terminal(&p, .aux_info, jf, "ring-Pedersen blame");
                RMark.mark(.params_refused);
            },
            else => {
                // a changed s, t, N̂ or Πprm proof under a recomputed commitment: refused by
                // the parameter check or by Πprm, never accepted
                const r = p.round3(views[0..n], prng.random(), &proofs, uni[0..n], aux_out[0..n]);
                if (r) |_| return need(false, "a forged ring-Pedersen parameter set or Πprm proof was accepted") else |err| {
                    try need(err == error.InvalidPrmProof or err == error.InvalidRingPedersenParameters, "a forged parameter set was refused with the wrong error");
                }
                try pr.terminal(&p, .aux_info, jf, "forged-Πprm blame");
                RMark.mark(.prm_refused);
            },
        }
        return;
    }

    // ── round 3 succeeds from here on: the Paillier work (tier 1) ──────────────────
    if (!heavy) {
        RMark.mark(.skipped_heavy);
        return;
    }
    if (real_round3) {
        try p.round3(views[0..n], prng.random(), &proofs, uni[0..n], aux_out[0..n]);
        try need(std.mem.eql(u8, std.mem.sliceAsBytes(&proofs), std.mem.sliceAsBytes(&w.proofs[i])), "round3 proofs differ from the honest run");
        for (0..n) |j| if (j != i) try need(hashEql(uni[j].c, w.unis[i][j].c), "round3 masked share differs from the honest run");
        try need(hashEql(uni[i].c, @splat(0xab)), "round3 wrote the own unicast slot");
    } else {
        p.deinit();
        p = try cloneEr(gpa, &w.sent[i]);
    }
    try need(p.stage == .sent, "round3 did not advance");

    // ── round 3 → finish ──────────────────────────────────────────────────────────
    var bcs: [slots]sf.Bc = undefined;
    var uns: [slots]sr.Round3Unicast = undefined;
    var honest_bc: [n]sf.Bc = undefined;
    var ax_in: [slots]*const aux_info.Round3 = undefined;
    for (0..n) |j| {
        honest_bc[j] = sf.Bc.of(&w.proofs[j]);
        bcs[j] = honest_bc[j];
        uns[j] = w.unis[j][i];
        ax_in[j] = &w.aux3[j * n + i];
    }
    bcs[n] = sf.Bc.of(&w.proofs[0]);
    uns[n] = .{ .c = @splat(0xee) };
    ax_in[n] = &sc[3];
    var ax_owned: [slots]?*aux_info.Round3 = @splat(null);
    defer for (ax_owned) |o| if (o) |x| gpa.destroy(x);
    if (dmg_fin) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        switch (src.index(12)) {
            0 => sf.flipByte(S, src, &uns[j].c),
            1 => sf.flipByte(S, src, std.mem.sliceAsBytes(bcs[j].p[0..@max(bcs[j].l, 1)])),
            2 => bcs[j].l = switch (src.index(3)) {
                0 => 0,
                1 => tm1 + 1,
                else => tm1 + 2,
            },
            3 => uns[j] = w.unis[otherParty(S, src, j)][i],
            4 => {
                var k = src.index(n);
                while (k == j or k == i) k = (k + 1) % n;
                uns[j] = w.unis[j][k];
            },
            5 => uns[j].c = @splat(0xff),
            6 => bcs[j] = honest_bc[otherParty(S, src, j)],
            7, 8, 9 => { // the aux part: a flipped leaf of a copy, another sender's, the one j sent to another recipient
                const c = ax_owned[j] orelse try gpa.create(aux_info.Round3);
                ax_owned[j] = c;
                c.* = w.aux3[j * n + i];
                switch (src.index(3)) {
                    0 => if (src.index(2) == 0) damageAny(S, src, &c.fac_proof) else damageAny(S, src, &c.mod_proof),
                    1 => c.* = w.aux3[otherParty(S, src, j) * n + i],
                    else => {
                        var k = src.index(n);
                        while (k == j or k == i) k = (k + 1) % n;
                        c.* = w.aux3[j * n + k];
                    },
                }
                ax_in[j] = c;
            },
            else => { // a damaged own slot, which must be ignored
                const c = ax_owned[i] orelse try gpa.create(aux_info.Round3);
                ax_owned[i] = c;
                c.* = w.aux3[((i + 1) % n) * n + i];
                damageAny(S, src, c);
                ax_in[i] = c;
                uns[i].c = @splat(0xff);
                bcs[i].l = 0;
            },
        }
    };
    var bu: Blame = 0;
    var bb: Blame = 0;
    var bm: Blame = 0;
    var bf: Blame = 0;
    for (0..n) |j| if (j != i) {
        if (!hashEql(uns[j].c, w.unis[j][i].c)) bu |= protocol.bit(j);
        if (!bcs[j].same(&honest_bc[j])) bb |= protocol.bit(j);
        const h = &w.aux3[j * n + i];
        if (!std.meta.eql(ax_in[j].mod_proof, h.mod_proof)) bm |= protocol.bit(j);
        if (!std.meta.eql(ax_in[j].fac_proof, h.fac_proof)) bf |= protocol.bit(j);
    };
    var bviews: [slots]sr.Round3Broadcast = undefined;
    for (&bcs, &bviews) |*b, *v| v.* = b.view();
    var os = sf.sentinel();
    var oa = sentinelAux();
    if (misuse) try pr.wrongCalls(&p);
    if (len_at == 3) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| {
            try expectErr(p.finish(bviews[0..l], uns[0..n], ax_in[0..n], prng.random(), &os, &oa), error.InvalidInput, "finish with wrong-length broadcasts");
            try expectErr(p.finish(bviews[0..n], uns[0..l], ax_in[0..n], prng.random(), &os, &oa), error.InvalidInput, "finish with wrong-length unicasts");
            try expectErr(p.finish(bviews[0..n], uns[0..n], ax_in[0..l], prng.random(), &os, &oa), error.InvalidInput, "finish with wrong-length aux messages");
        }
        try need(p.stage == .sent and sf.sentinelUntouched(&os) and auxUntouched(&oa), "InvalidInput moved the stage or wrote out");
        RMark.mark(.caller_error);
    }
    if (bu != 0 or bb != 0 or bm != 0 or bf != 0) {
        const f = p.finish(bviews[0..n], uns[0..n], ax_in[0..n], prng.random(), &os, &oa);
        if (bu != 0) {
            try expectErr(f, error.InvalidMaskedShare, "a damaged masked share");
            try pr.terminal(&p, .share_refresh, bu, "finish masked-share blame");
            if (replay) RMark.mark(.replay_refused) else RMark.mark(.masked_refused);
        } else if (bb != 0) {
            try expectErr(f, error.InvalidSchnorrProof, "a damaged Schnorr proof");
            try pr.terminal(&p, .share_refresh, bb, "finish proof blame");
            RMark.mark(.proof_refused);
        } else if (bm != 0) {
            try expectErr(f, error.InvalidModProof, "a damaged Πmod");
            try pr.terminal(&p, .aux_info, bm, "finish Πmod blame");
            RMark.mark(.mod_refused);
        } else {
            try expectErr(f, error.InvalidFacProof, "a damaged Πfac");
            try pr.terminal(&p, .aux_info, bf, "finish Πfac blame");
            RMark.mark(.fac_refused);
        }
        try need(sf.sentinelUntouched(&os) and auxUntouched(&oa), "a refused finish wrote its output");
        return;
    }

    // ── success: exactly the honest result ────────────────────────────────────────
    const cf = try p.finish(bviews[0..n], uns[0..n], ax_in[0..n], prng.random(), &os, &oa);
    defer os.deinit();
    defer oa.deinit();
    const h = try w.honestOut(i);
    try need(hashEql(p.rid, h.rid), "rid differs from the honest run");
    try need(hashEql(os.x, h.share.x) and os.i == h.share.i and os.t == h.share.t, "share differs from the honest run");
    try need(std.mem.eql(u8, &os.shared_public_key, &h.share.shared_public_key), "key moved");
    try need(std.mem.eql(u8, std.mem.sliceAsBytes(os.public_shares), std.mem.sliceAsBytes(h.share.public_shares)), "public table differs from the honest run");
    try need(std.meta.eql(os.chain_code, h.share.chain_code), "chain code moved");
    try need(oa.p.eql(&h.aux.p) and oa.q.eql(&h.aux.q), "aux primes differ from the honest run");
    for (oa.n, h.aux.n) |*x, *y| try need(x.eql(y), "aux moduli differ from the honest run");
    for (oa.pedersen, h.aux.pedersen) |*x, *y| try need(std.meta.eql(x.*, y.*), "ring-Pedersen parameters differ from the honest run");
    try os.validate();
    try oa.validate();
    try need(p.stage == .finished and sf.Probe.secretsWiped(&p.share) and p.aux.p.isZero() and p.aux.q.isZero(), "finish left the party live or unwiped");
    var ptrs = [_]*const CoreKeyShare{ &os, &(try w.honestOut((i + 1) % n)).share };
    var sk: [32]u8 = undefined;
    try spof.reconstructSecretKey(&ptrs, &sk);
    try pr.wrongCalls(&p);

    // ── confirm ───────────────────────────────────────────────────────────────────
    try need(hashEql(cf.digest, h.conf.digest), "the confirmation digest differs from the honest run");
    var honest_conf: [n]?er.Confirmation = undefined;
    for (&honest_conf, 0..) |*c, j| c.* = (try w.honestOut(j)).conf;
    var conf = honest_conf;
    damageConfirmations(S, src, &conf);
    const v = verdictOf(&conf, &honest_conf, i);
    if (v.bent != 0 or v.missing != 0) {
        if (v.bent != 0) {
            try expectErr(p.confirm(&conf), error.ConfirmationMismatch, "a bent confirmation");
            RMark.mark(.confirm_mismatch);
        } else {
            try expectErr(p.confirm(&conf), error.ConfirmationMissing, "a missing confirmation");
            RMark.mark(.confirm_missing);
        }
        try need(p.stage == .finished and p.failed_part == null and p.blame == (if (v.bent != 0) v.bent else v.missing), "a refused confirmation moved the party or misnamed the senders");
        conf = honest_conf;
    }
    try expectErr(p.confirm(conf[0 .. n - 1]), error.InvalidInput, "confirm with a short slice");
    try p.confirm(&conf);
    try need(p.stage == .done and p.blame == 0, "confirm did not finish");
    try pr.wrongCalls(&p);
    if (dmg_r1 or dmg_echo or dmg_dec or dmg_fin) RMark.mark(.ignored_damage) else RMark.mark(.honest);
}

// ═════════════════════════════════════════════════════════════════════════════════════
// the driver and the seed tests
// ═════════════════════════════════════════════════════════════════════════════════════

fn runSeeds(comptime Label: type, comptime Mark: type, comptime harness: anytype, comptime name: []const u8, count: usize, comptime heavy_labels: []const Label) !void {
    heavy_enabled = false;
    Mark.reset();
    for (0..count) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fz.fuzz_driver.Rng = .{ .r = prng.random() };
        harness(fz.fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    inline for (comptime std.enums.values(Label)) |l| {
        const is_heavy = comptime for (heavy_labels) |hl| {
            if (hl == l) break true;
        } else false;
        if (!is_heavy and Mark.count(l) == 0) {
            std.debug.print("reach: " ++ name ++ " label {s} never hit in {d} seeds\n", .{ @tagName(l), count });
            return error.HarnessDoesNotReach;
        }
    }
}

/// Cost in ReleaseSafe (measured): the two tier-0 refresh worlds 5 s, about 1 ms per cheap run.
const r_seeds = 150;

test "fuzz driver: TECDSA_FUZZ (refresh party)" {
    heavy_enabled = true;
    defer heavy_enabled = false;
    // a heavy run is up to ~8 s and the first run builds tier 1 (~25 s): the watchdog limit says so
    try fz.fuzz_driver.run(harnessRefresh, .{ .prefix = "TECDSA_FUZZ", .name = "tecdsa-refresh-party", .scale = 400, .default_limit_ms = 120_000 });
}

test "fuzz harness: refresh party, seeds in every test run, reaches every cheap outcome" {
    try runSeeds(RLabel, RMark, harnessRefresh, "tecdsa-refresh-party", r_seeds, &r_heavy_labels);
}

// ═════════════════════════════════════════════════════════════════════════════════════
// reshare.Party
// ═════════════════════════════════════════════════════════════════════════════════════

const old_n = 3;
const new_n = 3;
const new_t = 2;
const dealer_ids = [_]u16{ 0, 2 };
/// Processes: 0 = old dealer 0 (old-only), 1 = old dealer 2 and new 0 (both), 2 = new 1, 3 = new 2.
const Proc = struct { old: ?u16 = null, new: ?u16 = null };
const procs = [4]Proc{ .{ .old = 0 }, .{ .old = 2, .new = 0 }, .{ .new = 1 }, .{ .new = 2 } };
const proc_of_new = [new_n]usize{ 1, 2, 3 };

fn cloneRs(a: Allocator, s: *const ers.Party) !ers.Party {
    std.debug.assert(s.new_share == null and s.new_aux == null);
    var c = s.*;
    c.allocator = a;
    c.params.old_public_shares = try a.dupe([33]u8, s.params.old_public_shares);
    c.params.dealers = try a.dupe(u16, s.params.dealers);
    c.sid = try a.dupe(u8, s.sid);
    c.aux_sid = try a.dupe(u8, s.aux_sid);
    c.old_moduli = try a.dupe(Int, s.old_moduli);
    c.new_table = try a.dupe([33]u8, s.new_table);
    if (s.dealer) |d| {
        var x = d;
        x.allocator = a;
        x.coefs = try a.dupe([32]u8, d.coefs);
        x.commitments = try a.dupe([33]u8, d.commitments);
        c.dealer = x;
    }
    if (s.receiver) |r| {
        var x = r;
        x.allocator = a;
        x.old_public_shares = try a.dupe([33]u8, r.old_public_shares);
        x.dealers = try a.dupe(u16, r.dealers);
        c.receiver = x;
    }
    if (s.aux) |*x| c.aux = try cloneAux(a, x, c.aux_sid);
    return c;
}

const SLabel = enum {
    honest,
    ignored_damage,
    caller_error,
    wrong_stage,
    echo_refused,
    decommit_refused,
    decommit_late,
    replay_refused,
    reused_refused,
    params_refused,
    prm_refused,
    wrong_session,
    dealing_refused,
    share_refused,
    mod_refused,
    fac_refused,
    confirm_mismatch,
    confirm_missing,
    terminal,
    skipped_heavy,
};
const SMark = fz.Marker(SLabel);
const s_heavy_labels = [_]SLabel{ .honest, .prm_refused, .share_refused, .mod_refused, .fac_refused, .skipped_heavy };

const SOut = struct { share: CoreKeyShare, aux: AuxInfo };

const SWorld = struct {
    kw: *const KeyWorld,
    sid: []const u8,
    seed: u64,
    params: ers.Params = undefined,
    init: [4]ers.Party = undefined,
    r1p: [4]ers.Party = undefined,
    dealings: [old_n]feldman.Dealing = undefined,
    /// shares[old][new]
    shares: [old_n][new_n]feldman.DealtShare = undefined,
    aux_r1: [new_n]aux_info.Round1 = undefined,
    ec: [new_n]aux_info.Echo = undefined,
    r2: [new_n]*const aux_info.Round2 = undefined,
    decom: [4]ers.Party = undefined,
    expected: [32]u8 = undefined,
    /// every new party's confirmation (the shares are the dealt ones combined: no aux work)
    conf: [new_n]?ers.Confirmation = undefined,
    heavy: bool = false,
    proved: [4]ers.Party = undefined,
    aux3: []aux_info.Round3 = &.{},
    outs: [new_n]?SOut = @splat(null),

    fn build(self: *SWorld) !void {
        self.params = .{
            .feldman = .{
                .old_t = t,
                .old_public_shares = self.kw.shares[0].public_shares,
                .shared_public_key = self.kw.shares[0].shared_public_key,
                .chain_code = self.kw.shares[0].chain_code,
                .dealers = &dealer_ids,
                .new_t = new_t,
                .new_n = new_n,
            },
            .old_moduli = er.OldModuli.of(&self.kw.aux[0]),
        };
        self.dealings = @splat(.{ .session = @splat(0), .commitments = &.{} });
        self.shares = @splat(@splat(.{ .session = @splat(0), .s = @splat(0) }));
        for (procs, 0..) |pr, p| {
            var prng = std.Random.DefaultPrng.init(self.seed + p);
            const seat: ?ers.NewSeat = if (pr.new) |j| .{ .index = j, .primes = &self.kw.fresh[j], .old_aux = if (pr.old) |o| &self.kw.aux[o] else null } else null;
            try ers.Party.init(wa, &self.params, self.sid, if (pr.old) |o| &self.kw.shares[o] else null, seat, prng.random(), &self.init[p]);
        }
        for (procs, 0..) |pr, p| {
            self.r1p[p] = try cloneRs(wa, &self.init[p]);
            var out: [new_n]feldman.DealtShare = undefined;
            const m = try self.r1p[p].round1(if (pr.old != null) &out else &.{});
            if (pr.old) |o| {
                self.dealings[o] = m.dealing.?;
                self.shares[o] = out;
            }
            if (pr.new) |j| self.aux_r1[j] = m.aux.?;
        }
        for (0..new_n) |j| {
            self.decom[proc_of_new[j]] = try cloneRs(wa, &self.r1p[proc_of_new[j]]);
            self.ec[j] = try self.decom[proc_of_new[j]].echo(&self.aux_r1);
        }
        for (0..new_n) |j| self.r2[j] = try self.decom[proc_of_new[j]].round2(&self.ec);
        // the old-only dealer's table digest is every honest confirmation
        var c0 = try cloneRs(wa, &self.r1p[0]);
        defer c0.deinit();
        var prng = std.Random.DefaultPrng.init(self.seed ^ 0xc0_4f);
        try need((try c0.finish(&self.dealings, &.{}, &.{}, prng.random())) == null, "an old-only finish returned a confirmation");
        self.expected = c0.expected;
        for (&self.conf, 0..) |*c, j| {
            var rx: feldman.Receiver = undefined;
            try feldman.Receiver.init(wa, &self.params.feldman, self.sid, @intCast(j), &rx);
            defer rx.deinit();
            var mine: [old_n]feldman.DealtShare = undefined;
            for (&mine, 0..) |*m, o| m.* = self.shares[o][j];
            var share: CoreKeyShare = undefined;
            try rx.finish(&self.dealings, &mine, &share);
            defer share.deinit();
            var x: ers.Confirmation = undefined;
            try confirmation.make(&self.expected, new_n, @intCast(j), &share.x, &share.public_shares[j], prng.random(), &x);
            c.* = x;
        }
    }

    fn buildHeavy(self: *SWorld) !void {
        if (self.heavy) return;
        self.aux3 = try wa.alloc(aux_info.Round3, new_n * new_n);
        var prng = std.Random.DefaultPrng.init(self.seed ^ 0x5ca1e);
        self.proved[0] = try cloneRs(wa, &self.r1p[0]);
        for (0..new_n) |j| {
            const p = proc_of_new[j];
            self.proved[p] = try cloneRs(wa, &self.decom[p]);
            var ptrs: [new_n]*aux_info.Round3 = undefined;
            for (0..new_n) |k| ptrs[k] = &self.aux3[j * new_n + k];
            try self.proved[p].round3(&self.r2, prng.random(), &ptrs);
        }
        self.heavy = true;
    }

    fn finishArgs(self: *const SWorld, j: usize, mine: *[old_n]feldman.DealtShare, ax: *[new_n]*const aux_info.Round3) void {
        for (0..old_n) |o| mine[o] = self.shares[o][j];
        for (0..new_n) |k| ax[k] = &self.aux3[k * new_n + j];
    }

    fn honestOut(self: *SWorld, j: usize) !*const SOut {
        if (self.outs[j] == null) {
            var c = try cloneRs(wa, &self.proved[proc_of_new[j]]);
            defer c.deinit();
            var mine: [old_n]feldman.DealtShare = undefined;
            var ax: [new_n]*const aux_info.Round3 = undefined;
            self.finishArgs(j, &mine, &ax);
            var prng = std.Random.DefaultPrng.init(self.seed ^ (0xc0_5000 + j));
            const cf = (try c.finish(&self.dealings, &mine, &ax, prng.random())).?;
            try need(hashEql(cf.digest, self.expected), "an honest new party's digest differs from the dealer's");
            try c.confirm(&self.conf);
            var o: SOut = undefined;
            try c.takeKeyShare(&o.share, &o.aux);
            try o.share.validate();
            try o.aux.validate();
            self.outs[j] = o;
        }
        return &self.outs[j].?;
    }
};

var sw_a: SWorld = undefined;
var sw_state: enum { none, ok, failed } = .none;

fn sworld(heavy: bool) !*SWorld {
    if (sw_state == .failed) return error.WorldBuildFailed;
    if (sw_state == .none) {
        errdefer sw_state = .failed;
        _ = try rworld(false); // world B of the refresh harness: foreign-session aux messages
        sw_a = .{ .kw = try keyWorld(), .sid = "zig-libs tecdsa fuzz reshare-party session A", .seed = 0x7ec4_0000 };
        try sw_a.build();
        sw_state = .ok;
    }
    if (heavy) sw_a.buildHeavy() catch |e| {
        sw_state = .failed;
        return e;
    };
    return &sw_a;
}

const SProbe = struct {
    w: *SWorld,

    fn wrongCall(self: SProbe, p: *ers.Party, which: usize) !void {
        const w = self.w;
        const stage = p.stage;
        const snap = .{ p.blame_old, p.blame_new, p.failed_part };
        var shares_out: [new_n]feldman.DealtShare = @splat(.{ .session = @splat(0xab), .s = @splat(0xab) });
        var prng = std.Random.DefaultPrng.init(1);
        const sc = try scratchOut();
        var ptrs: [new_n]*aux_info.Round3 = .{ &sc[0], &sc[1], &sc[2] };
        var mine: [old_n]feldman.DealtShare = undefined;
        var ax: [new_n]*const aux_info.Round3 = .{ &sc[0], &sc[1], &sc[2] };
        for (0..old_n) |o| mine[o] = w.shares[o][0];
        var cf: [new_n]?ers.Confirmation = @splat(null);
        var os = sf.sentinel();
        var oa = sentinelAux();
        switch (which) {
            0 => try expectErr(p.round1(&shares_out), error.WrongStage, "round1 out of order"),
            1 => try expectErr(p.echo(&w.aux_r1), error.WrongStage, "echo out of order"),
            2 => try expectErr(p.round2(&w.ec), error.WrongStage, "round2 out of order"),
            3 => try expectErr(p.round3(&w.r2, prng.random(), &ptrs), error.WrongStage, "round3 out of order"),
            4 => try expectErr(p.finish(&w.dealings, &mine, &ax, prng.random()), error.WrongStage, "finish out of order"),
            5 => try expectErr(p.confirm(&cf), error.WrongStage, "confirm out of order"),
            else => try expectErr(p.takeKeyShare(&os, &oa), error.WrongStage, "takeKeyShare out of order"),
        }
        try need(p.stage == stage and p.blame_old == snap[0] and p.blame_new == snap[1] and p.failed_part == snap[2], "a wrong-stage call moved the party");
        try need(shares_out[0].s[0] == 0xab and sf.sentinelUntouched(&os) and auxUntouched(&oa), "a wrong-stage call wrote its output");
    }

    fn wrongCalls(self: SProbe, p: *ers.Party) !void {
        const right: ?usize = switch (p.stage) {
            .init => 0,
            .round1 => 1,
            .echoed => 2,
            .decommitted => 3,
            .proved => 4,
            .finished => 5,
            .done => if (p.new_index != null) 6 else null,
            .failed => null,
        };
        for (0..7) |k| if (right == null or right.? != k) try self.wrongCall(p, k);
    }

    fn wiped(p: *const ers.Party) bool {
        if (p.dealer) |d| if (!sf.allZero(std.mem.sliceAsBytes(d.coefs))) return false;
        if (p.aux) |x| if (!x.p.isZero() or !x.q.isZero()) return false;
        return p.self_share == null and p.new_share == null and p.new_aux == null;
    }

    fn terminal(self: SProbe, p: *ers.Party, part: ers.Part, blame_old: Blame, blame_new: Blame, what: []const u8) !void {
        try need(p.stage == .failed and p.failed_part != null and p.failed_part.? == part, what);
        try need(p.blame_old == blame_old and p.blame_new == blame_new, what);
        try need(wiped(p), "an abort left secrets or outputs held");
        try self.wrongCalls(p);
        try need(p.blame_old == blame_old and p.blame_new == blame_new and p.stage == .failed, "blame moved after an abort");
        SMark.mark(.terminal);
    }
};

const DB = struct {
    session: [32]u8,
    c: [new_t + 2][33]u8,
    l: usize,

    fn of(d: feldman.Dealing) DB {
        var b = std.mem.zeroes(DB);
        @memcpy(b.c[0..d.commitments.len], d.commitments);
        b.l = d.commitments.len;
        b.session = d.session;
        return b;
    }

    fn view(self: *const DB) feldman.Dealing {
        return .{ .session = self.session, .commitments = self.c[0..self.l] };
    }

    fn same(a: *const DB, b: *const DB) bool {
        return a.l == b.l and std.mem.eql(u8, std.mem.sliceAsBytes(a.c[0..a.l]), std.mem.sliceAsBytes(b.c[0..b.l]));
    }

    /// The old-only receiver's own check of a dealing (`B_0 = X_d`, `t'` points that decode):
    /// this restates the SPEC line for the Feldman layer, not the code.
    fn usable(self: *const DB, x: *const [33]u8) bool {
        if (self.l != new_t or !std.mem.eql(u8, &self.c[0], x)) return false;
        for (self.c[0..self.l]) |*pt_| _ = protocol.point(pt_) catch return false;
        return true;
    }
};

pub fn harnessReshare(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const heavy = heavy_enabled;
    const w = try sworld(heavy);
    const wb = &rw_b;
    const kw = w.kw;
    const kind = src.index(3); // 0: old-only process, 1: both roles, 2: new-only
    const pi: usize = switch (kind) {
        0 => 0,
        1 => 1,
        else => 2 + src.index(2),
    };
    const nj: ?usize = if (procs[pi].new) |x| x else null;
    const oi: ?u16 = procs[pi].old;
    const pr: SProbe = .{ .w = w };
    const forge_plan = nj != null and src.index(5) == 0;
    const forge_kind: ForgeKind = @fromBackingInt(@intCast(src.index(@typeInfo(ForgeKind).@"enum".field_names.len)));
    const forge_peer = if (nj) |me| (me + 1 + src.index(new_n - 1)) % new_n else 0;
    const dmg_r1 = nj != null and !forge_plan and src.index(3) == 0;
    const dmg_echo = nj != null and !forge_plan and src.index(3) == 0;
    const dmg_dec = nj != null and !forge_plan and src.index(2) == 0;
    const forge_r1 = !forge_plan and src.index(2) == 0;
    const dmg_deal = src.index(2) == 0;
    const dmg_share = src.index(3) == 0;
    const dmg_aux = src.index(3) == 0;
    const len_at = src.index(8);
    const misuse = src.index(3) == 0;
    var replay = false;

    var p = try cloneRs(gpa, &w.init[pi]);
    defer p.deinit();

    // ── round 1 ───────────────────────────────────────────────────────────────────
    if (misuse) {
        try pr.wrongCalls(&p);
        SMark.mark(.wrong_stage);
    }
    var shares_out: [new_n]feldman.DealtShare = undefined;
    if (len_at == 0) {
        if (oi != null) {
            for ([_]usize{ 0, new_n - 1, new_n + 1 }) |l| {
                var big: [new_n + 1]feldman.DealtShare = undefined;
                try expectErr(p.round1(big[0..l]), error.InvalidInput, "round1 with a wrong-length share buffer");
            }
        }
        try need(p.stage == .init, "InvalidInput moved the stage");
        SMark.mark(.caller_error);
    }
    const m1 = try p.round1(if (oi != null) &shares_out else &.{});
    if (oi) |o| {
        try need(DB.of(m1.dealing.?).same(&DB.of(w.dealings[o])), "the dealer's dealing differs from the honest one");
        for (0..new_n) |j| try need(hashEql(shares_out[j].s, w.shares[o][j].s), "a dealt share differs from the honest one");
    } else try need(m1.dealing == null, "a non-dealer dealt");
    try need((m1.aux != null) == (nj != null), "round1 aux presence");
    if (nj) |me| try need(hashEql(m1.aux.?.commitment, w.aux_r1[me].commitment), "aux commitment differs from the honest one");
    defer std.crypto.secureZero(u8, std.mem.sliceAsBytes(&shares_out));

    if (nj) |me| {
        // ── new party: aux rounds ─────────────────────────────────────────────────
        var r1_in: [new_n + 1]aux_info.Round1 = undefined;
        @memcpy(r1_in[0..new_n], &w.aux_r1);
        r1_in[new_n] = .{ .commitment = @splat(0xee) };
        var forged: ?*aux_info.Round2 = null;
        defer if (forged) |f| gpa.destroy(f);
        if (forge_plan) {
            const f = try gpa.create(aux_info.Round2);
            forged = f;
            f.* = w.r2[forge_peer].*;
            switch (forge_kind) {
                .old_n => f.n = kw.aux[0].n[src.index(old_n)],
                .old_hat_n => f.hat_n = kw.aux[0].pedersen[src.index(old_n)].hat_n,
                .n_even => f.n.v[0] ^= 1,
                .hat_n_even => f.hat_n.v[0] ^= 1,
                .hat_n_bit => flipInt(S, src, &f.hat_n),
                .s_bit => flipInt(S, src, &f.s),
                .t_bit => flipInt(S, src, &f.t),
                .prm_commit => flipInt(S, src, &f.params_proof.commitment[src.index(f.params_proof.commitment.len)]),
                .prm_z => flipInt(S, src, &f.params_proof.zs[src.index(f.params_proof.zs.len)]),
            }
            r1_in[forge_peer].commitment = aux_info.hashCommitment(p.aux_sid, @intCast(forge_peer), f);
        }
        if (dmg_r1) for (0..1 + src.index(3)) |_| {
            const j = src.index(new_n);
            switch (src.index(4)) {
                0 => sf.flipByte(S, src, &r1_in[j].commitment),
                1 => r1_in[j] = w.aux_r1[otherParty(S, src, j)],
                2 => {
                    r1_in[j] = wb.r1[j].aux; // another session
                    replay = replay or j != me;
                },
                else => r1_in[j].commitment = @splat(0),
            }
        };
        var d1: Blame = 0;
        for (0..new_n) |j| if (j != me and !hashEql(r1_in[j].commitment, w.aux_r1[j].commitment)) {
            d1 |= protocol.bit(j);
        };
        if (len_at == 1) {
            for ([_]usize{ 0, new_n - 1, new_n + 1 }) |l| try expectErr(p.echo(r1_in[0..l]), error.InvalidInput, "echo with a wrong-length slice");
            try need(p.stage == .round1, "InvalidInput moved the stage");
            SMark.mark(.caller_error);
        }
        if (misuse) try pr.wrongCalls(&p);
        const e = try p.echo(r1_in[0..new_n]);
        try need(hashEql(e.hash, w.ec[me].hash) == (d1 == 0), "the echo hash does not follow the commitments");
        var ec_in: [new_n + 1]aux_info.Echo = undefined;
        const consistent = (forge_plan or forge_r1) and d1 != 0;
        for (0..new_n) |j| ec_in[j] = if (consistent) e else w.ec[j];
        ec_in[new_n] = .{ .hash = @splat(0xee) };
        if (dmg_echo) for (0..1 + src.index(3)) |_| {
            const j = src.index(new_n);
            switch (src.index(4)) {
                0 => sf.flipByte(S, src, &ec_in[j].hash),
                1 => ec_in[j] = w.ec[otherParty(S, src, j)],
                2 => {
                    ec_in[j] = wb.ec[j].aux;
                    replay = replay or j != me;
                },
                else => ec_in[j].hash = @splat(0),
            }
        };
        var b2: Blame = 0;
        for (0..new_n) |j| if (j != me and !hashEql(ec_in[j].hash, e.hash)) {
            b2 |= protocol.bit(j);
        };
        if (!dmg_echo and !consistent) try need(b2 == (if (d1 != 0) peers_of[me] else 0), "echo split does not follow the commitments");
        if (len_at == 2) {
            for ([_]usize{ 0, new_n - 1, new_n + 1 }) |l| try expectErr(p.round2(ec_in[0..l]), error.InvalidInput, "round2 with a wrong-length slice");
            try need(p.stage == .echoed, "InvalidInput moved the stage");
            SMark.mark(.caller_error);
        }
        if (misuse) try pr.wrongCalls(&p);
        if (b2 != 0) {
            try expectErr(p.round2(ec_in[0..new_n]), error.Round1NotReliable, "a split echo");
            try pr.terminal(&p, .aux_info, 0, b2, "round2 blame");
            if (replay) SMark.mark(.replay_refused) else SMark.mark(.echo_refused);
            return;
        }
        const own = try p.round2(ec_in[0..new_n]);
        try need(auxSame(own, w.r2[me]), "the receiver's aux decommitment differs from the honest one");

        var dec: [new_n + 1]*const aux_info.Round2 = undefined;
        @memcpy(dec[0..new_n], &w.r2);
        dec[new_n] = w.r2[0];
        var owned: [new_n + 1]?*aux_info.Round2 = @splat(null);
        defer for (owned) |o| if (o) |x| gpa.destroy(x);
        if (forged) |f| dec[forge_peer] = f;
        if (dmg_dec) for (0..1 + src.index(3)) |_| {
            const j = src.index(new_n);
            const c = owned[j] orelse try gpa.create(aux_info.Round2);
            owned[j] = c;
            c.* = dec[j].*;
            switch (src.index(3)) {
                0 => damageAny(S, src, c),
                1 => c.* = w.r2[otherParty(S, src, j)].*,
                else => {
                    c.* = wb.r2[j].aux.*;
                    replay = replay or j != me;
                },
            }
            dec[j] = c;
        };
        var b3: Blame = 0;
        for (0..new_n) |j| if (j != me and !forge_plan and (!auxSame(dec[j], w.r2[j]) or d1 & protocol.bit(j) != 0)) {
            b3 |= protocol.bit(j);
        };
        const sc = try scratchOut();
        var aux_out: [new_n + 1]*aux_info.Round3 = .{ &sc[0], &sc[1], &sc[2], &sc[3] };
        var prng = std.Random.DefaultPrng.init(0x7ec5_0000 + pi);
        if (len_at == 3) {
            for ([_]usize{ 0, new_n - 1, new_n + 1 }) |l| try expectErr(p.round3(dec[0..l], prng.random(), aux_out[0..new_n]), error.InvalidInput, "round3 with wrong-length decommitments");
            try expectErr(p.round3(dec[0..new_n], prng.random(), aux_out[0 .. new_n - 1]), error.InvalidInput, "round3 with a short aux buffer");
            try need(p.stage == .decommitted, "InvalidInput moved the stage");
            SMark.mark(.caller_error);
        }
        if (misuse) try pr.wrongCalls(&p);
        if (b3 != 0) {
            try expectErr(p.round3(dec[0..new_n], prng.random(), aux_out[0..new_n]), error.InvalidDecommitment, "a damaged aux decommitment");
            try pr.terminal(&p, .aux_info, 0, b3, "round3 blame");
            if (replay) SMark.mark(.replay_refused) else if (d1 != 0) SMark.mark(.decommit_late) else SMark.mark(.decommit_refused);
            return;
        }
        if (forge_plan) {
            const cheap = switch (forge_kind) {
                .old_n, .old_hat_n, .n_even, .hat_n_even => true,
                else => false,
            };
            if (!cheap and !heavy) {
                SMark.mark(.skipped_heavy);
                return;
            }
            const jf = protocol.bit(forge_peer);
            switch (forge_kind) {
                .old_n, .old_hat_n => {
                    try expectErr(p.round3(dec[0..new_n], prng.random(), aux_out[0..new_n]), error.ReusedModulus, "a new party presenting an old modulus");
                    try pr.terminal(&p, .reused_modulus, 0, jf, "reused-modulus blame");
                    SMark.mark(.reused_refused);
                },
                .n_even, .hat_n_even => {
                    try expectErr(p.round3(dec[0..new_n], prng.random(), aux_out[0..new_n]), error.InvalidRingPedersenParameters, "an even modulus");
                    try pr.terminal(&p, .aux_info, 0, jf, "ring-Pedersen blame");
                    SMark.mark(.params_refused);
                },
                else => {
                    if (p.round3(dec[0..new_n], prng.random(), aux_out[0..new_n])) |_| {
                        return need(false, "a forged parameter set or Πprm proof was accepted");
                    } else |err| try need(err == error.InvalidPrmProof or err == error.InvalidRingPedersenParameters, "a forged parameter set was refused with the wrong error");
                    try pr.terminal(&p, .aux_info, 0, jf, "forged-Πprm blame");
                    SMark.mark(.prm_refused);
                },
            }
            return;
        }
        // Paillier work from here on (tier 1)
        if (!heavy) {
            SMark.mark(.skipped_heavy);
            return;
        }
        p.deinit();
        p = try cloneRs(gpa, &w.proved[pi]);
    } else {
        // the old-only process goes from round 1 straight to finish
        try need(p.stage == .proved, "an old-only process is not at finish after round 1");
    }

    // ── finish ────────────────────────────────────────────────────────────────────
    var db: [old_n + 1]DB = undefined;
    var honest_db: [old_n]DB = undefined;
    for (0..old_n) |o| {
        honest_db[o] = DB.of(w.dealings[o]);
        db[o] = honest_db[o];
    }
    db[old_n] = DB.of(w.dealings[0]);
    var sh_in: [old_n + 1]feldman.DealtShare = undefined;
    for (0..old_n) |o| sh_in[o] = if (nj) |me| w.shares[o][me] else .{ .session = @splat(0), .s = @splat(0) };
    sh_in[old_n] = .{ .session = @splat(0xee), .s = @splat(0xee) };
    if (dmg_deal) for (0..1 + src.index(3)) |_| {
        const o = src.index(old_n);
        const d = &db[o];
        switch (src.index(7)) {
            0 => sf.flipByte(S, src, std.mem.sliceAsBytes(d.c[0..@max(d.l, 1)])),
            1 => d.l = switch (src.index(3)) {
                0 => 0,
                1 => new_t - 1,
                else => new_t + 1,
            },
            2 => db[o] = honest_db[otherParty(S, src, o)],
            3 => { // a point that does not decode
                const pt_ = &d.c[src.index(new_t + 2)];
                pt_[0] = 0x05;
            },
            4 => d.c[new_t - 1] = honest_db[(o + 1) % old_n].c[0], // a later commitment replaced by another dealer's first
            5 => sf.flipByte(S, src, &d.c[0]),
            else => d.c[0] = d.c[1], // the first commitment lost
        }
    };
    if (nj != null and dmg_share) for (0..1 + src.index(2)) |_| {
        const o = src.index(old_n);
        switch (src.index(4)) {
            0 => sf.flipByte(S, src, &sh_in[o].s),
            1 => sh_in[o] = w.shares[otherParty(S, src, o)][nj.?],
            2 => sh_in[o] = w.shares[o][(nj.? + 1) % new_n], // the share dealt to another recipient
            else => sh_in[o].s = @splat(0xff),
        }
    };
    var ax_in: [new_n + 1]*const aux_info.Round3 = undefined;
    var ax_owned: [new_n + 1]?*aux_info.Round3 = @splat(null);
    defer for (ax_owned) |o| if (o) |x| gpa.destroy(x);
    const sc = try scratchOut();
    if (nj) |me| {
        for (0..new_n) |k| ax_in[k] = &w.aux3[k * new_n + me];
        ax_in[new_n] = &sc[3];
        if (dmg_aux) for (0..1 + src.index(2)) |_| {
            const mode = src.index(4);
            const j = if (mode == 3) me else src.index(new_n); // mode 3: the own slot, which must be ignored
            const c = ax_owned[j] orelse try gpa.create(aux_info.Round3);
            ax_owned[j] = c;
            c.* = w.aux3[((if (j == me) (me + 1) % new_n else j) * new_n) + me];
            switch (mode) {
                0 => if (src.index(2) == 0) damageAny(S, src, &c.fac_proof) else damageAny(S, src, &c.mod_proof),
                3 => damageAny(S, src, c),
                1 => c.* = w.aux3[otherParty(S, src, j) * new_n + me],
                else => {
                    var k = src.index(new_n);
                    while (k == j or k == me) k = (k + 1) % new_n;
                    c.* = w.aux3[j * new_n + k];
                },
            }
            ax_in[j] = c;
        };
    }
    // another run's session id in some slots: refused before anything else, without an abort
    if (src.index(3) == 0) for (0..1 + src.index(2)) |_| {
        const o = src.index(old_n);
        const other = feldman.sessionId("another run", &w.params.feldman);
        switch (src.index(4)) {
            0 => db[o].session = other,
            1 => sf.flipByte(S, src, &db[o].session),
            2 => sh_in[o].session = other,
            else => sf.flipByte(S, src, &sh_in[o].session),
        }
    };
    const session = feldman.sessionId(w.sid, &w.params.feldman);
    var bsess: Blame = 0;
    for (dealer_ids) |o| if (oi == null or oi.? != o) {
        if (!hashEql(db[o].session, session) or (nj != null and !hashEql(sh_in[o].session, session))) bsess |= protocol.bit(o);
    };
    // the oracle: a dealer's slot is refused when its dealing is unusable, then (new party)
    // when its dealing or its share differs, then the aux messages by sender
    var bdeal: Blame = 0; // unusable dealings (every receiver)
    var bchg: Blame = 0; // a dealing that differs from the honest one
    var bsh: Blame = 0;
    for (dealer_ids) |o| if (oi == null or oi.? != o) {
        if (!db[o].usable(&kw.shares[0].public_shares[o])) bdeal |= protocol.bit(o);
        if (!db[o].same(&honest_db[o])) bchg |= protocol.bit(o);
        if (nj != null and !hashEql(sh_in[o].s, w.shares[o][nj.?].s)) bsh |= protocol.bit(o);
    };
    const used_changed = bchg != 0;
    var bm: Blame = 0;
    var bf: Blame = 0;
    if (nj) |me| for (0..new_n) |j| if (j != me) {
        const h = &w.aux3[j * new_n + me];
        if (!std.meta.eql(ax_in[j].mod_proof, h.mod_proof)) bm |= protocol.bit(j);
        if (!std.meta.eql(ax_in[j].fac_proof, h.fac_proof)) bf |= protocol.bit(j);
    };
    var dviews: [old_n + 1]feldman.Dealing = undefined;
    for (&db, &dviews) |*d, *v| v.* = d.view();
    const empty_shares = [_]feldman.DealtShare{};
    const empty_aux = [_]*const aux_info.Round3{};
    const shares_arg: []const feldman.DealtShare = if (nj != null) sh_in[0..old_n] else &empty_shares;
    const aux_arg: []const *const aux_info.Round3 = if (nj != null) ax_in[0..new_n] else &empty_aux;
    if (len_at == 4) {
        var len_prng = std.Random.DefaultPrng.init(4);
        try expectErr(p.finish(dviews[0 .. old_n - 1], shares_arg, aux_arg, len_prng.random()), error.InvalidInput, "finish with a short dealing slice");
        try expectErr(p.finish(dviews[0 .. old_n + 1], shares_arg, aux_arg, len_prng.random()), error.InvalidInput, "finish with a long dealing slice");
        if (nj != null) {
            try expectErr(p.finish(dviews[0..old_n], sh_in[0 .. old_n - 1], aux_arg, len_prng.random()), error.InvalidInput, "finish with a short share slice");
            try expectErr(p.finish(dviews[0..old_n], shares_arg, ax_in[0 .. new_n - 1], len_prng.random()), error.InvalidInput, "finish with a short aux slice");
        }
        try need(p.stage == .proved, "InvalidInput moved the stage");
        SMark.mark(.caller_error);
    }
    if (misuse) try pr.wrongCalls(&p);
    var prng = std.Random.DefaultPrng.init(0x7ec6_0000 + pi);
    if (bsess != 0) {
        try expectErr(p.finish(dviews[0..old_n], shares_arg, aux_arg, prng.random()), error.WrongSession, "a message of another session");
        try need(p.stage == .proved and p.failed_part == null and p.blame_old == bsess and p.new_share == null, "WrongSession moved the party or misnamed the slots");
        SMark.mark(.wrong_session);
        // the caller drops them and waits for this run's
        for (db[0..old_n], dviews[0..old_n], sh_in[0..old_n]) |*d, *v, *x| {
            d.session = session;
            x.session = session;
            v.* = d.view();
        }
    }
    const fin = p.finish(dviews[0..old_n], shares_arg, aux_arg, prng.random());
    if (bdeal != 0) {
        try expectErr(fin, error.InvalidDealing, "an unusable dealing");
        try pr.terminal(&p, .dealing, bdeal, 0, "finish dealing blame");
        SMark.mark(.dealing_refused);
        return;
    }
    if (nj != null and (bsh != 0 or bchg != 0)) {
        try expectErr(fin, error.InvalidShare, "a dealt share that does not match the commitments");
        try pr.terminal(&p, .dealing, bsh | bchg, 0, "finish share blame");
        SMark.mark(.share_refused);
        return;
    }
    if (nj != null and (bm != 0 or bf != 0)) {
        if (bm != 0) {
            try expectErr(fin, error.InvalidModProof, "a damaged Πmod");
            try pr.terminal(&p, .aux_info, 0, bm, "finish Πmod blame");
            SMark.mark(.mod_refused);
        } else {
            try expectErr(fin, error.InvalidFacProof, "a damaged Πfac");
            try pr.terminal(&p, .aux_info, 0, bf, "finish Πfac blame");
            SMark.mark(.fac_refused);
        }
        return;
    }
    const cf = try fin;
    try need(p.stage == .finished and (cf != null) == (nj != null), "finish did not advance");
    // a dealing that is usable but changed in a later commitment is accepted by an old-only
    // process (it cannot check it): the digest then differs from every honest confirmation
    try need(hashEql(p.expected, w.expected) == !used_changed, "the confirmation digest does not follow the dealings");
    if (cf) |c| try need(hashEql(c.digest, p.expected), "the returned confirmation is not the digest");

    // ── confirm ───────────────────────────────────────────────────────────────────
    var conf: [new_n + 1]?ers.Confirmation = undefined;
    conf[0..new_n].* = w.conf;
    conf[new_n] = null;
    damageConfirmations(S, src, conf[0..new_n]);
    const v = verdictOf(conf[0..new_n], &w.conf, nj);
    const missing = v.missing;
    // with a changed dealing this process expects another digest: every present one is wrong
    const everyone = if (nj) |me| peers_of[me] else @as(Blame, 0b111);
    const bent = if (hashEql(p.expected, w.expected)) v.bent else everyone & ~missing;
    if (len_at == 5) {
        for ([_]usize{ 0, new_n - 1, new_n + 1 }) |l| try expectErr(p.confirm(conf[0..l]), error.InvalidInput, "confirm with a wrong-length slice");
        try need(p.stage == .finished, "InvalidInput moved the stage");
        SMark.mark(.caller_error);
    }
    if (misuse) try pr.wrongCalls(&p);
    if (bent != 0 or missing != 0) {
        // neither is an abort: the party stays at `.finished` with its outputs
        if (bent != 0) {
            try expectErr(p.confirm(conf[0..new_n]), error.ConfirmationMismatch, "a bent confirmation");
            SMark.mark(.confirm_mismatch);
        } else {
            try expectErr(p.confirm(conf[0..new_n]), error.ConfirmationMissing, "a missing confirmation");
            SMark.mark(.confirm_missing);
        }
        try need(p.stage == .finished and p.failed_part == null and p.blame_old == 0 and p.blame_new == (if (bent != 0) bent else missing), "a refused confirmation moved the party or misnamed the senders");
        if (nj != null) try need(p.new_share != null and p.new_aux != null, "a refused confirmation dropped the outputs");
        // the honest full set arrives (the own slot, if any, is ignored)
        conf[0..new_n].* = w.conf;
        if (!hashEql(p.expected, w.expected)) {
            try expectErr(p.confirm(conf[0..new_n]), error.ConfirmationMismatch, "a late dealing change: every honest confirmation differs");
            try need(p.stage == .finished and p.failed_part == null and p.blame_new == everyone, "late confirmation blame");
            SMark.mark(.confirm_mismatch);
            return;
        }
    }
    try p.confirm(conf[0..new_n]);
    try need(p.stage == .done and p.blame_new == 0, "confirm did not finish");
    if (nj) |me| {
        const h = try w.honestOut(me);
        var os: CoreKeyShare = undefined;
        var oa: AuxInfo = undefined;
        try p.takeKeyShare(&os, &oa);
        defer os.deinit();
        defer oa.deinit();
        try need(hashEql(os.x, h.share.x) and os.i == h.share.i and os.t == h.share.t, "share differs from the honest run");
        try need(std.mem.eql(u8, std.mem.sliceAsBytes(os.public_shares), std.mem.sliceAsBytes(h.share.public_shares)), "public table differs from the honest run");
        try need(std.mem.eql(u8, &os.shared_public_key, &h.share.shared_public_key), "key moved");
        try need(oa.p.eql(&h.aux.p) and oa.q.eql(&h.aux.q), "aux primes differ from the honest run");
        try os.validate();
        try oa.validate();
        var os2: CoreKeyShare = undefined;
        var oa2: AuxInfo = undefined;
        try expectErr(p.takeKeyShare(&os2, &oa2), error.WrongStage, "a second takeKeyShare");
        const other = &(try w.honestOut((me + 1) % new_n)).share;
        var ptrs = [_]*const CoreKeyShare{ &os, other };
        var sk: [32]u8 = undefined;
        try spof.reconstructSecretKey(&ptrs, &sk);
    }
    try pr.wrongCalls(&p);
    if (dmg_deal or dmg_share or dmg_aux or bsess != 0 or bent != 0 or missing != 0) SMark.mark(.ignored_damage) else SMark.mark(.honest);
}

/// Cost in ReleaseSafe (measured): the reshare tier-0 world adds about 3 s; the seeds are cheap runs.
const s_seeds = 150;

test "fuzz driver: TECDSA_FUZZ (reshare party)" {
    heavy_enabled = true;
    defer heavy_enabled = false;
    try fz.fuzz_driver.run(harnessReshare, .{ .prefix = "TECDSA_FUZZ", .name = "tecdsa-reshare-party", .scale = 400, .default_limit_ms = 120_000 });
}

test "fuzz harness: reshare party, seeds in every test run, reaches every cheap outcome" {
    try runSeeds(SLabel, SMark, harnessReshare, "tecdsa-reshare-party", s_seeds, &s_heavy_labels);
}

fn smithRefresh(_: void, smith: *testing.Smith) !void {
    heavy_enabled = false;
    try harnessRefresh(testing.Smith, smith, testing.allocator);
}

fn smithReshare(_: void, smith: *testing.Smith) !void {
    heavy_enabled = false;
    try harnessReshare(testing.Smith, smith, testing.allocator);
}

test "fuzz: refresh.Party and reshare.Party on damaged peer messages never panic and never accept a change" {
    const zero: [8]u8 = @splat(0);
    try testing.fuzz({}, smithRefresh, .{ .corpus = &.{&zero} });
    try testing.fuzz({}, smithReshare, .{ .corpus = &.{&zero} });
}
