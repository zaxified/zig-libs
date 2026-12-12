// SPDX-License-Identifier: MIT

//! Fuzz harness for the bytes a `refresh.shares.Party` takes from its peers: the round-1
//! commitments (into `echo`), the echoes (`round2`), the decommitments (`round3`) and the
//! Schnorr proofs and masked shares (`finish`).
//!
//! Each input is a DELTA over one honest (2,3) refresh run: one receiver (the party under
//! test) is rebuilt from the same random stream as in the honest run, so its own messages
//! are the honest ones, and is fed the honest peer messages with damage applied: a changed
//! byte in any field, a swapped sender slot, a message of another party, another recipient
//! or another session (a second honest run under another `sid`), a slice of the wrong
//! length, a damaged own slot (the receiver must ignore it), and calls in the wrong order.
//! The oracles do not read the receiver's code, they follow from the protocol:
//!   - damage only in ignored bytes (the own slot) or none: the receiver finishes with
//!     exactly the honest key share, public table and rid, its own round-3 messages are the
//!     honest ones, and the own `out` slots stay untouched;
//!   - damage to any used byte is refused in this round or the one that opens it (a peer
//!     commitment forged consistently into every echo is refused by the decommitment in
//!     round 3). Every check is per sender and every byte is committed or verified, so the
//!     blame is EXACTLY the set of peers whose slot differs from the honest one (the echo
//!     round blames every peer whose echo differs from the receiver's own);
//!   - a wrong-length slice is `InvalidInput` and a wrong-order call `WrongStage`: both leave
//!     the stage, and the party completes afterwards;
//!   - after an abort the party is `.failed`, its secrets are zero, every entry point is
//!     `WrongStage`, `blame` does not move, `out` is untouched, nothing leaks;
//!   - after success the share validates (its public point, the table interpolating to the
//!     unchanged key) and all three honest parties' shares reconstruct the unchanged secret.
//! Not covered because the types make it unrepresentable: a received slot of another message
//! type (the rounds take different types), a `null`/missing slot (the slices are `n` long
//! and a short one is the length case), a point of the wrong width (`[33]u8`).
//! Harness name: tecdsa-refresh-shares (`TECDSA_FUZZ_ONLY=refresh-shares`).

const std = @import("std");
const protocol = @import("protocol.zig");
const spof = @import("spof.zig");
const sr = @import("share_refresh.zig");
const fz = @import("fuzz_test.zig");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const CoreKeyShare = protocol.CoreKeyShare;
const Blame = protocol.Blame;

pub const fuzz_driver = fz.fuzz_driver;

const n = 3;
const t = 2;
const tm1 = t - 1;
const max_slots = n + 1;
const peers_of = [n]Blame{ 0b110, 0b101, 0b011 };

const Label = enum {
    honest,
    ignored_damage,
    caller_error,
    wrong_stage,
    echo_refused,
    decommit_refused,
    decommit_late,
    masked_refused,
    proof_refused,
    replay_refused,
    terminal,
};
const Mark = fz.Marker(Label);

/// Oracle verdict: prints what failed (the driver prints only the error name).
pub fn need(ok: bool, what: []const u8) error{OracleFailed}!void {
    if (!ok) {
        std.debug.print("ORACLE FAILED: {s}\n", .{what});
        return error.OracleFailed;
    }
}

pub fn expectErr(r: anytype, want: anyerror, what: []const u8) error{OracleFailed}!void {
    if (r) |_| {
        std.debug.print("ORACLE FAILED: {s}: expected {t}, got success\n", .{ what, want });
        return error.OracleFailed;
    } else |e| if (e != want) {
        std.debug.print("ORACLE FAILED: {s}: expected {t}, got {t}\n", .{ what, want, e });
        return error.OracleFailed;
    }
}

pub fn flipByte(comptime S: type, src: *S, bytes: []u8) void {
    if (bytes.len == 0) return;
    bytes[src.index(bytes.len)] ^= src.valueRangeAtMost(u8, 1, 255);
}

pub fn allZero(b: []const u8) bool {
    return std.mem.allEqual(u8, b, 0);
}

// ── the honest world ─────────────────────────────────────────────────────────────────

/// One honest run of the three parties under one `sid`; the parties stay alive (their
/// own messages borrow them).
const Msgs = struct {
    parties: [n]sr.Party = undefined,
    inited: usize = 0,
    r1: [n]sr.Round1 = undefined,
    ec: [n]sr.Echo = undefined,
    r2: [n]sr.Round2 = undefined,
    proofs: [n][tm1][32]u8 = undefined,
    /// unis[from][to]; the diagonal is never written (zero).
    unis: [n][n]sr.Round3Unicast = undefined,
    out: [n]CoreKeyShare = undefined,
    rids: [n][32]u8 = undefined,

    fn build(self: *Msgs, a: Allocator, old: []const CoreKeyShare, sid: []const u8, seed: u64) !void {
        self.unis = @splat(@splat(.{ .c = @splat(0) }));
        for (0..n) |i| {
            var prng = std.Random.DefaultPrng.init(seed + i);
            try sr.Party.init(a, &old[i], sid, prng.random(), &self.parties[i]);
            self.inited += 1;
            self.r1[i] = self.parties[i].round1();
        }
        for (&self.parties, &self.ec) |*p, *e| e.* = try p.echo(&self.r1);
        for (&self.parties, &self.r2) |*p, *d| d.* = try p.round2(&self.ec);
        for (&self.parties, 0..) |*p, i| try p.round3(&self.r2, &self.proofs[i], &self.unis[i]);
        for (&self.parties, 0..) |*p, i| {
            var bc: [n]sr.Round3Broadcast = undefined;
            var un: [n]sr.Round3Unicast = undefined;
            for (0..n) |j| {
                bc[j] = .{ .sch_proofs = &self.proofs[j] };
                un[j] = self.unis[j][i];
            }
            self.rids[i] = try p.finish(&bc, &un, &self.out[i]);
        }
    }
};

const World = struct {
    old: [n]CoreKeyShare,
    /// The run the receiver replays against, and a second run of the same key under
    /// another session id (the source of replayed messages).
    a: Msgs,
    b: Msgs,

    const sid_a = "zig-libs tecdsa fuzz refresh-shares session A";
    const sid_b = "zig-libs tecdsa fuzz refresh-shares session B";
    const seed_a: u64 = 0x7ec0_0000;
    const seed_b: u64 = 0x7ec0_1000;

    fn build(self: *World, a: Allocator) !void {
        var prng = std.Random.DefaultPrng.init(0x7ec0_f00d);
        const dealer: spof.TrustedDealer = .{ .n = n, .t = t, .hd_wallet = true };
        try dealer.generateCoreShares(a, prng.random(), &self.old);
        self.a = .{};
        self.b = .{};
        try self.a.build(a, &self.old, sid_a, seed_a);
        try self.b.build(a, &self.old, sid_b, seed_b);
        // invariants of the honest outputs: valid, one rid, the old secret and key
        var old_sk: [32]u8 = undefined;
        var new_sk: [32]u8 = undefined;
        var olds: [n]*const CoreKeyShare = undefined;
        var news: [n]*const CoreKeyShare = undefined;
        for (0..n) |i| {
            olds[i] = &self.old[i];
            news[i] = &self.a.out[i];
            try self.a.out[i].validate();
            try need(std.mem.eql(u8, &self.a.rids[i], &self.a.rids[0]), "honest rids differ");
            try need(!std.mem.eql(u8, &self.a.out[i].x, &self.old[i].x), "honest share did not move");
            try need(std.mem.eql(u8, &self.a.out[i].shared_public_key, &self.old[i].shared_public_key), "honest key moved");
        }
        try spof.reconstructSecretKey(&olds, &old_sk);
        try spof.reconstructSecretKey(&news, &new_sk);
        try need(std.mem.eql(u8, &old_sk, &new_sk), "honest refresh changed the secret");
        try spof.reconstructSecretKey(news[1..], &new_sk);
        try need(std.mem.eql(u8, &old_sk, &new_sk), "t honest new shares do not reconstruct the secret");
    }
};

var world_storage: World = undefined;
var world_state: enum { none, ok, failed } = .none;

/// Built once per process (about 10 ms), never freed: it lives in the page allocator.
fn world() !*const World {
    switch (world_state) {
        .ok => return &world_storage,
        .failed => return error.WorldBuildFailed,
        .none => {},
    }
    world_storage.build(std.heap.page_allocator) catch |e| { // global-alloc-ok: the honest run is built once per process and outlives every testing.allocator
        world_state = .failed;
        return e;
    };
    world_state = .ok;
    return &world_storage;
}

// ── damaged message buffers ──────────────────────────────────────────────────────────

/// A mutable decommitment: slice lengths can be changed (spare room in each array).
pub const Dec = struct {
    rid: [32]u8,
    s: [tm1 + 2][33]u8,
    sl: usize,
    y: [n + 1][33]u8,
    yl: usize,
    a: [tm1 + 2][33]u8,
    al: usize,
    decommit: [32]u8,

    pub fn of(r: sr.Round2) Dec {
        var d = std.mem.zeroes(Dec);
        d.rid = r.rid;
        d.decommit = r.decommit;
        @memcpy(d.s[0..r.s_points.len], r.s_points);
        d.sl = r.s_points.len;
        @memcpy(d.y[0..r.y_points.len], r.y_points);
        d.yl = r.y_points.len;
        @memcpy(d.a[0..r.sch_commits.len], r.sch_commits);
        d.al = r.sch_commits.len;
        return d;
    }

    pub fn view(self: *const Dec) sr.Round2 {
        return .{ .rid = self.rid, .s_points = self.s[0..self.sl], .y_points = self.y[0..self.yl], .sch_commits = self.a[0..self.al], .decommit = self.decommit };
    }

    pub fn same(a: *const Dec, b: *const Dec) bool {
        return std.mem.eql(u8, &a.rid, &b.rid) and std.mem.eql(u8, &a.decommit, &b.decommit) and
            std.mem.eql(u8, std.mem.sliceAsBytes(a.s[0..a.sl]), std.mem.sliceAsBytes(b.s[0..b.sl])) and
            std.mem.eql(u8, std.mem.sliceAsBytes(a.y[0..a.yl]), std.mem.sliceAsBytes(b.y[0..b.yl])) and
            std.mem.eql(u8, std.mem.sliceAsBytes(a.a[0..a.al]), std.mem.sliceAsBytes(b.a[0..b.al]));
    }
};

pub const Bc = struct {
    p: [tm1 + 2][32]u8,
    l: usize,

    pub fn of(proofs: []const [32]u8) Bc {
        var b = std.mem.zeroes(Bc);
        @memcpy(b.p[0..proofs.len], proofs);
        b.l = proofs.len;
        return b;
    }

    pub fn view(self: *const Bc) sr.Round3Broadcast {
        return .{ .sch_proofs = self.p[0..self.l] };
    }

    pub fn same(a: *const Bc, b: *const Bc) bool {
        return a.l == b.l and std.mem.eql(u8, std.mem.sliceAsBytes(a.p[0..a.l]), std.mem.sliceAsBytes(b.p[0..b.l]));
    }
};

pub fn otherParty(comptime S: type, src: *S, j: usize) usize {
    return (j + 1 + src.index(n - 1)) % n;
}

pub fn hashEql(a: [32]u8, b: [32]u8) bool {
    return std.mem.eql(u8, &a, &b);
}

// ── checks on the party under test ───────────────────────────────────────────────────

pub const Probe = struct {
    w: *const World,
    i: usize,

    /// A call that does not fit the stage is `WrongStage` and moves nothing.
    fn wrongCall(self: Probe, p: *sr.Party, which: usize) !void {
        const w = self.w;
        const stage = p.stage;
        const blame = p.blame;
        var proofs: [tm1][32]u8 = @splat(@splat(0xab));
        var uni: [n]sr.Round3Unicast = @splat(.{ .c = @splat(0xab) });
        var out: CoreKeyShare = sentinel();
        switch (which) {
            0 => try expectErr(p.echo(&w.a.r1), error.WrongStage, "echo out of order"),
            1 => try expectErr(p.round2(&w.a.ec), error.WrongStage, "round2 out of order"),
            2 => try expectErr(p.round3(&w.a.r2, &proofs, &uni), error.WrongStage, "round3 out of order"),
            else => {
                var bc: [n]sr.Round3Broadcast = undefined;
                var un: [n]sr.Round3Unicast = undefined;
                for (0..n) |j| {
                    bc[j] = .{ .sch_proofs = &w.a.proofs[j] };
                    un[j] = w.a.unis[j][self.i];
                }
                try expectErr(p.finish(&bc, &un, &out), error.WrongStage, "finish out of order");
            },
        }
        try need(p.stage == stage and p.blame == blame, "a wrong-stage call moved the party");
        try need(proofs[0][0] == 0xab and uni[0].c[0] == 0xab, "a wrong-stage call wrote its output");
        try need(sentinelUntouched(&out), "a wrong-stage finish wrote out");
    }

    /// Every entry point but the one that fits the current stage.
    fn wrongCalls(self: Probe, p: *sr.Party) !void {
        const right: ?usize = switch (p.stage) {
            .round1 => 0,
            .echoed => 1,
            .decommitted => 2,
            .sent => 3,
            .done, .failed => null,
        };
        for (0..4) |k| if (right == null or right.? != k) try self.wrongCall(p, k);
    }

    pub fn secretsWiped(p: *const sr.Party) bool {
        return allZero(&p.x) and allZero(std.mem.sliceAsBytes(p.y)) and allZero(std.mem.sliceAsBytes(p.coefs)) and
            allZero(std.mem.sliceAsBytes(p.tau));
    }

    /// An abort: failed, wiped, blame as expected, every entry point `WrongStage`.
    fn terminal(self: Probe, p: *sr.Party, blame: Blame, what: []const u8) !void {
        try need(p.stage == .failed, what);
        try need(p.blame == blame, what);
        try need(secretsWiped(p), "secrets not wiped after an abort");
        try self.wrongCalls(p);
        try need(p.blame == blame and p.stage == .failed, "blame moved after an abort");
        Mark.mark(.terminal);
    }
};

pub fn sentinel() CoreKeyShare {
    return .{ .allocator = testing.allocator, .i = 0xbeef, .t = 0xcafe, .shared_public_key = @splat(0xa5), .public_shares = &.{}, .x = @splat(0x5a), .chain_code = null };
}

pub fn sentinelUntouched(o: *const CoreKeyShare) bool {
    return o.i == 0xbeef and o.t == 0xcafe and o.public_shares.len == 0 and o.x[0] == 0x5a and
        o.shared_public_key[0] == 0xa5 and o.chain_code == null;
}

// ── the harness ──────────────────────────────────────────────────────────────────────

pub fn harness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const w = try world();
    const i: usize = src.index(n);
    const pr: Probe = .{ .w = w, .i = i };
    // which phases are damaged, which call gets a wrong-length slice first, wrong-order calls
    const dmg_r1 = src.index(3) == 0;
    const forge = src.index(2) == 0; // a consistent forgery of a round-1 commitment
    const dmg_echo = src.index(3) == 0;
    const dmg_dec = src.index(3) == 0;
    const dmg_fin = src.index(2) == 0;
    const len_at = src.index(7); // 0..3 a call, else none
    const misuse = src.index(3) == 0;
    var caller_error = false;

    var p: sr.Party = undefined;
    {
        var prng = std.Random.DefaultPrng.init(World.seed_a + i);
        try sr.Party.init(gpa, &w.old[i], World.sid_a, prng.random(), &p);
    }
    defer p.deinit();
    try need(std.mem.eql(u8, &p.round1().commitment, &w.a.r1[i].commitment), "the replayed receiver's round 1 differs from the honest run");

    // ── round 1 → echo ────────────────────────────────────────────────────────────
    var r1_in: [max_slots]sr.Round1 = undefined;
    @memcpy(r1_in[0..n], &w.a.r1);
    r1_in[n] = .{ .commitment = @splat(0xee) };
    var replay = false;
    if (dmg_r1) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        switch (src.index(4)) {
            0 => flipByte(S, src, &r1_in[j].commitment),
            1 => r1_in[j] = w.a.r1[otherParty(S, src, j)],
            2 => {
                r1_in[j] = w.b.r1[j];
                replay = replay or j != i;
            },
            else => r1_in[j].commitment = @splat(0),
        }
    };
    var d1: Blame = 0;
    for (0..n) |j| if (j != i and !hashEql(r1_in[j].commitment, w.a.r1[j].commitment)) {
        d1 |= protocol.bit(j);
    };
    if (misuse) try pr.wrongCalls(&p);
    if (len_at == 0) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| try expectErr(p.echo(r1_in[0..l]), error.InvalidInput, "echo with a wrong-length slice");
        try need(p.stage == .round1, "InvalidInput moved the stage");
        caller_error = true;
    }
    const e = try p.echo(r1_in[0..n]);
    try need(p.stage == .echoed, "echo did not advance");
    try need(hashEql(e.hash, w.a.ec[i].hash) == (d1 == 0), "the echo hash does not follow the peers' commitments");

    // ── echo → round 2 ────────────────────────────────────────────────────────────
    var ec_in: [max_slots]sr.Echo = undefined;
    const consistent = forge and d1 != 0;
    for (0..n) |j| ec_in[j] = if (consistent) e else w.a.ec[j];
    ec_in[n] = .{ .hash = @splat(0xee) };
    if (dmg_echo) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        switch (src.index(4)) {
            0 => flipByte(S, src, &ec_in[j].hash),
            1 => ec_in[j] = w.a.ec[otherParty(S, src, j)],
            2 => {
                ec_in[j] = w.b.ec[j];
                replay = replay or j != i;
            },
            else => ec_in[j].hash = @splat(0),
        }
    };
    var b2: Blame = 0;
    for (0..n) |j| if (j != i and !hashEql(ec_in[j].hash, e.hash)) {
        b2 |= protocol.bit(j);
    };
    if (d1 == 0 and !dmg_echo) try need(b2 == 0, "an honest echo set differs from the receiver's");
    if (d1 != 0 and !consistent and !dmg_echo) try need(b2 == peers_of[i], "a commitment seen differently must split every honest echo");
    if (misuse) try pr.wrongCalls(&p);
    if (len_at == 1) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| try expectErr(p.round2(ec_in[0..l]), error.InvalidInput, "round2 with a wrong-length slice");
        try need(p.stage == .echoed, "InvalidInput moved the stage");
        caller_error = true;
    }
    if (b2 != 0) {
        try expectErr(p.round2(ec_in[0..n]), error.Round1NotReliable, "a split echo");
        try pr.terminal(&p, b2, "round2 blame");
        if (replay) Mark.mark(.replay_refused) else Mark.mark(.echo_refused);
        return;
    }
    const own_r2 = try p.round2(ec_in[0..n]);
    try need(Dec.of(own_r2).same(&Dec.of(w.a.r2[i])), "the receiver's decommitment differs from the honest one");

    // ── round 2 → round 3 ─────────────────────────────────────────────────────────
    var decs: [max_slots]Dec = undefined;
    var honest_dec: [n]Dec = undefined;
    for (0..n) |j| {
        honest_dec[j] = Dec.of(w.a.r2[j]);
        decs[j] = honest_dec[j];
    }
    decs[n] = Dec.of(w.a.r2[0]);
    if (dmg_dec) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        const d = &decs[j];
        switch (src.index(10)) {
            0 => flipByte(S, src, &d.rid),
            1 => flipByte(S, src, std.mem.sliceAsBytes(d.s[0..@max(d.sl, 1)])),
            2 => flipByte(S, src, std.mem.sliceAsBytes(d.y[0..@max(d.yl, 1)])),
            3 => flipByte(S, src, std.mem.sliceAsBytes(d.a[0..@max(d.al, 1)])),
            4 => flipByte(S, src, &d.decommit),
            5 => switch (src.index(3)) { // a list of the wrong length
                0 => d.sl = if (src.index(2) == 0) 0 else d.s.len,
                1 => d.yl = switch (src.index(3)) {
                    0 => 0,
                    1 => @max(d.yl, 1) - 1,
                    else => @min(d.yl + 1, d.y.len),
                },
                else => d.al = if (src.index(2) == 0) 0 else d.a.len,
            },
            6 => decs[j] = honest_dec[otherParty(S, src, j)], // another sender's decommitment
            7 => {
                decs[j] = Dec.of(w.b.r2[j]); // the same sender, another session
                replay = replay or j != i;
            },
            8 => { // a point that does not decode
                const which = src.index(3);
                const pt: *[33]u8 = switch (which) {
                    0 => &d.s[0],
                    1 => &d.y[src.index(@max(d.yl, 1))],
                    else => &d.a[0],
                };
                pt[0] = if (src.index(2) == 0) 0x05 else 0x02;
                pt[1 + src.index(32)] ^= 0xff;
            },
            else => d.rid = honest_dec[otherParty(S, src, j)].rid, // one field of another sender
        }
    };
    var b3: Blame = 0;
    for (0..n) |j| if (j != i and (!decs[j].same(&honest_dec[j]) or !hashEql(r1_in[j].commitment, w.a.r1[j].commitment))) {
        b3 |= protocol.bit(j);
    };
    var views: [max_slots]sr.Round2 = undefined;
    for (decs[0..max_slots], &views) |*d, *v| v.* = d.view();
    var proofs: [tm1][32]u8 = @splat(@splat(0xab));
    var uni: [max_slots]sr.Round3Unicast = @splat(.{ .c = @splat(0xab) });
    if (misuse) try pr.wrongCalls(&p);
    if (len_at == 2) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| try expectErr(p.round3(views[0..l], &proofs, uni[0..n]), error.InvalidInput, "round3 with wrong-length decommitments");
        try expectErr(p.round3(views[0..n], &proofs, uni[0 .. n - 1]), error.InvalidInput, "round3 with a short unicast buffer");
        try expectErr(p.round3(views[0..n], &proofs, uni[0 .. n + 1]), error.InvalidInput, "round3 with a long unicast buffer");
        var no_proofs: [tm1 + 1][32]u8 = undefined;
        try expectErr(p.round3(views[0..n], &no_proofs, uni[0..n]), error.InvalidInput, "round3 with too many proof slots");
        try expectErr(p.round3(views[0..n], proofs[0..0], uni[0..n]), error.InvalidInput, "round3 with no proof slot");
        try need(p.stage == .decommitted, "InvalidInput moved the stage");
        caller_error = true;
    }
    if (b3 != 0) {
        try expectErr(p.round3(views[0..n], &proofs, uni[0..n]), error.InvalidDecommitment, "a damaged decommitment");
        try pr.terminal(&p, b3, "round3 blame");
        if (replay) Mark.mark(.replay_refused) else if (d1 != 0) Mark.mark(.decommit_late) else Mark.mark(.decommit_refused);
        return;
    }
    try p.round3(views[0..n], &proofs, uni[0..n]);
    try need(p.stage == .sent, "round3 did not advance");
    try need(std.mem.eql(u8, std.mem.sliceAsBytes(&proofs), std.mem.sliceAsBytes(&w.a.proofs[i])), "round3 proofs differ from the honest run");
    for (0..n) |j| {
        if (j == i) {
            try need(hashEql(uni[j].c, @splat(0xab)), "round3 wrote the own unicast slot");
        } else try need(hashEql(uni[j].c, w.a.unis[i][j].c), "round3 masked share differs from the honest run");
    }

    // ── round 3 → finish ──────────────────────────────────────────────────────────
    var bcs: [max_slots]Bc = undefined;
    var uns: [max_slots]sr.Round3Unicast = undefined;
    var honest_bc: [n]Bc = undefined;
    for (0..n) |j| {
        honest_bc[j] = Bc.of(&w.a.proofs[j]);
        bcs[j] = honest_bc[j];
        uns[j] = w.a.unis[j][i];
    }
    bcs[n] = Bc.of(&w.a.proofs[0]);
    uns[n] = .{ .c = @splat(0xee) };
    if (dmg_fin) for (0..1 + src.index(3)) |_| {
        const j = src.index(n);
        switch (src.index(10)) {
            0 => flipByte(S, src, &uns[j].c),
            1 => flipByte(S, src, std.mem.sliceAsBytes(bcs[j].p[0..@max(bcs[j].l, 1)])),
            2 => bcs[j].l = switch (src.index(3)) { // the wrong number of proofs
                0 => 0,
                1 => tm1 + 1,
                else => tm1 + 2,
            },
            3 => uns[j] = w.a.unis[otherParty(S, src, j)][i], // another sender's message to me
            4 => { // the message j sent to another recipient
                var k = src.index(n);
                while (k == j or k == i) k = (k + 1) % n;
                uns[j] = w.a.unis[j][k];
            },
            5 => {
                uns[j] = w.b.unis[j][i]; // the same pair, another session
                replay = replay or j != i;
            },
            6 => bcs[j] = honest_bc[otherParty(S, src, j)],
            7 => {
                bcs[j] = Bc.of(&w.b.proofs[j]);
                replay = replay or j != i;
            },
            8 => uns[j].c = @splat(0xff), // not a canonical scalar
            else => bcs[j].p[0] = @splat(0xff),
        }
    };
    var bu: Blame = 0;
    var bb: Blame = 0;
    for (0..n) |j| if (j != i) {
        if (!hashEql(uns[j].c, w.a.unis[j][i].c)) bu |= protocol.bit(j);
        if (!bcs[j].same(&honest_bc[j])) bb |= protocol.bit(j);
    };
    var bviews: [max_slots]sr.Round3Broadcast = undefined;
    for (bcs[0..max_slots], &bviews) |*b, *v| v.* = b.view();
    var out = sentinel();
    if (misuse) try pr.wrongCalls(&p);
    if (len_at == 3) {
        for ([_]usize{ 0, n - 1, n + 1 }) |l| {
            try expectErr(p.finish(bviews[0..l], uns[0..n], &out), error.InvalidInput, "finish with wrong-length broadcasts");
            try expectErr(p.finish(bviews[0..n], uns[0..l], &out), error.InvalidInput, "finish with wrong-length unicasts");
        }
        try need(p.stage == .sent and sentinelUntouched(&out), "InvalidInput moved the stage or wrote out");
        caller_error = true;
    }
    if (bu != 0 or bb != 0) {
        if (bu != 0) {
            try expectErr(p.finish(bviews[0..n], uns[0..n], &out), error.InvalidMaskedShare, "a damaged masked share");
            try pr.terminal(&p, bu, "finish masked-share blame");
            if (replay) Mark.mark(.replay_refused) else Mark.mark(.masked_refused);
        } else {
            try expectErr(p.finish(bviews[0..n], uns[0..n], &out), error.InvalidSchnorrProof, "a damaged Schnorr proof");
            try pr.terminal(&p, bb, "finish proof blame");
            if (replay) Mark.mark(.replay_refused) else Mark.mark(.proof_refused);
        }
        try need(sentinelUntouched(&out), "a refused finish wrote out");
        return;
    }

    // ── success: exactly the honest result ────────────────────────────────────────
    const rid = try p.finish(bviews[0..n], uns[0..n], &out);
    defer out.deinit();
    const h = &w.a.out[i];
    try need(hashEql(rid, w.a.rids[i]), "rid differs from the honest run");
    try need(hashEql(out.x, h.x) and out.i == h.i and out.t == h.t, "share differs from the honest run");
    try need(std.mem.eql(u8, &out.shared_public_key, &h.shared_public_key), "key moved");
    try need(std.mem.eql(u8, std.mem.sliceAsBytes(out.public_shares), std.mem.sliceAsBytes(h.public_shares)), "public table differs from the honest run");
    try need(std.meta.eql(out.chain_code, h.chain_code), "chain code moved");
    try out.validate();
    try need(p.stage == .done and Probe.secretsWiped(&p), "finish left the party live or unwiped");
    var ptrs = [_]*const CoreKeyShare{ &out, &w.a.out[(i + 1) % n] };
    var sk: [32]u8 = undefined;
    try spof.reconstructSecretKey(&ptrs, &sk);
    try pr.wrongCalls(&p);
    if (caller_error) Mark.mark(.caller_error);
    if (misuse) Mark.mark(.wrong_stage);
    if (dmg_r1 or dmg_echo or dmg_dec or dmg_fin) Mark.mark(.ignored_damage) else Mark.mark(.honest);
}

fn smithRefreshShares(_: void, smith: *testing.Smith) !void {
    try harness(testing.Smith, smith, testing.allocator);
}

/// Seeds run in every test run. Cost per seed: see the test below.
const seeds = 300;

test "fuzz driver: TECDSA_FUZZ (refresh shares party)" {
    // Per input: one receiver rebuilt (init + the rounds), a few ms in ReleaseSafe.
    try fuzz_driver.run(harness, .{ .prefix = "TECDSA_FUZZ", .name = "tecdsa-refresh-shares", .scale = 10 });
}

test "fuzz harness: refresh shares party, seeds in every test run, reaches every outcome" {
    try Mark.reach(harness, "tecdsa-refresh-shares", seeds);
}

test "fuzz: refresh.shares.Party on damaged peer messages never panics and never accepts a change" {
    var zero: [8]u8 = @splat(0);
    try testing.fuzz({}, smithRefreshShares, .{ .corpus = &.{&zero} });
}
