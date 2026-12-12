// SPDX-License-Identifier: MIT

//! `refresh.Party` and `reshare.Party` end to end, in lockstep: the refreshed / reshared
//! shares with their new aux info SIGN with `sim` under the unchanged key; old and new
//! shares do not mix; a reused modulus is refused with the right blame; aborts are final.
//! Primes: the six parties' pregenerated safe primes of `testdata/shapes.json` (the
//! oracle's `tools/cggmp24/primes.json`), so a test can give a party old AND fresh primes.
//! Aux info runs on 3072-bit moduli: these tests take tens of seconds.

const std = @import("std");
const aux_info = @import("aux_info.zig");
const protocol = @import("protocol.zig");
const signing = @import("signing.zig");
const spof = @import("spof.zig");
const Sim = @import("sim.zig").Sim;
const presig_store = @import("presig_store.zig");
const sr = @import("share_refresh.zig");
const er = @import("refresh.zig");
const ers = @import("reshare.zig");
const feldman = @import("reshare_feldman.zig");
const Int = @import("num.zig").Int;
const Shapes = @import("shapes_test.zig").Shapes;
const pt = @import("protocol_test.zig");
const testing = std.testing;
const CoreKeyShare = protocol.CoreKeyShare;
const AuxInfo = protocol.AuxInfo;
const Primes = aux_info.Primes;

const max_n = 6;
const message = "zig-libs threshold_ecdsa refresh_reshare_test";

fn loadPrimes(out: []Primes, first: usize) !void {
    var d = try Shapes.committed(testing.allocator);
    defer d.deinit();
    for (out, first..) |*p, k| p.* = pt.primes(d.root(), k);
}

/// A trusted-dealer key with aux info from primes `first..first+n` (hd: chain code).
const Key = struct {
    shares: [max_n]CoreKeyShare = undefined,
    aux: [max_n]AuxInfo = undefined,
    primes: [max_n]Primes = undefined,
    n: usize = 0,

    fn deal(k: *Key, n: u16, t: u16, first: usize, seed: u64) !void {
        try loadPrimes(k.primes[0..n], first);
        var prng = std.Random.DefaultPrng.init(seed);
        const dealer: spof.TrustedDealer = .{ .n = n, .t = t, .hd_wallet = true };
        try dealer.generateKeyShares(testing.allocator, k.primes[0..n], prng.random(), k.shares[0..n], k.aux[0..n]);
        k.n = n;
    }

    fn deinit(k: *Key) void {
        for (k.shares[0..k.n]) |*s| s.deinit();
        for (k.aux[0..k.n]) |*a| a.deinit();
        for (k.primes[0..k.n]) |*p| p.wipe();
    }
};

fn secretOf(shares: []const CoreKeyShare) ![32]u8 {
    var ptrs: [max_n]*const CoreKeyShare = undefined;
    for (shares, 0..) |*s, k| ptrs[k] = s;
    var sk: [32]u8 = undefined;
    try spof.reconstructSecretKey(ptrs[0..shares.len], &sk);
    return sk;
}

/// Signs with `sim` and verifies under `pk`.
fn expectSigns(sid: []const u8, signers: []const u16, shares: []const CoreKeyShare, aux: []const AuxInfo, pk: *const [33]u8) !void {
    var prng = std.Random.DefaultPrng.init(0x51_6e);
    var sim: Sim = .{ .allocator = testing.allocator, .random = prng.random() };
    const data: signing.AnyDataToSign = .{ .data = signing.DataToSign.digest(message) };
    const sig = try sim.sign(sid, signers, shares, aux, data, .{});
    try testing.expect(signing.verify(pk, data, &sig));
}

/// A signing run that must fail (shares of two generations).
fn expectNoSignature(sid: []const u8, signers: []const u16, shares: []const CoreKeyShare, aux: []const AuxInfo) !void {
    var prng = std.Random.DefaultPrng.init(0x51_6f);
    var sim: Sim = .{ .allocator = testing.allocator, .random = prng.random() };
    const data: signing.AnyDataToSign = .{ .data = signing.DataToSign.digest(message) };
    if (sim.sign(sid, signers, shares, aux, data, .{})) |_| return error.TestUnexpectedResult else |_| {}
    try testing.expect(sim.failure != null);
}

fn isOldModulus(old: *const AuxInfo, m: *const Int) bool {
    for (old.n) |*x| if (x.eql(m)) return true;
    for (old.pedersen) |*p| if (p.hat_n.eql(m)) return true;
    return false;
}

// ── refresh.Party ─────────────────────────────────────────────────────────────────────

/// Every party of a refresh in lockstep, up to and including round 2.
const RefreshRun = struct {
    parties: [max_n]er.Party = undefined,
    inited: usize = 0,
    n: usize,
    r1: [max_n]er.Round1 = undefined,
    ec: [max_n]er.Echo = undefined,
    r2: [max_n]er.Round2 = undefined,

    fn deinit(r: *RefreshRun) void {
        for (r.parties[0..r.inited]) |*p| p.deinit();
    }

    fn start(r: *RefreshRun, key: *const Key, fresh: []const Primes, sid: []const u8, random: std.Random) !void {
        for (r.parties[0..r.n], 0..) |*p, i| {
            try er.Party.init(testing.allocator, &key.shares[i], &key.aux[i], &fresh[i], sid, random, p);
            r.inited += 1;
        }
        for (r.parties[0..r.n], r.r1[0..r.n]) |*p, *m| m.* = p.round1();
    }

    fn echoAndDecommit(r: *RefreshRun) !void {
        for (r.parties[0..r.n], r.ec[0..r.n]) |*p, *m| m.* = try p.echo(r.r1[0..r.n]);
        for (r.parties[0..r.n], r.r2[0..r.n]) |*p, *m| m.* = try p.round2(r.ec[0..r.n]);
    }

    /// Rounds 3 and finish; outputs to `out_s`, `out_a`, every party's rid to `rids`.
    fn finish(r: *RefreshRun, random: std.Random, out_s: []CoreKeyShare, out_a: []AuxInfo, rids: [][32]u8) !void {
        const n = r.n;
        const t: usize = r.parties[0].t;
        const a = testing.allocator;
        var proofs: [max_n][max_n][32]u8 = undefined;
        var unis: [max_n][max_n]sr.Round3Unicast = undefined;
        // aux3[from * n + to]
        const aux3 = try a.alloc(aux_info.Round3, n * n);
        defer a.free(aux3);
        var ptrs: [max_n]*aux_info.Round3 = undefined;
        for (r.parties[0..n], 0..) |*p, i| {
            for (ptrs[0..n], 0..) |*o, k| o.* = &aux3[i * n + k];
            try p.round3(r.r2[0..n], random, proofs[i][0 .. t - 1], unis[i][0..n], ptrs[0..n]);
        }
        var done: usize = 0;
        errdefer for (out_s[0..done], out_a[0..done]) |*s, *x| {
            s.deinit();
            x.deinit();
        };
        for (r.parties[0..n], 0..) |*p, i| {
            var b: [max_n]sr.Round3Broadcast = undefined;
            var u: [max_n]sr.Round3Unicast = undefined;
            var recv: [max_n]*const aux_info.Round3 = undefined;
            for (0..n) |j| {
                b[j] = .{ .sch_proofs = proofs[j][0 .. t - 1] };
                u[j] = unis[j][i];
                recv[j] = &aux3[j * n + i];
            }
            rids[i] = try p.finish(b[0..n], u[0..n], recv[0..n], &out_s[i], &out_a[i]);
            done += 1;
            try testing.expectEqual(er.Stage.done, p.stage);
            try testing.expect(p.aux.p.isZero() and p.aux.q.isZero());
        }
    }
};

/// Refresh a dealt `(t, n)` key (old primes `0..n`) with fresh primes `n..2n`, check the
/// outputs, sign with signers `signers` and refuse a mix.
fn refreshShape(comptime n: u16, t: u16, signers: []const u16) !void {
    const alloc = testing.allocator;
    var key: Key = .{};
    try key.deal(n, t, 0, @as(u64, 0x7e_f000) + n);
    defer key.deinit();
    var fresh: [n]Primes = undefined;
    try loadPrimes(&fresh, n);
    defer for (&fresh) |*p| p.wipe();

    var prng = std.Random.DefaultPrng.init(@as(u64, 0x7e_f100) + n);
    var run: RefreshRun = .{ .n = n };
    defer run.deinit();
    try run.start(&key, &fresh, "zig-libs dkg ecdsa_test: refresh", prng.random());
    try run.echoAndDecommit();
    var new_s: [n]CoreKeyShare = undefined;
    var new_a: [n]AuxInfo = undefined;
    var rids: [n][32]u8 = undefined;
    try run.finish(prng.random(), &new_s, &new_a, &rids);
    defer for (&new_s, &new_a) |*s, *x| {
        s.deinit();
        x.deinit();
    };

    const pk = &key.shares[0].shared_public_key;
    for (&new_s, &new_a, 0..) |*s, *x, i| {
        try s.validate();
        try x.validate();
        try testing.expectEqualSlices(u8, pk, &s.shared_public_key);
        try testing.expectEqualSlices(u8, &key.shares[0].chain_code.?, &s.chain_code.?);
        try testing.expectEqual(t, s.t);
        try testing.expect(!std.mem.eql(u8, &key.shares[i].x, &s.x));
        try testing.expect(!std.mem.eql(u8, &key.shares[i].public_shares[i], &s.public_shares[i]));
        try testing.expectEqualSlices(u8, &rids[0], &rids[i]);
        // the new aux info is the fresh primes', and no modulus is an old one
        try testing.expect(x.n[i].eql(&fresh[i].p.mul(&fresh[i].q)));
        for (x.n, x.pedersen) |*m, *pp| {
            try testing.expect(!isOldModulus(&key.aux[0], m));
            try testing.expect(!isOldModulus(&key.aux[0], &pp.hat_n));
        }
        // presignatures bound to the old epoch are refused after the refresh
        try testing.expect(!std.mem.eql(u8, &presig_store.keyEpoch(&key.shares[i]), &presig_store.keyEpoch(s)));
    }
    try testing.expectEqualSlices(u8, &(try secretOf(key.shares[0..n])), &(try secretOf(&new_s)));
    var mix: [n]CoreKeyShare = new_s;
    mix[0] = key.shares[0];
    try testing.expectError(error.DifferentKeyShares, secretOf(&mix));

    try expectSigns("zig-libs dkg ecdsa_test: sign after refresh", signers, &new_s, &new_a, pk);
    try expectNoSignature("zig-libs dkg ecdsa_test: old with new", signers, &mix, &new_a);
    _ = alloc;
}

test "refresh.Party (2,3): new shares and aux info sign under the same key; old and new do not mix" {
    try refreshShape(3, 2, &.{ 2, 0 });
}

test "refresh.Party (2,2): new shares and aux info sign under the same key" {
    try refreshShape(2, 2, &.{ 1, 0 });
}

test "refresh.Party: own reused primes or moduli are refused at init" {
    const alloc = testing.allocator;
    var key: Key = .{};
    try key.deal(2, 2, 0, 0x7e_f200);
    defer key.deinit();
    var fresh: [2]Primes = undefined;
    try loadPrimes(&fresh, 2);
    defer for (&fresh) |*p| p.wipe();
    var prng = std.Random.DefaultPrng.init(1);
    var p: er.Party = undefined;
    // the old primes again (same N, N̂)
    try testing.expectError(error.ReusedModulus, er.Party.init(alloc, &key.shares[0], &key.aux[0], &key.primes[0], "sid", prng.random(), &p));
    // another old party's moduli
    try testing.expectError(error.ReusedModulus, er.Party.init(alloc, &key.shares[0], &key.aux[0], &key.primes[1], "sid", prng.random(), &p));
    // one old Paillier prime in a new modulus
    var half = fresh[0];
    half.q = key.primes[0].q;
    try testing.expectError(error.ReusedModulus, er.Party.init(alloc, &key.shares[0], &key.aux[0], &half, "sid", prng.random(), &p));
    // aux info of another committee size
    var other: Key = .{};
    try other.deal(3, 2, 3, 0x7e_f201);
    defer other.deinit();
    try testing.expectError(error.InvalidInput, er.Party.init(alloc, &key.shares[0], &other.aux[0], &fresh[0], "sid", prng.random(), &p));
}

test "refresh.Party: a peer presenting an old modulus is blamed (ReusedModulus); the abort is final" {
    const alloc = testing.allocator;
    var key: Key = .{};
    try key.deal(3, 2, 0, 0x7e_f300);
    defer key.deinit();
    var fresh: [3]Primes = undefined;
    try loadPrimes(&fresh, 3);
    defer for (&fresh) |*p| p.wipe();
    var prng = std.Random.DefaultPrng.init(0x7e_f301);
    const random = prng.random();
    var run: RefreshRun = .{ .n = 3 };
    defer run.deinit();
    try run.start(&key, &fresh, "zig-libs dkg ecdsa_test: reuse", random);

    // party 1 cheats: its aux part runs on its OLD primes, under the same derived id
    const m = 1;
    var evil: aux_info.Party = undefined;
    try aux_info.Party.init(alloc, m, 3, run.parties[m].aux_sid, &key.primes[m], random, &evil);
    defer evil.deinit();
    run.r1[m].aux = evil.round1();
    for (run.parties[0..3], run.ec[0..3]) |*p, *e| e.* = try p.echo(run.r1[0..3]);
    var aux_r1: [3]aux_info.Round1 = undefined;
    for (&aux_r1, run.r1[0..3]) |*x, r| x.* = r.aux;
    run.ec[m].aux = try evil.echo(&aux_r1);
    for (run.parties[0..3], run.r2[0..3], 0..) |*p, *d, i| {
        if (i != m) d.* = try p.round2(run.ec[0..3]);
    }
    var aux_e: [3]aux_info.Echo = undefined;
    for (&aux_e, run.ec[0..3]) |*x, e| x.* = e.aux;
    run.r2[m] = .{ .share = run.r2[0].share, .aux = try evil.round2(&aux_e) };
    // party 1's share decommitment: its honest one (built without calling round2 twice)
    run.r2[m].share = run.parties[m].share.own;

    for ([_]usize{ 0, 2 }) |i| {
        const p = &run.parties[i];
        var proofs: [1][32]u8 = @splat(@splat(0xab));
        var unis: [3]sr.Round3Unicast = undefined;
        var outs: [3]aux_info.Round3 = undefined;
        const ptrs = [_]*aux_info.Round3{ &outs[0], &outs[1], &outs[2] };
        try testing.expectError(error.ReusedModulus, p.round3(run.r2[0..3], random, &proofs, &unis, &ptrs));
        // checked before the share part's round 3: no proof was written
        try testing.expect(std.mem.allEqual(u8, &proofs[0], 0xab));
        try testing.expectEqual(protocol.bit(m), p.blame);
        try testing.expectEqual(er.Part.reused_modulus, p.failed_part.?);
        try testing.expectEqual(er.Stage.failed, p.stage);
        // final: secrets wiped, nothing can be retried
        try testing.expect(std.mem.allEqual(u8, &p.share.x, 0));
        try testing.expect(p.aux.p.isZero() and p.aux.q.isZero());
        try testing.expectError(error.WrongStage, p.round3(run.r2[0..3], random, &proofs, &unis, &ptrs));
        var s: CoreKeyShare = undefined;
        var x: AuxInfo = undefined;
        try testing.expectError(error.WrongStage, p.finish(&.{}, &.{}, &.{}, &s, &x));
    }
}

test "refresh.Party: a bent echo aborts with the share part blamed; caller errors keep the stage" {
    var key: Key = .{};
    try key.deal(2, 2, 0, 0x7e_f400);
    defer key.deinit();
    var fresh: [2]Primes = undefined;
    try loadPrimes(&fresh, 2);
    defer for (&fresh) |*p| p.wipe();
    var prng = std.Random.DefaultPrng.init(0x7e_f401);
    var run: RefreshRun = .{ .n = 2 };
    defer run.deinit();
    try run.start(&key, &fresh, "zig-libs dkg ecdsa_test: echo", prng.random());
    const p = &run.parties[0];
    try testing.expectError(error.WrongStage, p.round2(&.{}));
    try testing.expectError(error.InvalidInput, p.echo(run.r1[0..1]));
    try testing.expectEqual(er.Stage.round1, p.stage);
    for (run.parties[0..2], run.ec[0..2]) |*q, *e| e.* = try q.echo(run.r1[0..2]);
    run.ec[1].aux.hash[0] ^= 1;
    try testing.expectError(error.Round1NotReliable, p.round2(run.ec[0..2]));
    try testing.expectEqual(er.Part.aux_info, p.failed_part.?);
    try testing.expectEqual(protocol.bit(1), p.blame);
    try testing.expectEqual(sr.Stage.failed, p.share.stage);
    try testing.expectError(error.WrongStage, p.round2(run.ec[0..2]));
}

// ── reshare.Party ─────────────────────────────────────────────────────────────────────

/// A process: its old index (dealer) and/or new index.
const Proc = struct { old: ?u16 = null, new: ?u16 = null };

const ReshareRun = struct {
    procs: []const Proc,
    xs: [max_n + 4]ers.Party = undefined,
    inited: usize = 0,
    old_n: usize,
    new_n: usize,
    /// shares[old][new]
    shares: [max_n][max_n]feldman.DealtShare = undefined,
    dealings: [max_n]feldman.Dealing = @splat(.{ .commitments = &.{} }),
    aux_r1: [max_n]aux_info.Round1 = undefined,
    ec: [max_n]aux_info.Echo = undefined,
    r2: [max_n]*const aux_info.Round2 = undefined,
    conf: [max_n]?ers.Confirmation = @splat(null),

    fn deinit(r: *ReshareRun) void {
        for (r.xs[0..r.inited]) |*x| x.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&r.shares));
    }

    fn start(r: *ReshareRun, params: *const ers.Params, sid: []const u8, old: []const CoreKeyShare, primes: []const Primes, random: std.Random) !void {
        for (r.procs, r.xs[0..r.procs.len]) |pr, *x| {
            const seat: ?ers.NewSeat = if (pr.new) |j| .{ .index = j, .primes = &primes[j] } else null;
            try ers.Party.init(testing.allocator, params, sid, if (pr.old) |i| &old[i] else null, seat, random, x);
            r.inited += 1;
        }
        for (r.procs, r.xs[0..r.procs.len]) |pr, *x| {
            var out: [max_n]feldman.DealtShare = undefined;
            const m = try x.round1(if (pr.old != null) out[0..r.new_n] else &.{});
            if (pr.old) |i| {
                r.dealings[i] = m.dealing.?;
                r.shares[i] = out;
            } else try testing.expect(m.dealing == null);
            if (pr.new) |j| r.aux_r1[j] = m.aux.? else try testing.expect(m.aux == null);
        }
    }

    fn proc(r: *ReshareRun, comptime role: enum { new }, j: usize) *ers.Party {
        _ = role;
        for (r.procs, 0..) |pr, k| if (pr.new) |x| if (x == j) return &r.xs[k];
        unreachable;
    }

    fn auxRounds(r: *ReshareRun) !void {
        for (0..r.new_n) |j| r.ec[j] = try r.proc(.new, j).echo(r.aux_r1[0..r.new_n]);
        for (0..r.new_n) |j| r.r2[j] = try r.proc(.new, j).round2(r.ec[0..r.new_n]);
    }

    fn finish(r: *ReshareRun, random: std.Random) !void {
        const nn = r.new_n;
        const a = testing.allocator;
        const aux3 = try a.alloc(aux_info.Round3, nn * nn);
        defer a.free(aux3);
        var ptrs: [max_n]*aux_info.Round3 = undefined;
        for (0..nn) |j| {
            for (ptrs[0..nn], 0..) |*o, k| o.* = &aux3[j * nn + k];
            try r.proc(.new, j).round3(r.r2[0..nn], random, ptrs[0..nn]);
        }
        for (r.procs, r.xs[0..r.procs.len]) |pr, *x| {
            if (pr.new) |j| {
                var mine: [max_n]feldman.DealtShare = undefined;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&mine));
                for (0..r.old_n) |i| mine[i] = r.shares[i][j];
                var recv: [max_n]*const aux_info.Round3 = undefined;
                for (0..nn) |k| recv[k] = &aux3[k * nn + j];
                r.conf[j] = (try x.finish(r.dealings[0..r.old_n], mine[0..r.old_n], recv[0..nn])).?;
            } else {
                try testing.expect(try x.finish(r.dealings[0..r.old_n], &.{}, &.{}) == null);
            }
        }
    }
};

test "reshare.Party (3,5) → (2,3): old-only, both-role and new-only processes; the new committee signs" {
    const alloc = testing.allocator;
    var old: [5]CoreKeyShare = undefined;
    {
        var prng = std.Random.DefaultPrng.init(0x7e_5000);
        const dealer: spof.TrustedDealer = .{ .n = 5, .t = 3, .hd_wallet = true };
        try dealer.generateCoreShares(alloc, prng.random(), &old);
    }
    defer for (&old) |*s| s.deinit();
    var primes: [3]Primes = undefined;
    try loadPrimes(&primes, 0);
    defer for (&primes) |*p| p.wipe();

    const dealers = [_]u16{ 0, 2, 4 };
    const params: ers.Params = .{ .feldman = .{
        .old_t = 3,
        .old_public_shares = old[0].public_shares,
        .shared_public_key = old[0].shared_public_key,
        .chain_code = old[0].chain_code,
        .dealers = &dealers,
        .new_t = 2,
        .new_n = 3,
    } };
    const procs = [_]Proc{ .{ .old = 0 }, .{ .old = 2 }, .{ .old = 4, .new = 0 }, .{ .new = 1 }, .{ .new = 2 } };
    var run: ReshareRun = .{ .procs = &procs, .old_n = 5, .new_n = 3 };
    defer run.deinit();
    var prng = std.Random.DefaultPrng.init(0x7e_5001);
    try run.start(&params, "zig-libs dkg ecdsa_test: reshare", &old, &primes, prng.random());
    try run.auxRounds();
    try run.finish(prng.random());

    // process 1 (old 2) misses new party 1's confirmation: retryable, then the full set
    // confirms; process 0 (old 0) gets a bent one, with a null beside it: refused, nothing
    // lost, and the right set still confirms
    {
        var c = run.conf;
        c[1] = null;
        try testing.expectError(error.ConfirmationMissing, run.xs[1].confirm(c[0..3]));
        try testing.expectEqual(protocol.bit(1), run.xs[1].blame_new);
        try testing.expectEqual(ers.Stage.finished, run.xs[1].stage);
        try testing.expect(run.xs[1].failed_part == null);
        c[2] = null;
        try testing.expectError(error.ConfirmationMissing, run.xs[1].confirm(c[0..3]));
        try testing.expectEqual(protocol.bit(1) | protocol.bit(2), run.xs[1].blame_new);
        try run.xs[1].confirm(run.conf[0..3]);
        try testing.expectEqual(ers.Stage.done, run.xs[1].stage);
        try testing.expectEqual(@as(protocol.Blame, 0), run.xs[1].blame_new);
        c = run.conf;
        c[2].?.digest[0] ^= 1;
        c[1] = null;
        try testing.expectError(error.ConfirmationMismatch, run.xs[0].confirm(c[0..3]));
        try testing.expectEqual(protocol.bit(2), run.xs[0].blame_new);
        try testing.expect(run.xs[0].failed_part == null);
        try testing.expectEqual(ers.Stage.finished, run.xs[0].stage);
        try run.xs[0].confirm(run.conf[0..3]);
        try testing.expectEqual(ers.Stage.done, run.xs[0].stage);
        try testing.expectEqual(@as(protocol.Blame, 0), run.xs[0].blame_new);
    }
    // a malicious new party 2 sends the right digest to the dealers (which are `.done` now
    // and may erase) and a wrong one to new party 0: that party must keep its share
    {
        var c = run.conf;
        c[2].?.digest[0] ^= 1;
        try testing.expectError(error.ConfirmationMismatch, run.xs[2].confirm(c[0..3]));
        try testing.expectEqual(protocol.bit(2), run.xs[2].blame_new);
        try testing.expectEqual(ers.Stage.finished, run.xs[2].stage);
        try testing.expect(run.xs[2].new_share != null and run.xs[2].new_aux != null);
        var s0: CoreKeyShare = undefined;
        var a0: AuxInfo = undefined;
        try testing.expectError(error.WrongStage, run.xs[2].takeKeyShare(&s0, &a0));
    }
    // a new party missing a confirmation keeps its outputs until the full set arrives
    {
        var c = run.conf;
        c[0] = null;
        try testing.expectError(error.ConfirmationMissing, run.xs[3].confirm(c[0..3]));
        try testing.expect(run.xs[3].new_share != null and run.xs[3].new_aux != null);
        var s0: CoreKeyShare = undefined;
        var a0: AuxInfo = undefined;
        try testing.expectError(error.WrongStage, run.xs[3].takeKeyShare(&s0, &a0));
    }
    for (run.xs[2..5]) |*x| try x.confirm(run.conf[0..3]);

    var new_s: [3]CoreKeyShare = undefined;
    var new_a: [3]AuxInfo = undefined;
    for (run.xs[2..5], 0..) |*x, j| {
        try testing.expectEqual(ers.Stage.done, x.stage);
        try x.takeKeyShare(&new_s[j], &new_a[j]);
    }
    defer for (&new_s, &new_a) |*s, *x| {
        s.deinit();
        x.deinit();
    };
    var s2: CoreKeyShare = undefined;
    var a2: AuxInfo = undefined;
    try testing.expectError(error.WrongStage, run.xs[2].takeKeyShare(&s2, &a2));
    try testing.expectError(error.WrongStage, run.xs[0].takeKeyShare(&s2, &a2));

    const pk = &old[0].shared_public_key;
    for (&new_s, &new_a, 0..) |*s, *x, j| {
        try s.validate();
        try x.validate();
        try testing.expectEqual(@as(u16, @intCast(j)), s.i);
        try testing.expectEqual(@as(u16, 2), s.t);
        try testing.expectEqualSlices(u8, pk, &s.shared_public_key);
        try testing.expectEqualSlices(u8, &old[0].chain_code.?, &s.chain_code.?);
        try testing.expect(x.n[j].eql(&primes[j].p.mul(&primes[j].q)));
        try testing.expect(!std.mem.eql(u8, &presig_store.keyEpoch(&old[0]), &presig_store.keyEpoch(s)));
    }
    try testing.expectEqualSlices(u8, &(try secretOf(old[0..3])), &(try secretOf(new_s[0..2])));
    var mix: [3]CoreKeyShare = new_s;
    mix[0] = old[0];
    try testing.expectError(error.DifferentKeyShares, secretOf(mix[0..2]));
    try expectSigns("zig-libs dkg ecdsa_test: sign after reshare", &.{ 2, 0 }, &new_s, &new_a, pk);
}

test "reshare.Party: a new party presenting an old modulus is refused (own at init, a peer's blamed in round 3)" {
    const alloc = testing.allocator;
    var key: Key = .{};
    try key.deal(2, 2, 0, 0x7e_5100);
    defer key.deinit();
    var fresh: [2]Primes = undefined;
    try loadPrimes(&fresh, 2);
    defer for (&fresh) |*p| p.wipe();
    const dealers = [_]u16{ 0, 1 };
    const params: ers.Params = .{
        .feldman = .{
            .old_t = 2,
            .old_public_shares = key.shares[0].public_shares,
            .shared_public_key = key.shares[0].shared_public_key,
            .chain_code = key.shares[0].chain_code,
            .dealers = &dealers,
            .new_t = 2,
            .new_n = 2,
        },
        .old_moduli = ers.OldModuli.of(&key.aux[0]),
    };
    var prng = std.Random.DefaultPrng.init(0x7e_5101);
    const random = prng.random();
    var x: ers.Party = undefined;
    try testing.expectError(error.ReusedModulus, ers.Party.init(alloc, &params, "sid", null, .{ .index = 1, .primes = &key.primes[1] }, random, &x));
    try testing.expectError(error.InvalidInput, ers.Party.init(alloc, &params, "sid", null, null, random, &x));
    try testing.expectError(error.InvalidInput, ers.Party.init(alloc, &params, "sid", null, .{ .index = 2, .primes = &fresh[0] }, random, &x));
    // a both-role process with its old aux info: one of its own old Paillier primes in a
    // new modulus is refused, even when the committee's moduli are not configured
    {
        var no_moduli = params;
        no_moduli.old_moduli = null;
        var half = fresh[0];
        half.q = key.primes[0].q;
        const seat: ers.NewSeat = .{ .index = 0, .primes = &half, .old_aux = &key.aux[0] };
        try testing.expectError(error.ReusedModulus, ers.Party.init(alloc, &no_moduli, "sid", &key.shares[0], seat, random, &x));
    }

    // new party 1 cheats with the old party 1's primes, bypassing its own check
    const procs = [_]Proc{ .{ .old = 0 }, .{ .old = 1 }, .{ .new = 0 }, .{ .new = 1 } };
    var run: ReshareRun = .{ .procs = &procs, .old_n = 2, .new_n = 2 };
    defer run.deinit();
    try run.start(&params, "zig-libs dkg ecdsa_test: reshare reuse", key.shares[0..2], &fresh, random);
    var evil: aux_info.Party = undefined;
    try aux_info.Party.init(alloc, 1, 2, run.xs[3].aux_sid, &key.primes[1], random, &evil);
    defer evil.deinit();
    run.aux_r1[1] = evil.round1();
    const honest = &run.xs[2];
    run.ec[0] = try honest.echo(run.aux_r1[0..2]);
    run.ec[1] = try evil.echo(run.aux_r1[0..2]);
    run.r2[0] = try honest.round2(run.ec[0..2]);
    run.r2[1] = try evil.round2(run.ec[0..2]);
    var outs: [2]aux_info.Round3 = undefined;
    const ptrs = [_]*aux_info.Round3{ &outs[0], &outs[1] };
    try testing.expectError(error.ReusedModulus, honest.round3(run.r2[0..2], random, &ptrs));
    try testing.expectEqual(protocol.bit(1), honest.blame_new);
    try testing.expectEqual(ers.Part.reused_modulus, honest.failed_part.?);
    try testing.expectEqual(ers.Stage.failed, honest.stage);
    try testing.expect(honest.aux.?.p.isZero() and honest.aux.?.q.isZero());
    try testing.expectError(error.WrongStage, honest.finish(&.{}, &.{}, &.{}));
}

test "reshare.Party: a bad dealt share aborts the receiver blaming the dealer; a both-role process uses its own dealing" {
    const alloc = testing.allocator;
    var old: [3]CoreKeyShare = undefined;
    {
        var prng = std.Random.DefaultPrng.init(0x7e_5200);
        const dealer: spof.TrustedDealer = .{ .n = 3, .t = 2 };
        try dealer.generateCoreShares(alloc, prng.random(), &old);
    }
    defer for (&old) |*s| s.deinit();
    var primes: [2]Primes = undefined;
    try loadPrimes(&primes, 0);
    defer for (&primes) |*p| p.wipe();
    const dealers = [_]u16{ 1, 2 };
    const params: ers.Params = .{ .feldman = .{
        .old_t = 2,
        .old_public_shares = old[0].public_shares,
        .shared_public_key = old[0].shared_public_key,
        .dealers = &dealers,
        .new_t = 2,
        .new_n = 2,
    } };
    const procs = [_]Proc{ .{ .old = 1, .new = 0 }, .{ .old = 2, .new = 1 } };
    var run: ReshareRun = .{ .procs = &procs, .old_n = 3, .new_n = 2 };
    defer run.deinit();
    var prng = std.Random.DefaultPrng.init(0x7e_5201);
    try run.start(&params, "zig-libs dkg ecdsa_test: bad share", &old, &primes, prng.random());
    try run.auxRounds();
    // dealer 2's share to new party 0 is bent in transit; the slot of process 0's own
    // dealing (old 1) holds garbage, which it must ignore
    run.shares[2][0].s[31] ^= 1;
    run.dealings[1] = .{ .commitments = &.{} };
    try testing.expectError(error.InvalidShare, run.finish(prng.random()));
    try testing.expectEqual(protocol.bit(2), run.xs[0].blame_old);
    try testing.expectEqual(ers.Part.dealing, run.xs[0].failed_part.?);
    try testing.expectEqual(ers.Stage.failed, run.xs[0].stage);
    try testing.expect(run.xs[0].new_share == null and run.xs[0].self_share == null);
}
