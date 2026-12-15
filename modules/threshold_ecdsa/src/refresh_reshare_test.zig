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
const confirmation = @import("confirmation.zig");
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
    conf: [max_n]?er.Confirmation = @splat(null),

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

    /// Rounds 3 and finish; outputs to `out_s`, `out_a`, every party's confirmation to `conf`.
    /// `cheat`: that party sends `victim` a bent masked share, or a bent Πfac proof. The victim aborts, and every
    /// party before it in the order has its outputs (the victim must be the last one).
    fn finish(r: *RefreshRun, random: std.Random, out_s: []CoreKeyShare, out_a: []AuxInfo, cheat: ?struct { from: usize, victim: usize, what: enum { masked_share, fac_proof } = .masked_share }) !void {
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
            if (cheat) |c| if (i == c.victim) {
                std.debug.assert(i == n - 1);
                switch (c.what) {
                    .masked_share => {
                        u[c.from].c[31] ^= 1;
                        try testing.expectError(error.InvalidMaskedShare, p.finish(b[0..n], u[0..n], recv[0..n], random, &out_s[i], &out_a[i]));
                    },
                    .fac_proof => {
                        const z1 = &aux3[c.from * n + i].fac_proof.z1;
                        z1.* = z1.add(&Int.fromU64(1));
                        try testing.expectError(error.InvalidFacProof, p.finish(b[0..n], u[0..n], recv[0..n], random, &out_s[i], &out_a[i]));
                    },
                }
                return;
            };
            r.conf[i] = try p.finish(b[0..n], u[0..n], recv[0..n], random, &out_s[i], &out_a[i]);
            done += 1;
            try testing.expectEqual(er.Stage.finished, p.stage);
            try testing.expect(p.aux.p.isZero() and p.aux.q.isZero());
        }
    }
};

/// The digest every confirmation of a refresh carries, written out from its documented
/// layout (`refresh.zig` § `confirmationDigest`): label, the aux session id and the epoch id
/// of THIS party, the new table, then every party's N, N̂, s, t as 384 big-endian octets.
fn expectRefreshDigest(p: *const er.Party, s: *const CoreKeyShare, x: *const AuxInfo) !void {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zig-libs threshold_ecdsa refresh confirm v1");
    var b8: [8]u8 = undefined;
    std.mem.writeInt(u64, &b8, p.aux_sid.len, .big);
    h.update(&b8);
    h.update(p.aux_sid);
    h.update(&p.rid);
    std.mem.writeInt(u64, &b8, s.public_shares.len, .big);
    h.update(&b8);
    for (s.public_shares) |*pt_| h.update(pt_);
    for (x.n, x.pedersen) |*n, *ped| for ([_]*const Int{ n, &ped.hat_n, &ped.s, &ped.t }) |v| {
        var mag_buf: [@import("num.zig").bits / 8]u8 = undefined;
        const mag = v.magnitudeBE(&mag_buf);
        var padded: [384]u8 = @splat(0);
        @memcpy(padded[384 - mag.len ..], mag);
        h.update(&padded);
    };
    try testing.expectEqualSlices(u8, &h.finalResult(), &p.expected);
}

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
    try run.finish(prng.random(), &new_s, &new_a, null);
    defer for (&new_s, &new_a) |*s, *x| {
        s.deinit();
        x.deinit();
    };

    for (run.parties[0..n], &new_s, &new_a) |*p, *s, *x| try expectRefreshDigest(p, s, x);
    for (run.parties[0..n]) |*p| {
        try p.confirm(run.conf[0..n]);
        try testing.expectEqual(er.Stage.done, p.stage);
        try testing.expectError(error.WrongStage, p.confirm(run.conf[0..n]));
    }

    const pk = &key.shares[0].shared_public_key;
    for (&new_s, &new_a, 0..) |*s, *x, i| {
        try s.validate();
        try x.validate();
        try testing.expectEqualSlices(u8, pk, &s.shared_public_key);
        try testing.expectEqualSlices(u8, &key.shares[0].chain_code.?, &s.chain_code.?);
        try testing.expectEqual(t, s.t);
        try testing.expect(!std.mem.eql(u8, &key.shares[i].x, &s.x));
        try testing.expect(!std.mem.eql(u8, &key.shares[i].public_shares[i], &s.public_shares[i]));
        try testing.expectEqualSlices(u8, &run.parties[0].rid, &run.parties[i].rid);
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
        try testing.expectError(error.WrongStage, p.finish(&.{}, &.{}, &.{}, random, &s, &x));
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

test "refresh.Party: one bad masked share stops every party before .done; nobody can confirm for the victim" {
    const n = 3;
    var key: Key = .{};
    try key.deal(n, 2, 0, 0x7e_f500);
    defer key.deinit();
    var fresh: [n]Primes = undefined;
    try loadPrimes(&fresh, n);
    defer for (&fresh) |*p| p.wipe();
    var prng = std.Random.DefaultPrng.init(0x7e_f501);
    const random = prng.random();
    var run: RefreshRun = .{ .n = n };
    defer run.deinit();
    const sid = "zig-libs dkg ecdsa_test: one victim";
    try run.start(&key, &fresh, sid, random);
    try run.echoAndDecommit();
    var new_s: [n]CoreKeyShare = undefined;
    var new_a: [n]AuxInfo = undefined;
    // party 1 is malicious: party 2 gets a bent masked share, party 0 an honest one
    try run.finish(random, &new_s, &new_a, .{ .from = 1, .victim = 2 });
    defer for (new_s[0..2], new_a[0..2]) |*s, *x| {
        s.deinit();
        x.deinit();
    };
    const victim = &run.parties[2];
    try testing.expectEqual(er.Stage.failed, victim.stage);
    try testing.expectEqual(protocol.bit(1), victim.blame); // a local accusation
    try testing.expectError(error.WrongStage, victim.confirm(run.conf[0..n]));

    // party 0 finished, and without this round would erase its old share and cut party 2 off
    const p0 = &run.parties[0];
    try testing.expectEqual(er.Stage.finished, p0.stage);
    try testing.expectError(error.ConfirmationMissing, p0.confirm(run.conf[0..n]));
    try testing.expectEqual(protocol.bit(2), p0.blame);
    // party 1 speaks for the victim. The digest is public and it knows its own new share, so
    // it can send: a bare digest, its own confirmation, a proof with its own share over the
    // victim's slot. None is the victim's
    var c = run.conf;
    c[2] = .{ .digest = p0.expected, .r = @splat(0), .z = @splat(0) };
    try testing.expectError(error.ConfirmationMismatch, p0.confirm(c[0..n]));
    try testing.expectEqual(protocol.bit(2), p0.blame);
    c[2] = run.conf[1];
    try testing.expectError(error.ConfirmationMismatch, p0.confirm(c[0..n]));
    var forged: er.Confirmation = undefined;
    try confirmation.make(&p0.expected, n, 2, &new_s[1].x, &new_s[1].public_shares[2], random, &forged);
    c[2] = forged;
    try testing.expectError(error.ConfirmationMismatch, p0.confirm(c[0..n]));
    // the invariant: while one party has no new share, no party is `.done`, so all old shares
    // are still there and still the key; the refresh is repeated from them
    for (run.parties[0..n]) |*p| try testing.expect(p.stage != .done);
    try testing.expectEqualSlices(u8, &(try secretOf(key.shares[0..n])), &(try secretOf(&.{ key.shares[2], key.shares[0] })));
}

test "refresh.Party: a bad Πfac proof to one party blames its sender, gives out nothing and stops every party before .done" {
    const n = 3;
    var key: Key = .{};
    try key.deal(n, 2, 0, 0x7e_f600);
    defer key.deinit();
    var fresh: [n]Primes = undefined;
    try loadPrimes(&fresh, n);
    defer for (&fresh) |*p| p.wipe();
    var prng = std.Random.DefaultPrng.init(0x7e_f601);
    const random = prng.random();
    var run: RefreshRun = .{ .n = n };
    defer run.deinit();
    try run.start(&key, &fresh, "zig-libs dkg ecdsa_test: bad fac", random);
    try run.echoAndDecommit();
    var new_s: [n]CoreKeyShare = undefined;
    var new_a: [n]AuxInfo = undefined;
    // Everything else party 1 sends is honest, its Πmod proof and its masked share included.
    // The share part of party 2 has finished by the time the proof is looked at.
    @memset(std.mem.asBytes(&new_s[2]), 0x5a);
    @memset(std.mem.asBytes(&new_a[2]), 0x5a);
    try run.finish(random, &new_s, &new_a, .{ .from = 1, .victim = 2, .what = .fac_proof });
    defer for (new_s[0..2], new_a[0..2]) |*s, *x| {
        s.deinit();
        x.deinit();
    };
    const victim = &run.parties[2];
    try testing.expectEqual(er.Stage.failed, victim.stage);
    try testing.expectEqual(er.Part.aux_info, victim.failed_part.?);
    try testing.expectEqual(protocol.bit(1), victim.blame);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&new_s[2]), 0x5a));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&new_a[2]), 0x5a));
    try testing.expectError(error.WrongStage, victim.confirm(run.conf[0..n]));
    // and without its confirmation nobody else erases the old share
    for (run.parties[0..2]) |*p| {
        try testing.expectError(error.ConfirmationMissing, p.confirm(run.conf[0..n]));
        try testing.expectEqual(protocol.bit(2), p.blame);
        try testing.expectEqual(er.Stage.finished, p.stage);
    }
}

test "refresh.Party: a confirmation withheld from or bent for one party is settled by a forwarded one; a restart reaches the same verdict" {
    const n = 2;
    var key: Key = .{};
    try key.deal(n, 2, 0, 0x7e_f600);
    defer key.deinit();
    var fresh: [n]Primes = undefined;
    try loadPrimes(&fresh, n);
    defer for (&fresh) |*p| p.wipe();
    var prng = std.Random.DefaultPrng.init(0x7e_f601);
    const random = prng.random();
    var outs: [2][n]CoreKeyShare = undefined;
    var auxs: [2][n]AuxInfo = undefined;
    var built: usize = 0;
    defer for (outs[0..built], auxs[0..built]) |*so, *ao| for (so, ao) |*s, *x| {
        s.deinit();
        x.deinit();
    };
    // the same key refreshed twice with the same primes, under two session ids
    var runs: [2]RefreshRun = .{ .{ .n = n }, .{ .n = n } };
    defer for (&runs) |*r| r.deinit();
    for (&runs, [_][]const u8{ "refresh run A", "refresh run B" }, 0..) |*r, sid, k| {
        try r.start(&key, &fresh, sid, random);
        try r.echoAndDecommit();
        try r.finish(random, &outs[k], &auxs[k], null);
        built += 1;
    }
    const run = &runs[1];
    const p0 = &run.parties[0];
    // party 1's confirmation of the earlier run, though genuine, says nothing about this one
    var c = [n]?er.Confirmation{ null, runs[0].conf[1] };
    try testing.expectError(error.ConfirmationMismatch, p0.confirm(&c));
    try testing.expectEqual(protocol.bit(1), p0.blame);
    // party 1 confirms to nobody but a third process, or bends what it sends to party 0
    c[1] = null;
    try testing.expectError(error.ConfirmationMissing, p0.confirm(&c));
    c[1] = run.conf[1];
    c[1].?.z[5] ^= 0x40;
    try testing.expectError(error.ConfirmationMismatch, p0.confirm(&c));
    try testing.expectEqual(er.Stage.finished, p0.stage);
    try testing.expect(p0.failed_part == null);

    // after a restart only the persisted new share and own confirmation are left
    const own = run.conf[0].?;
    const share = &outs[1][0];
    var blame: protocol.Blame = 0;
    try testing.expectError(error.ConfirmationMismatch, er.checkConfirmations(&own.digest, share.public_shares, share.i, &c, &blame));
    try testing.expectEqual(p0.blame, blame);
    // the third process forwards the good one: both reach `.done`
    c[1] = run.conf[1];
    try er.checkConfirmations(&own.digest, share.public_shares, share.i, &c, &blame);
    try p0.confirm(&c);
    try testing.expectEqual(er.Stage.done, p0.stage);
    try testing.expectEqual(@as(protocol.Blame, 0), p0.blame);
    // the digest covers the new aux info: the runs differ in it and in the shares
    try testing.expect(!std.mem.eql(u8, &runs[0].parties[0].expected, &p0.expected));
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
    dealings: [max_n]feldman.Dealing = @splat(.{ .session = @splat(0), .commitments = &.{} }),
    aux_r1: [max_n]aux_info.Round1 = undefined,
    ec: [max_n]aux_info.Echo = undefined,
    r2: [max_n]*const aux_info.Round2 = undefined,
    conf: [max_n]?ers.Confirmation = @splat(null),
    /// aux3[from * new_n + to], from `finish`'s first call on.
    aux3: []aux_info.Round3 = &.{},

    fn deinit(r: *ReshareRun) void {
        for (r.xs[0..r.inited]) |*x| x.deinit();
        testing.allocator.free(r.aux3);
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

    /// Round 3 (the first time) and `finish` of every process; may be called again after an
    /// error that keeps the stage.
    fn finish(r: *ReshareRun, random: std.Random) !void {
        const nn = r.new_n;
        if (r.aux3.len == 0) {
            r.aux3 = try testing.allocator.alloc(aux_info.Round3, nn * nn);
            var ptrs: [max_n]*aux_info.Round3 = undefined;
            for (0..nn) |j| {
                for (ptrs[0..nn], 0..) |*o, k| o.* = &r.aux3[j * nn + k];
                try r.proc(.new, j).round3(r.r2[0..nn], random, ptrs[0..nn]);
            }
        }
        for (r.procs, r.xs[0..r.procs.len]) |pr, *x| {
            if (pr.new) |j| {
                var mine: [max_n]feldman.DealtShare = undefined;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&mine));
                for (0..r.old_n) |i| mine[i] = r.shares[i][j];
                var recv: [max_n]*const aux_info.Round3 = undefined;
                for (0..nn) |k| recv[k] = &r.aux3[k * nn + j];
                // a both-role process holds its own dealt share until the receiver has it, then wipes it
                const own_s: ?[32]u8 = if (x.self_share) |s| s.s else null;
                r.conf[j] = (try x.finish(r.dealings[0..r.old_n], mine[0..r.old_n], recv[0..nn], random)).?;
                if (own_s) |sv| try testing.expect(std.mem.find(u8, std.mem.asBytes(&x.self_share), &sv) == null);
            } else {
                try testing.expect(try x.finish(r.dealings[0..r.old_n], &.{}, &.{}, random) == null);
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
    // before `.done` a new party can persist what it is about to confirm, and no more
    for (run.xs[2..5], 0..) |*x, j| {
        const h = x.held().?;
        // `finish` interrupted by OutOfMemory holds the share without the aux info: not yet
        x.stage = .proved;
        try testing.expect(x.held() == null);
        x.stage = .finished;
        try testing.expectEqual(@as(u16, @intCast(j)), h.share.i);
        try h.share.validate();
        try testing.expect(h.aux == &x.new_aux.?);
    }
    try testing.expect(run.xs[0].held() == null);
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
    // process 2 restarts: from the persisted share and its own confirmation, and with new party
    // 2's confirmation as a dealer received it, it reaches the verdict `confirm` reaches
    {
        const h = run.xs[2].held().?;
        const own = run.conf[0].?;
        var c = run.conf;
        c[0] = null;
        c[2].?.digest[0] ^= 1;
        var blame: protocol.Blame = 0;
        try testing.expectError(error.ConfirmationMismatch, ers.checkConfirmations(&own.digest, h.share.public_shares, h.share.i, c[0..3], &blame));
        try testing.expectEqual(protocol.bit(2), blame);
        c[2] = run.conf[2]; // forwarded
        try ers.checkConfirmations(&own.digest, h.share.public_shares, h.share.i, c[0..3], &blame);
        // an old-only process: from its digest and table
        try ers.checkConfirmations(&run.xs[0].expected, run.xs[0].new_table, null, run.conf[0..3], &blame);
    }
    for (run.xs[2..5]) |*x| try x.confirm(run.conf[0..3]);
    // `.done` is not yet `takeKeyShare`: the new share and aux info are still held (for the caller to persist)
    for (run.xs[2..5]) |*x| try testing.expect(x.held() != null);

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
    try testing.expectError(error.WrongStage, honest.finish(&.{}, &.{}, &.{}, random));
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
    run.dealings[1] = .{ .session = @splat(0), .commitments = &.{} };
    // the own dealt share of this both-role process is secret until the abort wipes it
    const own_s = run.xs[0].self_share.?.s;
    try testing.expectError(error.InvalidShare, run.finish(prng.random()));
    try testing.expect(std.mem.find(u8, std.mem.asBytes(&run.xs[0].self_share), &own_s) == null);
    try testing.expectEqual(protocol.bit(2), run.xs[0].blame_old);
    try testing.expectEqual(ers.Part.dealing, run.xs[0].failed_part.?);
    try testing.expectEqual(ers.Stage.failed, run.xs[0].stage);
    try testing.expect(run.xs[0].new_share == null and run.xs[0].self_share == null);
}

test "reshare.Party: the complete dealings of an earlier run are refused, and that run's shares never reach the committee" {
    const alloc = testing.allocator;
    var old: [3]CoreKeyShare = undefined;
    {
        var prng = std.Random.DefaultPrng.init(0x7e_5300);
        const dealer: spof.TrustedDealer = .{ .n = 3, .t = 2 };
        try dealer.generateCoreShares(alloc, prng.random(), &old);
    }
    defer for (&old) |*s| s.deinit();
    var primes: [2]Primes = undefined;
    try loadPrimes(&primes, 0);
    defer for (&primes) |*p| p.wipe();
    const dealers = [_]u16{ 0, 1 };
    const params: ers.Params = .{ .feldman = .{
        .old_t = 2,
        .old_public_shares = old[0].public_shares,
        .shared_public_key = old[0].shared_public_key,
        .dealers = &dealers,
        .new_t = 2,
        .new_n = 2,
    } };
    const procs = [_]Proc{ .{ .old = 0 }, .{ .old = 1 }, .{ .new = 0 }, .{ .new = 1 } };
    var prng = std.Random.DefaultPrng.init(0x7e_5301);
    const random = prng.random();
    // the earlier run got as far as its dealings (a recording of it is all the attacker has)
    var earlier: ReshareRun = .{ .procs = &procs, .old_n = 3, .new_n = 2 };
    defer earlier.deinit();
    try earlier.start(&params, "reshare run A", &old, &primes, random);

    var run: ReshareRun = .{ .procs = &procs, .old_n = 3, .new_n = 2 };
    defer run.deinit();
    try run.start(&params, "reshare run B", &old, &primes, random);
    try run.auxRounds();
    const fresh_dealings = run.dealings;
    const fresh_shares = run.shares;
    run.dealings = earlier.dealings;
    run.shares = earlier.shares;
    try testing.expectError(error.WrongSession, run.finish(random));
    // the first process in line is dealer 0 (old only): it names the slot of dealer 1, whose
    // dealing was replayed; its own comes from itself. Nothing was aborted
    const d0 = &run.xs[0];
    try testing.expectEqual(protocol.bit(1), d0.blame_old);
    try testing.expectEqual(ers.Stage.proved, d0.stage);
    try testing.expect(d0.failed_part == null);
    // a new party, with all of the earlier run's messages
    const n0 = &run.xs[2];
    try testing.expectEqual(ers.Stage.proved, n0.stage);
    var mine: [3]feldman.DealtShare = undefined;
    for (&mine, 0..) |*m, i| m.* = run.shares[i][0];
    var junk: aux_info.Round3 = undefined; // never looked at
    try testing.expectError(error.WrongSession, n0.finish(run.dealings[0..3], &mine, &.{ &junk, &junk }, random));
    try testing.expectEqual(protocol.bit(0) | protocol.bit(1), n0.blame_old);
    try testing.expectEqual(ers.Stage.proved, n0.stage);
    try testing.expect(n0.failed_part == null and n0.new_share == null and n0.held() == null);
    // the same process goes on with this run's messages
    run.dealings = fresh_dealings;
    run.shares = fresh_shares;
    try run.finish(random);
    // and nobody is left accused of the dealings that were replayed in its name
    for (run.xs[0..4]) |*x| try testing.expectEqual(@as(protocol.Blame, 0), x.blame_old);
    for (run.xs[0..4]) |*x| try x.confirm(run.conf[0..2]);
    try testing.expectEqual(@as(protocol.Blame, 0), n0.blame_new);
}
