// SPDX-License-Identifier: MIT

//! The signers by themselves, with jobs a test hands them, and behind a group over real sockets: a signature
//! that completes a handshake, one that comes back too late, the bound, the end, and a key that refuses.

const std = @import("std");
const testing = std.testing;
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const root = @import("root.zig");
const signers = @import("signers.zig");
const app = @import("test_app.zig");
const Group = app.Group;
const Peer = app.Peer;
const Pair = app.Pair;
const Job = app.Job;
const Ed25519 = std.crypto.sign.Ed25519;
const Value = std.atomic.Value;

const ed25519: u16 = 0x0807;
const rsa_pss_sha256: u16 = 0x0804;
const secret: Ed25519.SecretKey = Ed25519.SecretKey.fromBytes(tlsserver.test_fixtures.ed25519_secret) catch unreachable;

/// A job of a test's own, and what became of it.
const Unit = struct {
    job: signers.Job,
    message: [8]u8,
    room: [64]u8 = undefined,
    /// How many were done before it.
    place: u32 = 0,
    by: std.Thread.Id = undefined,

    var finished: Value(u32) = .init(0);

    fn init(u: *Unit, n: u64, scheme: u16) void {
        u.* = .{ .message = undefined, .job = .{ .done = done, .scheme = scheme, .key = .{ .ed25519 = &secret }, .message = &u.message, .out = &u.room } };
        std.mem.writeInt(u64, &u.message, n, .little);
    }

    fn done(job: *signers.Job) void {
        const u: *Unit = @alignCast(@fieldParentPtr("job", job));
        u.by = std.Thread.getCurrentId();
        u.place = finished.load(.acquire);
        _ = finished.fetchAdd(1, .release);
    }

    fn verifies(u: *const Unit) !void {
        try testing.expectEqual(signers.Job.Result.signed, u.job.result);
        try testing.expectEqual(@as(usize, 64), u.job.signature.len);
        const pair: Ed25519.KeyPair = try .fromSecretKey(secret);
        try Ed25519.Signature.fromBytes(u.job.signature[0..64].*).verify(&u.message, pair.public_key);
    }

    fn all(n: u32) !void {
        for (0..20_000) |_| {
            if (finished.load(.acquire) >= n) return;
            try app.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.Stuck;
    }
};

/// What a test makes of `Pool.hold`: the signer stands in each job until the test lets that one go, or until
/// the pool stops. For one signer.
const Gate = struct {
    var entered: Value(u32) = .init(0);
    var released: Value(u32) = .init(0);
    var stopping: ?*const Value(bool) = null;
    /// This job, from 1, gets no room for its signature.
    var spoil: u32 = 0;

    fn reset() void {
        entered.store(0, .release);
        released.store(0, .release);
        stopping = null;
        spoil = 0;
        Unit.finished.store(0, .release);
    }

    fn hold(job: *signers.Job) void {
        const mine = entered.load(.acquire) + 1;
        entered.store(mine, .release);
        if (mine == spoil) job.out = job.out[0..0];
        while (released.load(.acquire) < mine) {
            if (stopping) |s| if (s.load(.acquire)) return;
            app.io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
    }

    fn inOne(_: void) bool {
        return entered.load(.acquire) == 1;
    }
};

/// `Pool.hold` that only counts, for any number of signers.
const Tally = struct {
    var calls: Value(u32) = .init(0);

    fn hold(_: *signers.Job) void {
        _ = calls.fetchAdd(1, .release);
    }
};

test "pool: one signer signs in the order the jobs came, on its own thread, and each signature verifies" {
    Gate.reset();
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 1);
    defer pool.deinit();
    var units: [40]Unit = undefined;
    for (&units, 0..) |*u, i| {
        u.init(i, ed25519);
        try testing.expect(pool.submit(&u.job));
    }
    try Unit.all(units.len);
    for (&units, 0..) |*u, i| {
        try u.verifies();
        try testing.expectEqual(@as(u32, @intCast(i)), u.place);
        try testing.expect(u.by != std.Thread.getCurrentId());
        try testing.expectEqual(units[0].by, u.by);
    }
}

test "pool: threads that submit at once, and signers that sleep in between: every job comes back once" {
    Gate.reset();
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 3);
    defer pool.deinit();
    const Giver = struct {
        pool: *signers.Pool,
        units: []Unit,

        fn run(g: *@This()) void {
            for (g.units, 0..) |*u, i| {
                u.init(i, ed25519);
                std.debug.assert(g.pool.submit(&u.job));
                // Some find the signers asleep.
                if (i % 16 == 15) app.io.sleep(.fromMilliseconds(2), .awake) catch {};
            }
        }
    };
    const units = try testing.allocator.alloc(Unit, 4 * 96);
    defer testing.allocator.free(units);
    var givers: [4]Giver = undefined;
    var threads: [4]std.Thread = undefined;
    for (&givers, &threads, 0..) |*g, *t, i| {
        g.* = .{ .pool = &pool, .units = units[i * 96 ..][0..96] };
        t.* = try std.Thread.spawn(.{}, Giver.run, .{g});
    }
    for (threads) |t| t.join();
    try Unit.all(@intCast(units.len));
    for (units) |*u| try u.verifies();
    try testing.expectEqual(@as(u32, @intCast(units.len)), Unit.finished.load(.acquire));
    try testing.expectEqual(@as(?*signers.Job, null), pool.ready);
}

test "pool: a key that cannot sign what is asked is refused, and the next job is signed" {
    Gate.reset();
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 1);
    defer pool.deinit();
    var units: [2]Unit = undefined;
    // An Ed25519 key, and RSA-PSS is asked for.
    units[0].init(0, rsa_pss_sha256);
    units[1].init(1, ed25519);
    for (&units) |*u| try testing.expect(pool.submit(&u.job));
    try Unit.all(2);
    try testing.expectEqual(signers.Job.Result.refused, units[0].job.result);
    try testing.expectEqual(@as(usize, 0), units[0].job.signature.len);
    try units[1].verifies();
}

test "pool: stop finishes the signature that is being computed, hands the waiting ones back unsigned, wipes, and takes no more" {
    Gate.reset();
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 1);
    defer pool.deinit();
    pool.hold = Gate.hold;
    Gate.stopping = &pool.stopping;
    var units: [4]Unit = undefined;
    for (units[0..3], 0..) |*u, i| {
        u.init(i, ed25519);
        try testing.expect(pool.submit(&u.job));
    }
    // The signer has the first, and stands in it.
    for (0..20_000) |_| {
        if (Gate.inOne({})) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(Gate.inOne({}));
    try testing.expectEqual(@as(u32, 0), Unit.finished.load(.acquire));
    var seeded = false;
    for (std.mem.asBytes(&pool.signers[0].random)) |b| seeded = seeded or b != 0;
    try testing.expect(seeded);

    pool.stop();
    try testing.expectEqual(@as(u32, 3), Unit.finished.load(.acquire));
    try units[0].verifies();
    try testing.expect(units[0].by != std.Thread.getCurrentId());
    for (units[1..3]) |*u| {
        try testing.expectEqual(signers.Job.Result.unsigned, u.job.result);
        // On the thread of `stop`.
        try testing.expectEqual(std.Thread.getCurrentId(), u.by);
    }
    try testing.expectEqual(@as(u32, 1), Gate.entered.load(.acquire));
    try testing.expectEqual(@as(?std.Thread, null), pool.signers[0].thread);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&pool.signers[0].random), 0));
    units[3].init(3, ed25519);
    try testing.expect(!pool.submit(&units[3].job));
    // Again changes nothing.
    pool.stop();
    try testing.expectEqual(@as(u32, 3), Unit.finished.load(.acquire));
}

test "pool: memory or a thread that cannot be had: the threads that run are ended, and nothing is left" {
    const f = struct {
        fn f(gpa: std.mem.Allocator) !void {
            var pool: signers.Pool = undefined;
            try pool.init(gpa, app.io, 3);
            pool.deinit();
        }
    }.f;
    try testing.checkAllAllocationFailures(testing.allocator, f, .{});
    defer signers.Pool.fail_thread = 0;
    for (1..4) |which| {
        signers.Pool.fail_thread = which;
        try testing.expectError(error.SystemResources, f(testing.allocator));
    }
}

// ── behind a group ──────────────────────────────────────────────────────────

fn sum(s: root.Stats) u64 {
    return s.signatures + s.signatures_late + s.signatures_refused + s.signatures_failed + s.signatures_out;
}

fn held(p: *const Pair) usize {
    return p.apps[0].held.octets.load(.acquire);
}

test "signers: the signature of a handshake is computed on a signer's thread, and its worker hands it to the connection" {
    Gate.reset();
    Tally.calls.store(0, .release);
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 2 }, .ceiling = 64 << 20 });
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Tally.hold;
    try p.start();
    var jobs: [5]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 1000 };
    try p.run(&jobs);
    const s = p.server.stats(0);
    try testing.expectEqual(@as(u64, 5), s.signatures);
    try testing.expectEqual(@as(u64, 5), sum(s));
    try testing.expectEqual(@as(u32, 5), Tally.calls.load(.acquire));
    // The App was not asked.
    try testing.expectEqual(@as(u32, 0), p.apps[0].sign_asked.load(.acquire));
    // What was counted for the jobs is counted back.
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: without threads nothing changes: a key signs in the handshake, and one that signs elsewhere asks the App" {
    try testing.expectEqual(root.Signers{ .threads = 0, .waiting = 1024 }, (root.Options{ .endpoint = app.endpoint(true) }).signers);
    for ([_]bool{ false, true }) |elsewhere| {
        var p: Pair = .{};
        try p.init(.{});
        defer p.deinit();
        try testing.expect(p.server.shared.signers == null);
        if (elsewhere) p.apps[0].tls.sign_elsewhere = .all;
        try p.start();
        var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 100 }};
        try p.run(&jobs);
        try testing.expectEqual(@as(u32, @intFromBool(elsewhere)), p.apps[0].sign_asked.load(.acquire));
        try testing.expectEqual(@as(u64, 0), sum(p.server.stats(0)));
    }
}

test "signers: with threads, a key that does not sign elsewhere still signs in the handshake" {
    Tally.calls.store(0, .release);
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 } });
    defer p.deinit();
    p.server.signers.hold = Tally.hold;
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 100 }};
    try p.run(&jobs);
    try testing.expectEqual(@as(u32, 0), Tally.calls.load(.acquire));
    try testing.expectEqual(@as(u64, 0), sum(p.server.stats(0)));
}

const impatient: quic.connection.Config = .{ .handshake_timeout_ms = 500 };

fn outAt(p: *Pair, n: u64) bool {
    return p.server.stats(0).signatures_out == n;
}

fn twoOut(p: *Pair) bool {
    return outAt(p, 2);
}

fn threeOut(p: *Pair) bool {
    return outAt(p, 3);
}

fn oneGone(p: *Pair) bool {
    return p.goneAt(0) == 1;
}

/// Read from another thread than the worker's: a pointer that is there or not.
fn placeFree(p: *Pair) bool {
    return @atomicLoad(@TypeOf(p.server.workers[0].entries[0]), &p.server.workers[0].entries[0], .acquire) == null;
}

fn oneLate(p: *Pair) bool {
    return p.server.stats(0).signatures_late == 1;
}

fn oneRefused(p: *Pair) bool {
    return p.server.stats(0).signatures_refused == 1;
}

test "signers: a signature that comes back for a connection that is gone is dropped, also when another one has its place" {
    Gate.reset();
    var p: Pair = .{};
    // One place: the second connection gets that of the first.
    try p.init(.{ .signers = .{ .threads = 1 }, .connections = 1, .server_config = &impatient, .ceiling = 64 << 20 });
    var first = [_]Job{.{ .remote = p.server.address(), .octets = 10 }};
    var second = [_]Job{.{ .remote = p.server.address(), .octets = 10 }};
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Gate.hold;
    Gate.stopping = &p.server.signers.stopping;
    try p.start();
    try p.begin(&first);
    try p.wait({}, Gate.inOne);
    const one = held(&p);
    try testing.expect(one > 64);
    const w = &p.server.workers[0];
    const before = w.entries[0].?.h;
    // The server gives the handshake up while the signer has its signature, and the place is free.
    try p.wait(&p, oneGone);
    try p.wait(&p, placeFree);
    try testing.expectEqual(@as(u64, 1), p.server.stats(0).signatures_out);
    try testing.expectEqual(one, held(&p));

    try p.begin(&second);
    // It waits for a signature too, behind the first.
    try p.wait(&p, twoOut);
    const after = w.entries[0].?.h;
    try testing.expectEqual(before.index, after.index);
    try testing.expect(before.generation != after.generation);
    try testing.expectEqual(2 * one, held(&p));

    // The first comes back: for nobody. Given to the second it would be a signature over another handshake.
    Gate.released.store(1, .release);
    try p.wait(&p, oneLate);
    try testing.expectEqual(@as(u64, 0), p.server.stats(0).signatures);
    Gate.released.store(2, .release);
    try p.wait(@as([]Job, &second), app.allOver);
    try testing.expectEqual(Job.State.over, second[0].state.load(.acquire));
    try testing.expectEqual(@as(u64, 10), second[0].back);
    const s = p.server.stats(0);
    try testing.expectEqual(@as(u64, 1), s.signatures);
    try testing.expectEqual(@as(u64, 1), s.signatures_late);
    try testing.expectEqual(@as(u64, 2), sum(s));
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: with as many signatures out as the bound says the next handshake is refused, and the others go on" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1, .waiting = 2 }, .ceiling = 64 << 20 });
    var jobs: [3]Job = undefined;
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Gate.hold;
    Gate.stopping = &p.server.signers.stopping;
    try p.start();
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 10 };
    try p.begin(&jobs);
    try p.wait(&p, oneRefused);
    try testing.expectEqual(@as(u64, 2), p.server.stats(0).signatures_out);
    // Nothing was allocated for the third: two blocks of one size are held, as before it came.
    const two = held(&p);
    try testing.expect(two > 128 and two % 2 == 0);
    try app.io.sleep(.fromMilliseconds(20), .awake);
    try testing.expectEqual(two, held(&p));
    try testing.expectEqual(@as(u64, 1), p.server.stats(0).signatures_refused);

    Gate.released.store(3, .release);
    try p.wait(@as([]Job, &jobs), app.allOver);
    var refused: usize = 0;
    for (&jobs) |*j| {
        try testing.expectEqual(Job.State.over, j.state.load(.acquire));
        if (j.back == 10) continue;
        refused += 1;
        try testing.expectEqual(.peer, j.closed.?);
        // CONNECTION_REFUSED.
        try testing.expectEqual(@as(u62, 2), j.code);
    }
    try testing.expectEqual(@as(usize, 1), refused);
    const s = p.server.stats(0);
    try testing.expectEqual(@as(u64, 2), s.signatures);
    try testing.expectEqual(@as(u64, 3), sum(s));
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: a key that refuses ends that handshake, and the next one is served" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 }, .ceiling = 64 << 20 });
    var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 10 }, .{ .remote = p.server.address(), .octets = 10 } };
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Gate.hold;
    Gate.spoil = 1;
    Gate.released.store(std.math.maxInt(u32), .release);
    try p.start();
    try p.begin(jobs[0..1]);
    try p.wait(@as([]Job, jobs[0..1]), app.allOver);
    try testing.expectEqual(.peer, jobs[0].closed.?);
    // The alert internal_error (80) as a QUIC error.
    try testing.expectEqual(@as(u62, 0x100 + 80), jobs[0].code);
    try p.run(jobs[1..2]);
    const s = p.server.stats(0);
    try testing.expectEqual(@as(u64, 1), s.signatures_failed);
    try testing.expectEqual(@as(u64, 1), s.signatures);
    try testing.expectEqual(@as(u64, 2), sum(s));
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: the group ends with signatures out, its workers having left: the signers are joined and every job is freed" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 }, .ceiling = 64 << 20 });
    var jobs: [3]Job = undefined;
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Gate.hold;
    Gate.stopping = &p.server.signers.stopping;
    try p.start();
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 10 };
    try p.begin(&jobs);
    try p.wait(&p, threeOut);
    try p.wait({}, Gate.inOne);
    try testing.expect(held(&p) != 0);

    // The workers' threads end first; then the signer finishes the one it has, and nobody takes the other two.
    p.server.end();
    try testing.expectEqual(@as(u32, 1), Gate.entered.load(.acquire));
    try testing.expectEqual(@as(?std.Thread, null), p.server.signers.signers[0].thread);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&p.server.signers.signers[0].random), 0));
    // Freed where they were: the worker had left, and took no task.
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: the group ends with signatures out, its worker never having left: its last tasks free them" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 }, .ceiling = 64 << 20 });
    var jobs: [3]Job = undefined;
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Gate.hold;
    Gate.stopping = &p.server.signers.stopping;
    // The server's worker is driven from here, and given up in the middle.
    try p.client.start();
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 10 };
    try p.begin(&jobs);
    for (0..20_000) |_| {
        if (threeOut(&p) and Gate.inOne({})) break;
        _ = try p.server.turn(0);
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(threeOut(&p) and Gate.inOne({}));

    p.server.end();
    const s = p.server.stats(0);
    // The one that was signed came back for a connection that the end had closed; the other two unsigned.
    try testing.expectEqual(@as(u64, 1), s.signatures_late);
    try testing.expectEqual(@as(u64, 0), s.signatures_out);
    try testing.expectEqual(@as(u64, 1), sum(s));
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: a group that cannot have its signers gives everything back, and a bound of none is refused" {
    var apps: [1]Peer = undefined;
    try apps[0].init();
    const o: root.Options = .{ .address = app.any4, .endpoint = app.endpoint(true), .receive_slots = 1, .signers = .{ .threads = 3 } };
    var g: Group = undefined;
    // Skips where there is no such loopback.
    try app.make(&g, testing.allocator, &apps, o);
    try testing.expectEqual(@as(usize, 3), g.signers.signers.len);
    try testing.expectEqual(@as(u32, 1024), g.shared.signing_most);
    g.deinit();

    var none = o;
    none.signers.waiting = 0;
    try testing.expectError(error.InvalidConfig, g.init(testing.allocator, app.io, &apps, none));
    // Without threads the bound is not read.
    none.signers.threads = 0;
    try g.init(testing.allocator, app.io, &apps, none);
    g.deinit();

    signers.Pool.fail_thread = 2;
    defer signers.Pool.fail_thread = 0;
    try testing.expectError(error.SystemResources, g.init(testing.allocator, app.io, &apps, o));
    signers.Pool.fail_thread = 0;
    const f = struct {
        fn f(gpa: std.mem.Allocator, a: []Peer, options: root.Options) !void {
            var x: Group = undefined;
            try x.init(gpa, app.io, a, options);
            x.deinit();
        }
    }.f;
    try testing.checkAllAllocationFailures(testing.allocator, f, .{ &apps, o });
}
