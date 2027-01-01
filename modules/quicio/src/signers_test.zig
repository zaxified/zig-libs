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
const linux = std.os.linux;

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
        u.* = .{ .message = undefined, .job = .{ .done = done, .what = .{ .signature = .{ .scheme = scheme, .key = .{ .ed25519 = &secret }, .message = &u.message, .out = &u.room } } } };
        std.mem.writeInt(u64, &u.message, n, .little);
    }

    fn made(u: *const Unit) []const u8 {
        return u.job.what.signature.made;
    }

    fn done(job: *signers.Job) void {
        const u: *Unit = @alignCast(@fieldParentPtr("job", job));
        u.by = std.Thread.getCurrentId();
        u.place = finished.load(.acquire);
        _ = finished.fetchAdd(1, .release);
    }

    fn verifies(u: *const Unit) !void {
        try testing.expectEqual(signers.Job.Result.done, u.job.result);
        try testing.expectEqual(@as(usize, 64), u.made().len);
        const pair: Ed25519.KeyPair = try .fromSecretKey(secret);
        try Ed25519.Signature.fromBytes(u.made()[0..64].*).verify(&u.message, pair.public_key);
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
        if (mine == spoil) job.what.signature.out = job.what.signature.out[0..0];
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
    try testing.expectEqual(@as(usize, 0), units[0].made().len);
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
        try testing.expectEqual(signers.Job.Result.untaken, u.job.result);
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

test "pool: stopped right after it was made, again and again: a signer on its way to sleep is reached too" {
    for (0..2000) |i| {
        var pool: signers.Pool = undefined;
        try pool.init(testing.allocator, app.io, 2);
        // The stop comes at another moment of the signers' first steps each time.
        for (0..(i % 50) * 40) |_| std.atomic.spinLoopHint();
        pool.deinit();
    }
}

/// What a test makes of `Pool.idle`: once it is armed, the signer that has just found nothing is given a job
/// there, before it has said that it sleeps.
const Late = struct {
    var unit: Unit = undefined;
    var armed: Value(bool) = .init(false);

    fn atIdle(p: *signers.Pool) void {
        if (!armed.swap(false, .acq_rel)) return;
        unit.init(7, ed25519);
        std.debug.assert(p.submit(&unit.job));
    }
};

test "pool: a job that comes when the signer has looked and has not yet said that it sleeps is signed" {
    Gate.reset();
    Late.armed.store(false, .release);
    signers.Pool.idle = Late.atIdle;
    defer signers.Pool.idle = null;
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 1);
    defer pool.deinit();
    // The signer has looked once and sleeps, or is about to.
    for (0..20_000) |_| {
        if (pool.sleepers.load(.acquire) == 1) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectEqual(@as(u32, 1), pool.sleepers.load(.acquire));
    // After this one the signer looks again, finds nothing, and gets the other one where no sleeper is counted yet:
    // only what `submit` leaves for it to see keeps it from sleeping beside a job.
    Late.armed.store(true, .release);
    var first: Unit = undefined;
    first.init(1, ed25519);
    try testing.expect(pool.submit(&first.job));
    try Unit.all(2);
    try testing.expect(!Late.armed.load(.acquire));
    try first.verifies();
    try Late.unit.verifies();
}

/// What a test makes of `Pool.idle`: the signer that has found nothing stands there, before it has said that it
/// sleeps, until the test lets it go.
const Halt = struct {
    var there: Value(bool) = .init(false);
    var go: Value(bool) = .init(false);

    fn atIdle(_: *signers.Pool) void {
        there.store(true, .release);
        while (!go.load(.acquire)) std.atomic.spinLoopHint();
    }

    fn stop(p: *signers.Pool, done: *Value(bool)) void {
        p.stop();
        done.store(true, .release);
    }
};

test "pool: stopped when its signer has looked and has not yet said that it sleeps, the signer does not sleep through it" {
    Halt.there.store(false, .release);
    Halt.go.store(false, .release);
    signers.Pool.idle = Halt.atIdle;
    defer signers.Pool.idle = null;
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 1);
    for (0..20_000) |_| {
        if (Halt.there.load(.acquire)) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(Halt.there.load(.acquire));
    var done: Value(bool) = .init(false);
    const stopper = try std.Thread.spawn(.{}, Halt.stop, .{ &pool, &done });
    // The stop has said its word and woken whoever slept, which is nobody; now it waits for the signer. Only what it
    // left for the signer to see keeps that one from going to sleep after the wake.
    for (0..20_000) |_| {
        if (pool.stopping.load(.acquire)) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try app.io.sleep(.fromMilliseconds(20), .awake);
    try testing.expect(!done.load(.acquire));
    Halt.go.store(true, .release);
    for (0..20_000) |_| {
        if (done.load(.acquire)) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(done.load(.acquire));
    stopper.join();
    pool.deinit();
}

/// What this process has used of its processors, all threads together.
fn usedMs() i64 {
    var u: linux.rusage = undefined;
    std.debug.assert(linux.errno(linux.getrusage(linux.rusage.SELF, &u)) == .SUCCESS);
    return (@as(i64, u.utime.sec) + u.stime.sec) * 1000 + @divTrunc(u.utime.usec + u.stime.usec, 1000);
}

test "pool: signers with nothing to do sleep, also after they have signed" {
    Gate.reset();
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 2);
    defer pool.deinit();
    // What a signature leaves in the registers is what a wait without its fourth argument would read as its time
    // limit: the signers spun after their first job (2026-12-31).
    var units: [8]Unit = undefined;
    for (&units, 0..) |*u, i| {
        u.init(i, ed25519);
        try testing.expect(pool.submit(&u.job));
    }
    try Unit.all(units.len);
    for (0..20_000) |_| {
        if (pool.sleepers.load(.acquire) == 2) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    const before = usedMs();
    // Asleep, and they stay so: nothing wakes them, and their wait has no time limit.
    for (0..300) |_| {
        try testing.expectEqual(@as(u32, 2), pool.sleepers.load(.acquire));
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    // Two that turned in place would have used twice the time that passed; this is a quarter of that.
    try testing.expect(usedMs() - before < 150);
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

test "signers: a key that the configuration does not hold is the App's to sign with, also where there are signers" {
    Tally.calls.store(0, .release);
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 }, .server_config = &impatient });
    defer p.deinit();
    // The App's certificate with its key somewhere else: whoever answers `Notice.signature_needed` has it.
    const chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
    const away: tlsserver.CertifiedKey = .{ .chain = &chain, .key = null, .offload = .{ .schemes = &.{ed25519} } };
    p.apps[0].tls.certificate = .{ .fixed = &away };
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Tally.hold;
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 100 }};
    try p.run(&jobs);
    try testing.expectEqual(@as(u32, 1), p.apps[0].sign_asked.load(.acquire));
    try testing.expectEqual(@as(u32, 0), Tally.calls.load(.acquire));
    try testing.expectEqual(@as(u64, 0), sum(p.server.stats(0)));
}

test "signers: without memory for its job a handshake ends, and the next one is served" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 }, .server_config = &impatient, .ceiling = 64 << 20 });
    var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 10 }, .{ .remote = p.server.address(), .octets = 10 } };
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.shared.signing_fails.store(true, .release);
    try p.start();
    try p.begin(jobs[0..1]);
    try p.wait(@as([]Job, jobs[0..1]), app.allOver);
    try testing.expectEqual(.peer, jobs[0].closed.?);
    // The alert internal_error (80) as a QUIC error.
    try testing.expectEqual(@as(u62, 0x100 + 80), jobs[0].code);
    var s = p.server.stats(0);
    try testing.expectEqual(@as(u64, 1), s.signatures_failed);
    try testing.expectEqual(@as(u64, 1), sum(s));
    try testing.expectEqual(@as(usize, 0), held(&p));

    p.server.shared.signing_fails.store(false, .release);
    try p.run(jobs[1..2]);
    s = p.server.stats(0);
    try testing.expectEqual(@as(u64, 1), s.signatures);
    try testing.expectEqual(@as(u64, 2), sum(s));
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: when the signers have stopped a handshake that needs one ends, and nothing of its job is left" {
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 }, .server_config = &impatient, .ceiling = 64 << 20 });
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 10 }};
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    try p.start();
    // Not what a group does while its workers run: they stop first. A worker that is refused all the same
    // leaves nothing behind.
    p.server.signers.stop();
    try p.begin(&jobs);
    try p.wait(@as([]Job, &jobs), app.allOver);
    try testing.expectEqual(.peer, jobs[0].closed.?);
    try testing.expectEqual(@as(u62, 0x100 + 80), jobs[0].code);
    const s = p.server.stats(0);
    try testing.expectEqual(@as(u64, 1), s.signatures_failed);
    try testing.expectEqual(@as(u64, 0), s.signatures_out);
    try testing.expectEqual(@as(u64, 1), sum(s));
    try testing.expectEqual(@as(usize, 0), held(&p));
}

test "signers: a signature that is ready is said to its worker, and the flight leaves in the turn that takes it" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .signers = .{ .threads = 1 }, .ceiling = 64 << 20 });
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 10 }};
    defer p.deinit();
    p.apps[0].tls.sign_elsewhere = .all;
    p.server.signers.hold = Gate.hold;
    Gate.stopping = &p.server.signers.stopping;
    // The server's worker is driven from here: between two turns nothing moves it.
    try p.client.start();
    try p.begin(&jobs);
    // Left right after a turn, so that what the client sent until then has been taken.
    for (0..20_000) |_| {
        _ = try p.server.turn(0);
        if (outAt(&p, 1) and Gate.inOne({})) break;
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(outAt(&p, 1) and Gate.inOne({}));

    // The signer's word for a worker that may sleep: the mark that something is there for it.
    const w = &p.server.workers[0];
    Gate.released.store(1, .release);
    const began = std.Io.Clock.awake.now(app.io);
    while (w.signal.word.load(.acquire) & 1 == 0) {
        if (began.durationTo(std.Io.Clock.awake.now(app.io)).toSeconds() >= 10) return error.Stuck;
        std.atomic.spinLoopHint();
    }
    // One turn: the task hands the signature over and makes the connection ready, and what the handshake had
    // to say next is sent.
    const before = p.server.stats(0);
    _ = try p.server.turn(0);
    const after = p.server.stats(0);
    try testing.expectEqual(@as(u64, 1), after.signatures);
    try testing.expectEqual(@as(u64, 0), after.signatures_out);
    try testing.expect(after.sends > before.sends);

    for (0..20_000) |_| {
        if (app.allOver(&jobs)) break;
        _ = try p.server.turn(0);
        try app.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectEqual(Job.State.over, jobs[0].state.load(.acquire));
    try testing.expectEqual(@as(u64, 10), jobs[0].back);
    try testing.expectEqual(@as(usize, 0), held(&p));
    p.server.end();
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

// ── the other kind of job: a server's chain, for a client ───────────────────

const tlsclient = @import("tlsclient");

/// A chain job of a test's own.
const Verdict = struct {
    job: signers.Job,
    by: std.Thread.Id = undefined,
    finished: Value(bool) = .init(false),

    fn init(v: *Verdict, now_sec: i64) void {
        var req: tlsclient.quic.ChainRequest = .{ .chain_buf = undefined, .chain_len = 1, .ca = .self_signed, .anchors = &.{}, .now_sec = now_sec, .record = false };
        req.chain_buf[0] = &tlsserver.test_fixtures.ed25519_cert;
        v.* = .{ .job = .{ .done = done, .what = .{ .chain = .{ .request = req } } } };
    }

    fn done(job: *signers.Job) void {
        const v: *Verdict = @alignCast(@fieldParentPtr("job", job));
        v.by = std.Thread.getCurrentId();
        v.finished.store(true, .release);
    }

    fn wait(v: *const Verdict) !void {
        for (0..20_000) |_| {
            if (v.finished.load(.acquire)) return;
            try app.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.Stuck;
    }
};

test "pool: a chain is judged on a signer's thread, between signatures; one that is not trusted is a verdict too" {
    Gate.reset();
    var pool: signers.Pool = undefined;
    try pool.init(testing.allocator, app.io, 1);
    defer pool.deinit();
    const now = std.Io.Clock.real.now(app.io).toSeconds();
    var good: Verdict = undefined;
    good.init(now);
    var expired: Verdict = undefined;
    // A hundred years on.
    expired.init(now + 100 * 365 * 24 * 3600);
    var units: [2]Unit = undefined;
    units[0].init(0, ed25519);
    units[1].init(1, ed25519);
    try testing.expect(pool.submit(&units[0].job));
    try testing.expect(pool.submit(&good.job));
    try testing.expect(pool.submit(&expired.job));
    try testing.expect(pool.submit(&units[1].job));
    try Unit.all(2);
    try good.wait();
    try expired.wait();
    for (&units) |*u| try u.verifies();
    try testing.expectEqual(units[0].by, good.by);
    inline for (.{ &good, &expired }) |v| try testing.expectEqual(signers.Job.Result.done, v.job.result);
    const verdict = &good.job.what.chain.verdict;
    try testing.expectEqual(null, verdict.err);
    // What the caller's own thread would have said.
    const here = tlsclient.quic.checkChain(&good.job.what.chain.request);
    try testing.expectEqualSlices(u8, &here.of, &verdict.of);
    try testing.expectEqual(@as(?tlsclient.quic.Error, error.CertificateExpired), expired.job.what.chain.verdict.err);
}

fn chainsOf(s: root.Stats) u64 {
    return s.chains + s.chains_late + s.chains_here + s.signatures_out;
}

fn clientHeld(p: *const Pair) usize {
    return p.apps[Pair.most].held.octets.load(.acquire);
}

fn clientOneOut(p: *Pair) bool {
    return p.client.stats(0).signatures_out == 1;
}

fn clientThreeOut(p: *Pair) bool {
    return p.client.stats(0).signatures_out == 3;
}

fn clientOneLate(p: *Pair) bool {
    return p.client.stats(0).chains_late == 1;
}

test "chains: the chain of a server is judged on a signer's thread, and its worker hands the verdict to the connection" {
    Gate.reset();
    Tally.calls.store(0, .release);
    var p: Pair = .{};
    try p.init(.{ .client_signers = .{ .threads = 2 }, .client_ceiling = 64 << 20 });
    defer p.deinit();
    p.client.signers.hold = Tally.hold;
    try p.start();
    var jobs: [5]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 1000, .tls = &app.client_tls_elsewhere };
    try p.run(&jobs);
    const s = p.client.stats(0);
    try testing.expectEqual(@as(u64, 5), s.chains);
    try testing.expectEqual(@as(u64, 5), chainsOf(s));
    try testing.expectEqual(@as(u32, 5), Tally.calls.load(.acquire));
    // What was counted for the jobs is counted back, and the server saw clients like any other.
    try testing.expectEqual(@as(usize, 0), clientHeld(&p));
    try testing.expectEqual(@as(u64, 0), sum(p.server.stats(0)) + chainsOf(p.server.stats(0)));
}

test "chains: without the option nothing is asked; without signers, without memory for the job, or when they have stopped, the worker judges the chain itself" {
    for ([_]enum { no_option, no_signers, no_memory, stopped }{ .no_option, .no_signers, .no_memory, .stopped }) |how| {
        Tally.calls.store(0, .release);
        var p: Pair = .{};
        try p.init(.{ .client_signers = .{ .threads = if (how == .no_signers) 0 else 1 }, .client_ceiling = 64 << 20 });
        defer p.deinit();
        if (how != .no_signers) p.client.signers.hold = Tally.hold;
        if (how == .no_memory) p.client.shared.signing_fails.store(true, .release);
        try p.start();
        if (how == .stopped) p.client.signers.stop();
        var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 100 }, .{ .remote = p.server.address(), .octets = 100 } };
        if (how != .no_option) for (&jobs) |*j| {
            j.tls = &app.client_tls_elsewhere;
        };
        // Each is a connection like any other: nothing is refused for want of a thread.
        try p.run(&jobs);
        const s = p.client.stats(0);
        try testing.expectEqual(@as(u64, if (how == .no_option) 0 else 2), s.chains_here);
        try testing.expectEqual(s.chains_here, chainsOf(s));
        try testing.expectEqual(@as(u32, 0), Tally.calls.load(.acquire));
        try testing.expectEqual(@as(usize, 0), clientHeld(&p));
    }
}

test "chains: with as many jobs out as the bound says the worker judges the next chain itself, and the others go on" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .client_signers = .{ .threads = 1, .waiting = 1 }, .client_ceiling = 64 << 20 });
    var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 10, .tls = &app.client_tls_elsewhere }, .{ .remote = p.server.address(), .octets = 10, .tls = &app.client_tls_elsewhere } };
    defer p.deinit();
    p.client.signers.hold = Gate.hold;
    Gate.stopping = &p.client.signers.stopping;
    try p.start();
    try p.begin(jobs[0..1]);
    try p.wait(&p, clientOneOut);
    try p.wait({}, Gate.inOne);
    // One block: the job and the certificate behind it.
    const one = clientHeld(&p);
    try testing.expect(one > tlsserver.test_fixtures.ed25519_cert.len);
    // The second is not kept waiting behind the first, and nothing is allocated for it.
    try p.run(jobs[1..2]);
    var s = p.client.stats(0);
    try testing.expectEqual(@as(u64, 1), s.chains_here);
    try testing.expectEqual(@as(u64, 1), s.signatures_out);
    try testing.expectEqual(@as(u64, 0), s.chains);
    try testing.expectEqual(one, clientHeld(&p));
    // The first has not moved meanwhile: no verdict, no connection.
    try testing.expectEqual(Job.State.waiting, jobs[0].state.load(.acquire));

    Gate.released.store(1, .release);
    try p.wait(@as([]Job, jobs[0..1]), app.allOver);
    try testing.expectEqual(@as(u64, 10), jobs[0].back);
    s = p.client.stats(0);
    try testing.expectEqual(@as(u64, 1), s.chains);
    try testing.expectEqual(@as(u64, 2), chainsOf(s));
    try testing.expectEqual(@as(usize, 0), clientHeld(&p));
}

test "chains: a verdict that comes back for a connection that is gone is dropped, and the next chain is judged" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .client_signers = .{ .threads = 1 }, .client_ceiling = 64 << 20 });
    var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 10, .tls = &app.client_tls_elsewhere, .config = &impatient }, .{ .remote = p.server.address(), .octets = 10, .tls = &app.client_tls_elsewhere } };
    defer p.deinit();
    p.client.signers.hold = Gate.hold;
    Gate.stopping = &p.client.signers.stopping;
    try p.start();
    try p.begin(jobs[0..1]);
    try p.wait({}, Gate.inOne);
    // The client gives the handshake up while the signer has its chain.
    try p.wait(@as([]Job, jobs[0..1]), app.allOver);
    try testing.expectEqual(.handshake_timeout, jobs[0].closed.?);
    try testing.expectEqual(@as(u64, 0), jobs[0].back);
    try testing.expectEqual(@as(u64, 1), p.client.stats(0).signatures_out);
    try testing.expect(clientHeld(&p) != 0);

    // The copy of the chain is the job's: the verdict is computed though the connection is gone, and is nobody's.
    Gate.released.store(1, .release);
    try p.wait(&p, clientOneLate);
    try testing.expectEqual(@as(u64, 0), p.client.stats(0).chains);
    Gate.released.store(2, .release);
    try p.run(jobs[1..2]);
    const s = p.client.stats(0);
    try testing.expectEqual(@as(u64, 1), s.chains);
    try testing.expectEqual(@as(u64, 1), s.chains_late);
    try testing.expectEqual(@as(u64, 2), chainsOf(s));
    try testing.expectEqual(@as(usize, 0), clientHeld(&p));
}

test "chains: a chain that is not trusted ends that handshake with the alert the worker's own check gives, and the next one is served" {
    var lock: std.Io.RwLock = .init;
    var none: std.crypto.Certificate.Bundle = .empty;
    var strict = app.client_tls;
    // A bundle that holds nothing: the server's certificate has no issuer in it.
    strict.ca = .{ .bundle = .{ .gpa = testing.allocator, .io = app.io, .lock = &lock, .bundle = &none } };
    var code: [2]u62 = undefined;
    for (&code, 0..) |*seen, round| {
        strict.chain_elsewhere = round == 1;
        Tally.calls.store(0, .release);
        var p: Pair = .{};
        try p.init(.{ .client_signers = .{ .threads = 1 }, .client_ceiling = 64 << 20 });
        defer p.deinit();
        p.client.signers.hold = Tally.hold;
        try p.start();
        var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 10, .tls = &strict }, .{ .remote = p.server.address(), .octets = 10, .tls = &app.client_tls_elsewhere } };
        try p.begin(jobs[0..1]);
        try p.wait(@as([]Job, jobs[0..1]), app.allOver);
        try testing.expectEqual(.local, jobs[0].closed.?);
        try testing.expectEqual(@as(u64, 0), jobs[0].back);
        seen.* = jobs[0].code;
        try testing.expectEqual(@as(u32, @intCast(round)), Tally.calls.load(.acquire));
        // It went into its handshake, whatever it said.
        try testing.expectEqual(@as(u64, round), p.client.stats(0).chains);
        try p.run(jobs[1..2]);
        try testing.expectEqual(@as(u64, round + 1), p.client.stats(0).chains);
        try testing.expectEqual(@as(usize, 0), clientHeld(&p));
    }
    // An alert of TLS, and the same one.
    try testing.expect(code[0] >= 0x100 and code[0] < 0x200);
    try testing.expectEqual(code[0], code[1]);
}

test "chains: the group ends with chains out: the signers are joined and every job is freed" {
    Gate.reset();
    var p: Pair = .{};
    try p.init(.{ .client_signers = .{ .threads = 1 }, .client_ceiling = 64 << 20 });
    var jobs: [3]Job = undefined;
    defer p.deinit();
    p.client.signers.hold = Gate.hold;
    Gate.stopping = &p.client.signers.stopping;
    try p.start();
    for (&jobs) |*j| j.* = .{ .remote = p.server.address(), .octets = 10, .tls = &app.client_tls_elsewhere };
    try p.begin(&jobs);
    try p.wait(&p, clientThreeOut);
    try p.wait({}, Gate.inOne);
    try testing.expect(clientHeld(&p) != 0);

    // The workers' threads end first; then the signer finishes the one it has, and nobody takes the other two.
    p.client.end();
    try testing.expectEqual(@as(u32, 1), Gate.entered.load(.acquire));
    try testing.expectEqual(@as(?std.Thread, null), p.client.signers.signers[0].thread);
    try testing.expectEqual(@as(usize, 0), clientHeld(&p));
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
