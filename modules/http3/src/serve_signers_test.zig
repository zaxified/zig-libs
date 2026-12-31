// SPDX-License-Identifier: MIT

//! `Options.signers`: the signature of a handshake on other threads than the worker's, over loopback with our
//! own client. And one measurement, skipped unless `HTTP3_SIGNERS_BENCH=<handshakes>` asks for it (build
//! ReleaseFast): what a request on an open connection waits for while a wave of RSA handshakes comes.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const tlsserver = @import("tlsserver");
const testkit = @import("testkit");
const serve = @import("serve.zig");
const h = @import("serve_harness.zig");
const Io = std.Io;
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const Value = std.atomic.Value;
const fixtures = tlsserver.test_fixtures;
const certverify = tlsserver.certverify;

const RsaKey = @typeInfo(@FieldType(certverify.SecretKey, "rsa")).pointer.child;
const P256Key = @typeInfo(@FieldType(certverify.SecretKey, "ecdsa_p256")).pointer.child;

fn hello(_: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.writeAll("hello");
}

/// A configuration whose certificate has an RSA-2048 key. On the heap: the key alone is 12 KiB.
const Rsa = struct {
    key: RsaKey,
    chain: [1][]const u8,
    ck: tlsserver.CertifiedKey,
    tls: tlsserver.Config,

    fn create() !*Rsa {
        const r = try testing.allocator.create(Rsa);
        errdefer testing.allocator.destroy(r);
        try RsaKey.fromDer(&r.key, &fixtures.rsa2048_pkcs1);
        r.chain = .{&fixtures.rsa2048_cert};
        r.ck = .{ .chain = &r.chain, .key = .{ .rsa = &r.key } };
        r.tls = h.server_tls;
        r.tls.certificate = .{ .fixed = &r.ck };
        return r;
    }

    fn destroy(r: *Rsa) void {
        testing.allocator.destroy(r);
    }
};

/// What a test makes of the signers' test seam: each signer stands in its job while the gate is shut.
const Gate = struct {
    var open: Value(bool) = .init(true);
    var entered: Value(u32) = .init(0);

    fn reset() void {
        open.store(true, .release);
        entered.store(0, .release);
    }

    fn hold(_: *anyopaque) void {
        _ = entered.fetchAdd(1, .release);
        while (!open.load(.acquire)) h.io.sleep(.fromMilliseconds(1), .awake) catch {};
    }

    fn set(s: *serve.Server) void {
        s.engine.user.group.signers.hold = @ptrCast(&hold);
    }
};

fn one(c: *Client, s: *serve.Server) !void {
    var calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var v: Visit = .{ .client = c, .remote = s.address(), .calls = &calls };
    defer v.deinit();
    try c.run(&v);
    try calls[0].status("200");
    try testing.expectEqualStrings("hello", calls[0].body.items);
}

fn signatureFigures(s: *const serve.Server) [5]u64 {
    const t = s.stats().transport;
    return .{ t.signatures, t.signatures_late, t.signatures_refused, t.signatures_failed, t.signatures_out };
}

test "signers: an RSA key signs on a signer's thread, requests are served, the figures say so, and nothing stays counted" {
    Gate.reset();
    const r: *Rsa = try .create();
    defer r.destroy();
    var o = h.plain(hello, null);
    o.tls = &r.tls;
    o.signers = .{ .threads = 2 };
    // The server's end checks that every octet counted for a connection or a signature was counted back.
    o.connections.max_memory = 64 << 20;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    Gate.set(&s);
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    for (0..3) |_| try one(&c, &s);
    try testing.expectEqual([5]u64{ 3, 0, 0, 0, 0 }, signatureFigures(&s));
    // Each on a signer's thread.
    try testing.expectEqual(@as(u32, 3), Gate.entered.load(.acquire));
    s.stop(.{});
    try s.wait();
}

test "signers: none by default, and then every key signs on the worker; with them, only the kinds that are named" {
    const default = h.plain(hello, null).signers;
    try testing.expectEqual(@as(u16, 0), default.threads);
    try testing.expectEqual(@as(u32, 1024), default.waiting);
    try testing.expectEqual(tlsserver.Config.SignElsewhere{ .rsa = true }, default.keys);
    const r: *Rsa = try .create();
    defer r.destroy();
    const Case = struct { rsa: bool, signers: serve.Signers, off: u64 };
    for ([_]Case{
        // As it was before there were signers.
        .{ .rsa = true, .signers = .{}, .off = 0 },
        .{ .rsa = false, .signers = .{}, .off = 0 },
        // The kinds without threads are not read.
        .{ .rsa = true, .signers = .{ .keys = .all }, .off = 0 },
        // An Ed25519 key is not among the default's kinds.
        .{ .rsa = false, .signers = .{ .threads = 1 }, .off = 0 },
        .{ .rsa = false, .signers = .{ .threads = 1, .keys = .all }, .off = 1 },
        .{ .rsa = true, .signers = .{ .threads = 1, .keys = .{ .ed25519 = true } }, .off = 0 },
    }) |case| {
        var o = h.plain(hello, null);
        if (case.rsa) o.tls = &r.tls;
        o.signers = case.signers;
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, o);
        defer s.deinit();
        var c: Client = undefined;
        try c.init(s.address());
        defer c.deinit();
        try one(&c, &s);
        try testing.expectEqual([5]u64{ case.off, 0, 0, 0, 0 }, signatureFigures(&s));
    }
}

test "signers: a configuration that says its keys sign elsewhere changes nothing without threads" {
    // What `Options.tls` says there is not read: a server without signers would wait for a signature nobody makes.
    var tls = h.server_tls;
    tls.sign_elsewhere = .all;
    var o = h.plain(hello, null);
    o.tls = &tls;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    try one(&c, &s);
    try testing.expectEqual([5]u64{ 0, 0, 0, 0, 0 }, signatureFigures(&s));
}

test "signers: a connection with a configuration of its own signs on the worker" {
    const r: *Rsa = try .create();
    defer r.destroy();
    const Own = struct {
        fn admit(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client) serve.Admission.Verdict {
            const tls: *const tlsserver.Config = @ptrCast(@alignCast(ctx.?));
            return .{ .accept = .{ .tls = tls } };
        }
    };
    // The key is borrowed only until `gone`, so no signer gets it, whatever the configuration asks for.
    r.tls.sign_elsewhere = .all;
    var o = h.plain(hello, null);
    o.signers = .{ .threads = 1, .keys = .all };
    o.admission = .{ .ctx = &r.tls, .admit = Own.admit };
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    try one(&c, &s);
    try testing.expectEqual([5]u64{ 0, 0, 0, 0, 0 }, signatureFigures(&s));
}

test "signers: threads without room for a signature to wait are refused at init" {
    var o = h.plain(hello, null);
    o.signers = .{ .threads = 1, .waiting = 0 };
    var s: serve.Server = undefined;
    try testing.expectError(error.InvalidOptions, s.init(testing.allocator, h.io, o));
}

fn secondDone(_: void, v: *Visit) bool {
    return v.calls[1].end != .open;
}

fn firstDone(_: void, v: *Visit) bool {
    return v.calls[0].end != .open;
}

fn go(_: void, v: *Visit) void {
    v.calls[1].go = true;
}

fn oneOut(s: *serve.Server) bool {
    return s.stats().transport.signatures_out == 1 and Gate.entered.load(.acquire) == 2;
}

fn oneRefused(s: *serve.Server) bool {
    return s.stats().transport.signatures_refused == 1;
}

test "signers: while a signature is out an open connection is served, and the handshake beyond the bound is refused" {
    Gate.reset();
    defer Gate.open.store(true, .release);
    const r: *Rsa = try .create();
    defer r.destroy();
    var o = h.plain(hello, null);
    o.tls = &r.tls;
    o.signers = .{ .threads = 1, .waiting = 1 };
    o.connections.max_memory = 64 << 20;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    Gate.set(&s);
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();

    // One connection is open, and stays.
    var old_calls = [_]Call{ .{ .fields = h.request("GET", "/") }, .{ .fields = h.request("GET", "/"), .go = false } };
    var old: Visit = .{ .client = &c, .remote = s.address(), .calls = &old_calls, .stay = true };
    defer old.deinit();
    try c.send(&old);
    try c.until(&old, {}, firstDone);
    try testing.expectEqual([5]u64{ 1, 0, 0, 0, 0 }, signatureFigures(&s));

    // The signer stands in the signature of the next handshake.
    Gate.open.store(false, .release);
    var held_calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var held: Visit = .{ .client = &c, .remote = s.address(), .calls = &held_calls };
    defer held.deinit();
    try c.send(&held);
    try h.wait(&s, oneOut);

    // One more is one too many for this worker.
    var late_calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var late: Visit = .{ .client = &c, .remote = s.address(), .calls = &late_calls };
    defer late.deinit();
    try c.send(&late);
    try h.wait(&s, oneRefused);
    try c.join(&late);
    try testing.expect(late_calls[0].end != .whole);

    // The worker is not held up by either: the open connection asks and is answered.
    c.change(&old, {}, go);
    try c.until(&old, {}, secondDone);
    try old_calls[1].status("200");
    try testing.expectEqual([5]u64{ 1, 0, 1, 0, 1 }, signatureFigures(&s));
    try testing.expectEqual(Visit.State.open, held.state.load(.acquire));

    Gate.open.store(true, .release);
    try c.join(&held);
    try held_calls[0].status("200");
    try testing.expectEqual([5]u64{ 2, 0, 1, 0, 0 }, signatureFigures(&s));
    c.leave(&old);
    try c.join(&old);
    s.stop(.{});
    try s.wait();
}

test "signers: a server that ends with a signature out joins its signers, and nothing stays counted or allocated" {
    Gate.reset();
    defer Gate.open.store(true, .release);
    const r: *Rsa = try .create();
    defer r.destroy();
    var o = h.plain(hello, null);
    o.tls = &r.tls;
    o.signers = .{ .threads = 1 };
    o.connections.max_memory = 64 << 20;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    var ended = false;
    defer if (!ended) s.deinit();
    Gate.set(&s);
    var c: Client = undefined;
    var calls: [3][1]Call = undefined;
    var visits: [3]Visit = undefined;
    for (&calls, &visits) |*x, *v| {
        x.* = .{.{ .fields = h.request("GET", "/") }};
        v.* = .{ .client = &c, .remote = s.address(), .calls = x };
    }
    // After the client's thread has ended.
    defer for (&visits) |*v| v.deinit();
    try c.init(s.address());
    defer c.deinit();
    Gate.open.store(false, .release);
    for (&visits) |*v| try c.send(v);
    try h.wait(&s, struct {
        fn f(x: *serve.Server) bool {
            return x.stats().transport.signatures_out == 3 and Gate.entered.load(.acquire) == 1;
        }
    }.f);
    // The signer stands in one, two wait behind it. The end lets it finish that one and takes the others back; the
    // server's `deinit` asserts that no octet is still counted, and the test's allocator that none is still held.
    const Opener = struct {
        fn run() void {
            h.io.sleep(.fromMilliseconds(50), .awake) catch {};
            Gate.open.store(true, .release);
        }
    };
    const t = try std.Thread.spawn(.{}, Opener.run, .{});
    s.deinit();
    ended = true;
    t.join();
    try testing.expectEqual(@as(u32, 1), Gate.entered.load(.acquire));
}

fn oneFailed(s: *serve.Server) bool {
    return s.stats().transport.signatures_failed == 1;
}

test "signers: a handshake whose signature cannot be had is ended, the figures say so, and the next one is served" {
    var o = h.plain(hello, null);
    o.signers = .{ .threads = 1, .keys = .all };
    o.connections.max_memory = 64 << 20;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    // The transport's test seam: no memory for the job.
    const none = &s.engine.user.group.shared.signing_fails;
    none.store(true, .release);
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
    defer v.deinit();
    try c.send(&v);
    try h.wait(&s, oneFailed);
    try c.join(&v);
    try testing.expect(calls[0].end != .whole);
    try testing.expectEqual([5]u64{ 0, 0, 0, 1, 0 }, signatureFigures(&s));

    none.store(false, .release);
    try one(&c, &s);
    try testing.expectEqual([5]u64{ 1, 0, 0, 1, 0 }, signatureFigures(&s));
    s.stop(.{});
    try s.wait();
}

fn oneOutAndEntered(s: *serve.Server) bool {
    return s.stats().transport.signatures_out == 1 and Gate.entered.load(.acquire) == 1;
}

/// Read from another thread than the workers': pointers that are there or not.
fn noPlaceTaken(s: *serve.Server) bool {
    for (s.engine.user.group.workers) |*w| for (w.entries) |*e| {
        if (@atomicLoad(@TypeOf(e.*), e, .acquire) != null) return false;
    };
    return true;
}

fn oneLate(s: *serve.Server) bool {
    return s.stats().transport.signatures_late == 1;
}

test "signers: a signature that comes back after its handshake was given up is counted as late" {
    Gate.reset();
    defer Gate.open.store(true, .release);
    var o = h.plain(hello, null);
    o.signers = .{ .threads = 1, .keys = .all };
    o.connections.max_memory = 64 << 20;
    o.connections.handshake_timeout_ms = 300;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    Gate.set(&s);
    var c: Client = undefined;
    var calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
    // After the client's thread has ended: the visit is not waited for.
    defer v.deinit();
    try c.init(s.address());
    defer c.deinit();
    Gate.open.store(false, .release);
    try c.send(&v);
    try h.wait(&s, oneOutAndEntered);
    // The server gives the handshake up while the signer stands in its signature.
    try h.wait(&s, noPlaceTaken);
    try testing.expectEqual([5]u64{ 0, 0, 0, 0, 1 }, signatureFigures(&s));
    Gate.open.store(true, .release);
    try h.wait(&s, oneLate);
    try testing.expectEqual([5]u64{ 0, 1, 0, 0, 0 }, signatureFigures(&s));
    s.stop(.{});
    try s.wait();
}

// ── the measurement ─────────────────────────────────────────────────────────

fn nanoseconds() u64 {
    return @intCast(Io.Clock.awake.now(h.io).nanoseconds);
}

/// Microseconds for one signature of each kind, on this thread.
fn signTimes(r: *const Rsa) !void {
    var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
    try h.io.randomSecure(&seed);
    var csprng: std.Random.DefaultCsprng = .init(seed);
    const p256: P256Key = try .fromBytes(fixtures.p256_scalar);
    const ed: std.crypto.sign.Ed25519.SecretKey = try .fromBytes(fixtures.ed25519_secret);
    var message: [130]u8 = @splat(0x20);
    var out: [certverify.max_signature_len]u8 = undefined;
    const Kind = struct { name: []const u8, scheme: u16, key: certverify.SecretKey, n: u32 };
    for ([_]Kind{
        .{ .name = "RSA-2048 (PSS, SHA-256)", .scheme = 0x0804, .key = .{ .rsa = &r.key }, .n = 200 },
        .{ .name = "ECDSA P-256", .scheme = 0x0403, .key = .{ .ecdsa_p256 = &p256 }, .n = 2000 },
        .{ .name = "Ed25519", .scheme = 0x0807, .key = .{ .ed25519 = &ed }, .n = 2000 },
    }) |kind| {
        const began = nanoseconds();
        for (0..kind.n) |i| {
            message[129] = @truncate(i);
            _ = try certverify.signContent(@fromBackingInt(kind.scheme), kind.key, &message, csprng.random(), &out);
        }
        const each = (nanoseconds() - began) / kind.n;
        std.debug.print("sign {s}: {d}.{d:0>1} us\n", .{ kind.name, each / 1000, each % 1000 / 100 });
    }
}

const Wave = struct {
    client: Client = undefined,
    visits: []Visit,
    calls: [][1]Call,

    fn done(w: *const Wave) bool {
        for (w.visits) |*v| if (!v.over()) return false;
        return true;
    }
};

/// Sends the clients of both waves in bursts, with a pause between two: a burst is what stands in the worker's
/// way at once, and in the pause the open connection is alone.
const Pacer = struct {
    waves: *[2]Wave,
    failed: bool = false,

    const burst = 32;
    const pause_ms = 60;

    fn run(p: *Pacer) void {
        const all = p.waves[0].visits.len;
        var at: usize = 0;
        while (at < all) : (at += burst / 2) {
            for (p.waves) |*w| for (w.visits[at..@min(at + burst / 2, all)]) |*v| {
                if (!w.client.group.post(0, &v.task)) p.failed = true;
            };
            h.io.sleep(.fromMilliseconds(pause_ms), .awake) catch {};
        }
    }
};

/// `handshakes` new clients against one worker with an RSA key, in bursts of 32 every 60 ms, and meanwhile one
/// request after the other on a connection that was open before: how long each of those takes, in microseconds.
fn wave(r: *const Rsa, handshakes: usize, threads: u16) !void {
    const gpa = testing.allocator;
    var o = h.plain(hello, null);
    o.tls = &r.tls;
    o.signers = .{ .threads = threads, .waiting = 1 << 20 };
    o.connections.max = 4096;
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, o);
    defer s.deinit();

    const probes = 8000;
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    const calls = try gpa.alloc(Call, probes);
    defer gpa.free(calls);
    for (calls, 0..) |*x, i| x.* = .{ .fields = h.request("GET", "/"), .go = i == 0 };
    var open: Visit = .{ .client = &c, .remote = s.address(), .calls = calls, .stay = true };
    defer open.deinit();
    try c.send(&open);
    try c.until(&open, {}, firstDone);

    // Two clients' threads make the wave: one alone is slower than the server's worker.
    var waves: [2]Wave = undefined;
    for (&waves) |*w| {
        w.* = .{ .visits = try gpa.alloc(Visit, handshakes / 2), .calls = try gpa.alloc([1]Call, handshakes / 2) };
        try w.client.init(s.address());
        for (w.visits, w.calls) |*v, *x| {
            x.* = .{.{ .fields = h.request("GET", "/") }};
            v.* = .{ .client = &w.client, .remote = s.address(), .calls = x };
        }
    }
    defer for (&waves) |*w| {
        w.client.deinit();
        for (w.visits) |*v| v.deinit();
        gpa.free(w.visits);
        gpa.free(w.calls);
    };
    const took = try gpa.alloc(u64, probes);
    defer gpa.free(took);

    const began = nanoseconds();
    var pacer: Pacer = .{ .waves = &waves };
    const pacing = try std.Thread.spawn(.{}, Pacer.run, .{&pacer});
    var n: usize = 0;
    var i: usize = 1;
    while (i < probes and !(waves[0].done() and waves[1].done())) : (i += 1) {
        const asked = nanoseconds();
        c.lock.lockUncancelable(h.io);
        calls[i].go = true;
        open.link.?.wake();
        c.lock.unlock(h.io);
        while (true) {
            c.lock.lockUncancelable(h.io);
            const answered = calls[i].end != .open;
            c.lock.unlock(h.io);
            if (answered) break;
            if (nanoseconds() - asked > 20 * std.time.ns_per_s) {
                pacing.join();
                return error.Stuck;
            }
            // Not a spin: the threads that are measured need the processors.
            h.io.sleep(.{ .nanoseconds = 20_000 }, .awake) catch {};
        }
        took[n] = (nanoseconds() - asked) / 1000;
        n += 1;
    }
    pacing.join();
    try testing.expect(!pacer.failed);
    const wall_ms = (nanoseconds() - began) / std.time.ns_per_ms;
    for (&waves) |*w| try h.wait(w, struct {
        fn f(x: *Wave) bool {
            return x.done();
        }
    }.f);
    var served: usize = 0;
    for (&waves) |*w| for (w.calls) |*x| {
        served += @intFromBool(x[0].end == .whole);
    };
    if (n == 0) return error.Stuck;
    std.mem.sort(u64, took[0..n], {}, std.sort.asc(u64));
    var slow: [2]usize = .{ 0, 0 };
    for (took[0..n]) |us| {
        slow[0] += @intFromBool(us > 2_000);
        slow[1] += @intFromBool(us > 10_000);
    }
    const t = s.stats().transport;
    std.debug.print(
        "signers {d}: {d} handshakes ({d} served, {d} off the worker, {d} refused) in {d} ms; {d} requests on the open connection: median {d} us, p90 {d} us, p99 {d} us, longest {d} us, {d} over 2 ms, {d} over 10 ms\n",
        .{ threads, handshakes, served, t.signatures, t.signatures_refused, wall_ms, n, took[n / 2], took[n * 9 / 10], took[n * 99 / 100], took[n - 1], slow[0], slow[1] },
    );
    // Requests that were never asked are still its own.
    c.quit(&open);
    try c.join(&open);
}

test "measure: a request on an open connection while a wave of RSA handshakes comes, with the key on the worker and off it" {
    const asked = testkit.getEnv("HTTP3_SIGNERS_BENCH") orelse return error.SkipZigTest;
    const handshakes = try std.fmt.parseInt(usize, asked, 10);
    const r: *Rsa = try .create();
    defer r.destroy();
    try signTimes(r);
    for ([_]u16{ 0, 2, 0, 2 }) |threads| try wave(r, handshakes, threads);
}
