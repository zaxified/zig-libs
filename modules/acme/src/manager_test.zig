// SPDX-License-Identifier: MIT

//! Manager tests: a scripted issuer over committed fixtures
//! (`testdata/manager_fixtures.zig`, `tools/gen_manager_fixtures.sh`), an
//! injected clock, `MemStorage`. The fixtures' validity windows are fixed,
//! so every schedule below is exact.

const std = @import("std");
const testkit = @import("testkit");
const http = @import("http");
const rsa = @import("rsa");
const router = @import("router");
const Manager = @import("Manager.zig");
const Client = @import("Client.zig");
const storage = @import("storage.zig");
const jws = @import("jws.zig");
const x509 = @import("x509.zig");
const ownstack = @import("ownstack.zig");
const SigningCa = @import("signing_ca_test.zig").SigningCa;
const fx = @import("testdata/manager_fixtures.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;

const day = std.time.s_per_day;
/// 2026-01-01T00:00:00Z, the fixtures' usual notBefore.
const day0: i64 = 1767225600;

const a_names: []const []const u8 = &.{ "a.example", "www.a.example" };

fn chainOf(comptime leaf: []const u8) []const u8 {
    return leaf ++ "\n" ++ fx.ca_pem ++ "\n";
}

const FakeClock = struct {
    t: i64,
    fn clock(c: *FakeClock) Manager.Clock {
        return .{ .ctx = c, .now = now };
    }
    fn now(ctx: ?*anyopaque) i64 {
        const c: *FakeClock = @ptrCast(@alignCast(ctx.?));
        return c.t;
    }
};

/// Hands out scripted results in order; records what it was asked.
const FakeIssuer = struct {
    name: []const u8 = "fake",
    script: []const Step,
    at: usize = 0,
    calls: usize = 0,
    last_replaces: ?[64]u8 = null,
    last_names: [4][32]u8 = undefined,
    last_names_len: usize = 0,
    ari_window: ?Manager.Window = null,
    window_calls: usize = 0,
    /// Make `window` fail (not `NotSupported`), with this Retry-After.
    window_fail: bool = false,
    window_fail_retry_after_s: ?u64 = null,
    /// Make `issue` slow (needs `io`), for the concurrency tests.
    io: ?std.Io = null,
    delay_ms: u32 = 0,
    /// Calls inside `issue` right now, and the most ever at once.
    in_flight: std.atomic.Value(u32) = .init(0),
    max_in_flight: std.atomic.Value(u32) = .init(0),
    /// Run this allocator out of memory once a certificate is handed out.
    starve: ?*testing.FailingAllocator = null,

    const Step = union(enum) {
        ok: struct { chain: []const u8, key: []const u8 },
        fail: struct { problem: []const u8, retry_after_s: ?u64 = null },
    };

    fn issuer(f: *FakeIssuer, with_ari: bool) Manager.Issuer {
        return .{ .ctx = f, .name = f.name, .issue = issue, .renewal_window = if (with_ari) window else null };
    }

    fn issue(ctx: *anyopaque, gpa: Allocator, req: *const Manager.IssueRequest, diag: *Manager.Diagnostics) Manager.IssueError!Manager.Issued {
        const f: *FakeIssuer = @ptrCast(@alignCast(ctx));
        const now_in = f.in_flight.fetchAdd(1, .acq_rel) + 1;
        defer _ = f.in_flight.fetchSub(1, .acq_rel);
        _ = f.max_in_flight.fetchMax(now_in, .acq_rel);
        f.calls += 1;
        if (f.io) |io| if (f.delay_ms != 0) {
            const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(f.delay_ms), .clock = .awake };
            d.sleep(io) catch {};
        };
        f.last_replaces = null;
        if (req.replaces) |r| {
            var b: [64]u8 = @splat(0);
            @memcpy(b[0..@min(r.len, 64)], r[0..@min(r.len, 64)]);
            f.last_replaces = b;
        }
        f.last_names_len = @min(req.names.len, 4);
        for (req.names[0..f.last_names_len], 0..) |n, i| {
            f.last_names[i] = @splat(0);
            @memcpy(f.last_names[i][0..@min(n.len, 32)], n[0..@min(n.len, 32)]);
        }
        if (f.at >= f.script.len) {
            diag.note("script exhausted");
            return error.IssueFailed;
        }
        const s = f.script[f.at];
        f.at += 1;
        switch (s) {
            .ok => |o| {
                const chain = try gpa.dupe(u8, o.chain);
                errdefer gpa.free(chain);
                const key = try gpa.dupe(u8, o.key);
                if (f.starve) |a| a.fail_index = a.alloc_index;
                return .{ .chain_pem = chain, .key_pem = key, .not_after = 0 };
            },
            .fail => |fl| {
                diag.note(fl.problem);
                diag.retry_after_s = fl.retry_after_s;
                return error.IssueFailed;
            },
        }
    }

    fn window(ctx: *anyopaque, chain_pem: []const u8, diag: *Manager.Diagnostics) Manager.IssueError!Manager.Window {
        _ = chain_pem;
        const f: *FakeIssuer = @ptrCast(@alignCast(ctx));
        f.window_calls += 1;
        if (f.window_fail) {
            diag.retry_after_s = f.window_fail_retry_after_s;
            return error.IssueFailed;
        }
        return f.ari_window orelse error.NotSupported;
    }
};

/// Records events.
const Recorder = struct {
    installed: usize = 0,
    failed: usize = 0,
    storage_failed: usize = 0,
    ocsp_stapled: usize = 0,
    ocsp_revoked: usize = 0,
    ocsp_failed: usize = 0,
    last_source: ?Manager.Event.Source = null,
    last_issuer: [16]u8 = @splat(0),
    last_not_after: i64 = 0,
    last_retry_at: i64 = 0,
    last_problem: [64]u8 = @splat(0),

    fn hook(r: *Recorder) Manager.EventHook {
        return .{ .ctx = r, .call = call };
    }

    fn call(ctx: ?*anyopaque, ev: *const Manager.Event) void {
        const r: *Recorder = @ptrCast(@alignCast(ctx.?));
        switch (ev.*) {
            .installed => |i| {
                r.installed += 1;
                r.last_source = i.source;
                r.last_not_after = i.not_after;
                r.last_issuer = @splat(0);
                if (i.issuer) |n| @memcpy(r.last_issuer[0..@min(n.len, 16)], n[0..@min(n.len, 16)]);
            },
            .failed => |f| {
                r.failed += 1;
                r.last_retry_at = f.retry_at;
                r.last_problem = @splat(0);
                @memcpy(r.last_problem[0..@min(f.problem.len, 64)], f.problem[0..@min(f.problem.len, 64)]);
            },
            .storage_failed => r.storage_failed += 1,
            .ocsp => |o| {
                switch (o.kind) {
                    .stapled => r.ocsp_stapled += 1,
                    .revoked => r.ocsp_revoked += 1,
                    .failed => r.ocsp_failed += 1,
                }
            },
        }
    }

    fn issuerIs(r: *const Recorder, name: []const u8) bool {
        return std.mem.eql(u8, std.mem.sliceTo(&r.last_issuer, 0), name);
    }

    fn problemIs(r: *const Recorder, p: []const u8) bool {
        return std.mem.eql(u8, std.mem.sliceTo(&r.last_problem, 0), p);
    }
};

const Fixture = struct {
    threaded: std.Io.Threaded,
    mem: storage.MemStorage,
    clock: FakeClock,
    rec: Recorder = .{},

    fn init(f: *Fixture, t: i64) void {
        f.* = .{
            .threaded = std.Io.Threaded.init(testing.allocator, .{}),
            .mem = storage.MemStorage.init(testing.allocator),
            .clock = .{ .t = t },
        };
    }

    fn deinit(f: *Fixture) void {
        f.mem.deinit();
        f.threaded.deinit();
    }

    fn manager(f: *Fixture, extra: Manager.Options) Manager {
        var o = extra;
        o.storage = f.mem.storage();
        o.clock = f.clock.clock();
        o.on_event = f.rec.hook();
        o.random_seed = 7;
        o.node_id = "node-a";
        return Manager.init(f.threaded.io(), testing.allocator, o) catch unreachable;
    }
};

fn opts() Manager.Options {
    return .{ .storage = undefined };
}

fn expectServes(m: *Manager, sni: []const u8, want_chain: []const u8) !void {
    var mat = (try m.certificate(testing.allocator, sni)) orelse return error.TestExpectedCertificate;
    defer mat.deinit(testing.allocator);
    try testing.expectEqualStrings(want_chain, mat.chain_pem);
}

// ── checkPair ───────────────────────────────────────────────────────────────

test "checkPair: verifies chain, coverage, key and time" {
    const gpa = testing.allocator;
    const t = day0 + 30 * day;
    const ok = try Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, t, &.{});
    try testing.expectEqual(day0, ok.not_before);
    try testing.expectEqual(day0 + 90 * day, ok.not_after);

    // With the CA as an explicit anchor too.
    const ca_der = try @import("x509.zig").pemDecode(gpa, "CERTIFICATE", fx.ca_pem);
    defer gpa.free(ca_der);
    _ = try Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, t, &.{ca_der});
    // The leaf alone with the CA anchor: the anchor completes the path.
    _ = try Manager.checkPair(gpa, a_names, fx.a1_crt, fx.a1_key, t, &.{ca_der});

    try testing.expectError(error.KeyMismatch, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a2_key, t, &.{}));
    try testing.expectError(error.KeyMismatch, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), "not a key", t, &.{}));
    try testing.expectError(error.NameNotCovered, Manager.checkPair(gpa, &.{"b.example"}, chainOf(fx.a1_crt), fx.a1_key, t, &.{}));
    try testing.expectError(error.NameNotCovered, Manager.checkPair(gpa, &.{"*.a.example"}, chainOf(fx.a1_crt), fx.a1_key, t, &.{}));
    try testing.expectError(error.Expired, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, day0 + 90 * day, &.{}));
    try testing.expectError(error.MalformedChain, Manager.checkPair(gpa, a_names, "", fx.a1_key, t, &.{}));
    // A leaf alone, no anchors: the leaf would be its own anchor, and it is
    // not self-signed — nothing verifies.
    try testing.expectError(error.Untrusted, Manager.checkPair(gpa, a_names, fx.a1_crt, fx.a1_key, t, &.{}));
    // Some other certificate as the only anchor.
    const b1_der = try @import("x509.zig").pemDecode(gpa, "CERTIFICATE", fx.b1_crt);
    defer gpa.free(b1_der);
    try testing.expectError(error.Untrusted, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, t, &.{b1_der}));

    // Wildcards: the literal wildcard, its base, and a name under it.
    _ = try Manager.checkPair(gpa, &.{ "*.w.example", "w.example", "x.w.example" }, chainOf(fx.wild_crt), fx.wild_key, t, &.{});
    try testing.expectError(error.NameNotCovered, Manager.checkPair(gpa, &.{"a.b.w.example"}, chainOf(fx.wild_crt), fx.wild_key, t, &.{}));
    // A fresh certificate judged before its notBefore (clock skew) still passes.
    _ = try Manager.checkPair(gpa, a_names, chainOf(fx.a2_crt), fx.a2_key, day0 + 58 * day, &.{});
}

// ── the managed set ─────────────────────────────────────────────────────────

test "manage: issue, store, serve, renew at two thirds with replaces, restart from storage" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();

    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        .{ .ok = .{ .chain = chainOf(fx.a2_crt), .key = fx.a2_key } },
    } };
    {
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(&.{ "A.example", "www.a.example" }); // lower-cased

        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "a.example"));
        const next = m.maintain();
        try testing.expectEqual(@as(usize, 1), fake.calls);
        try testing.expect(fake.last_replaces == null); // first issuance
        try testing.expectEqualStrings("a.example", std.mem.sliceTo(&fake.last_names[0], 0));
        try testing.expectEqual(@as(usize, 1), f.rec.installed);
        try testing.expectEqual(Manager.Event.Source.issued, f.rec.last_source.?);
        try testing.expect(f.rec.issuerIs("fake"));
        try testing.expectEqual(day0 + 60 * day, next); // 2/3 of 90 days
        try testing.expectEqual(@as(usize, 1), f.mem.count()); // key + chain, one value
        try expectServes(&m, "www.a.example", chainOf(fx.a1_crt));
        try expectServes(&m, "A.EXAMPLE.", chainOf(fx.a1_crt)); // case + trailing dot
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "b.example"));

        // Not due yet: nothing happens.
        f.clock.t = day0 + 59 * day;
        _ = m.maintain();
        try testing.expectEqual(@as(usize, 1), fake.calls);

        // Due: renewed, with the ARI `replaces` of the old certificate.
        f.clock.t = day0 + 60 * day;
        const next2 = m.maintain();
        try testing.expectEqual(@as(usize, 2), fake.calls);
        try testing.expect(fake.last_replaces != null);
        try testing.expectEqual(@as(usize, 2), f.rec.installed);
        try expectServes(&m, "a.example", chainOf(fx.a2_crt));
        try testing.expectEqual(day0 + 59 * day + 60 * day, next2);
    }
    // A restart on the same storage serves the renewed certificate without
    // asking the issuer.
    f.clock.t = day0 + 61 * day;
    var fake2: FakeIssuer = .{ .script = &.{} };
    var m2 = f.manager(opts());
    defer m2.deinit();
    try m2.addIssuer(fake2.issuer(false));
    try m2.manage(a_names);
    _ = m2.maintain();
    try testing.expectEqual(@as(usize, 0), fake2.calls);
    try testing.expectEqual(Manager.Event.Source.storage, f.rec.last_source.?);
    try expectServes(&m2, "a.example", chainOf(fx.a2_crt));
}

test "renewAt: a forced renewal issues anew, at once or from a given time, and survives a failure" {
    var f: Fixture = undefined;
    f.init(day0 + 58 * day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        .{ .fail = .{ .problem = "rate limited" } },
        .{ .ok = .{ .chain = chainOf(fx.a2_crt), .key = fx.a2_key } },
    } };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(&.{ "a.example", "www.a.example" });
    try testing.expect(!m.renewAt("b.example", null));
    try testing.expect(!m.renewAt("", null));
    _ = m.maintain(); // a1, due by itself only at day 60
    try testing.expectEqual(@as(usize, 1), fake.calls);

    // Scheduled: by a second name, an hour ahead. Nothing before then.
    const at = f.clock.t + 3600;
    try testing.expect(m.renewAt("WWW.a.example.", at));
    try testing.expectEqual(at, m.maintain());
    try testing.expectEqual(@as(usize, 1), fake.calls);

    f.clock.t = at;
    const retry = m.maintain(); // the issuer fails
    try testing.expectEqual(@as(usize, 2), fake.calls);
    try testing.expectEqual(at + 60, retry);
    f.clock.t = retry;
    _ = m.maintain(); // still owed: a2
    try testing.expectEqual(@as(usize, 3), fake.calls);
    try expectServes(&m, "a.example", chainOf(fx.a2_crt));
    // Answered: nothing more is ordered.
    f.clock.t += 60;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 3), fake.calls);
}

test "renewAt: null is now and cuts a back-off short; the stored certificate is not taken back" {
    var f: Fixture = undefined;
    f.init(day0 + 58 * day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
    } };
    {
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        _ = m.maintain();
    }
    // A restart: a1 is in storage and was never loaded when the request comes.
    var fake2: FakeIssuer = .{ .script = &.{
        .{ .fail = .{ .problem = "down", .retry_after_s = 3600 } },
        .{ .ok = .{ .chain = chainOf(fx.a2_crt), .key = fx.a2_key } },
    } };
    var m2 = f.manager(opts());
    defer m2.deinit();
    try m2.addIssuer(fake2.issuer(false));
    try m2.manage(a_names);
    try testing.expect(m2.renewAt("a.example", null));
    try testing.expect(m2.maintain() > f.clock.t + 60); // a1 loaded and served; the order failed
    try testing.expectEqual(@as(usize, 1), fake2.calls);
    try expectServes(&m2, "a.example", chainOf(fx.a1_crt));

    try testing.expect(m2.renewAt("a.example", null)); // again: no waiting
    _ = m2.maintain();
    try testing.expectEqual(@as(usize, 2), fake2.calls);
    try expectServes(&m2, "a.example", chainOf(fx.a2_crt));
    f.clock.t += 60;
    _ = m2.maintain();
    try testing.expectEqual(@as(usize, 2), fake2.calls);
}

/// A clock another thread may move.
const JumpClock = struct {
    t: std.atomic.Value(i64),
    fn clock(c: *JumpClock) Manager.Clock {
        return .{ .ctx = c, .now = now };
    }
    fn now(ctx: ?*anyopaque) i64 {
        const c: *JumpClock = @ptrCast(@alignCast(ctx.?));
        return c.t.load(.acquire);
    }
};

fn runTask(m: *Manager) error{Canceled}!void {
    return m.run();
}

test "run: a wall-clock jump (a suspended host waking up) renews within seconds, not after the awake time that was left" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var jc: JumpClock = .{ .t = .init(day0 + day) };
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        .{ .ok = .{ .chain = chainOf(fx.a2_crt), .key = fx.a2_key } },
    } };
    var m = Manager.init(f.threaded.io(), testing.allocator, .{ .storage = f.mem.storage(), .clock = jc.clock(), .random_seed = 7, .node_id = "node-a" }) catch unreachable;
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    const io = f.threaded.io();
    var fut = io.concurrent(runTask, .{&m}) catch return error.SkipZigTest;
    var waited: u32 = 0;
    while (@atomicLoad(usize, &fake.calls, .acquire) < 1 and waited < 500) : (waited += 1) io.sleep(.fromMilliseconds(10), .awake) catch break;
    try testing.expectEqual(@as(usize, 1), @atomicLoad(usize, &fake.calls, .acquire));
    // The host sleeps for weeks: the awake clock did not move, the wall clock did. `run` was waiting for
    // the renewal 60 days away (the wait is capped at an hour of awake seconds).
    jc.t.store(day0 + 61 * day, .release);
    waited = 0;
    while (@atomicLoad(usize, &fake.calls, .acquire) < 2 and waited < 400) : (waited += 1) io.sleep(.fromMilliseconds(10), .awake) catch break;
    const renewed = @atomicLoad(usize, &fake.calls, .acquire);
    _ = fut.cancel(io) catch {};
    try testing.expectEqual(@as(usize, 2), renewed);
}

test "manage: a stored certificate past its renewal point is served and renewed" {
    var f: Fixture = undefined;
    f.init(day0 + 70 * day); // a1 renews at day 60
    defer f.deinit();
    const s = f.mem.storage();
    try s.store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));

    var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "CA down" } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    // Installed from storage first, then the renewal attempt failed — and
    // the stored certificate keeps serving.
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(usize, 1), f.rec.failed);
    try expectServes(&m, "a.example", chainOf(fx.a1_crt));
}

test "manage: failures back off 1 min doubling, Retry-After wins, cap holds" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .fail = .{ .problem = "boom" } },
        .{ .fail = .{ .problem = "boom" } },
        .{ .fail = .{ .problem = "rate limited", .retry_after_s = 3 * 3600 } },
        .{ .fail = .{ .problem = "boom" } },
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
    } };
    var m = f.manager(.{ .storage = undefined, .max_backoff_s = 600 });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);

    const t0 = f.clock.t;
    try testing.expectEqual(t0 + 60, m.maintain());
    try testing.expect(f.rec.problemIs("boom"));
    try testing.expectEqual(t0 + 60, f.rec.last_retry_at);
    // Before the retry time nothing is attempted.
    f.clock.t = t0 + 59;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    f.clock.t = t0 + 60;
    try testing.expectEqual(t0 + 60 + 120, m.maintain());
    f.clock.t = t0 + 180;
    try testing.expectEqual(t0 + 180 + 3 * 3600, m.maintain()); // Retry-After beats 240 s
    f.clock.t = t0 + 180 + 3 * 3600;
    const t3 = f.clock.t;
    try testing.expectEqual(t3 + 480, m.maintain()); // 2^3 min = 480 ≤ cap 600
    f.clock.t = t3 + 480;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 5), fake.calls);
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
    try testing.expectEqual(@as(usize, 4), f.rec.failed);
}

test "issuers: fallback in order, a chain that fails the checks counts as a failure" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var one: FakeIssuer = .{
        .name = "one",
        .script = &.{
            // Wrong key for the chain: rejected before storage.
            .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.b1_key } },
        },
    };
    var two: FakeIssuer = .{ .name = "two", .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
    } };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(one.issuer(false));
    try m.addIssuer(two.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), one.calls);
    try testing.expectEqual(@as(usize, 1), two.calls);
    try testing.expect(f.rec.issuerIs("two"));
    try testing.expectEqual(@as(usize, 0), f.rec.failed);

    // Everything failing: one event, carrying the last issuer's problem.
    var three: FakeIssuer = .{ .name = "three", .script = &.{.{ .ok = .{ .chain = chainOf(fx.b1_crt), .key = fx.b1_key } }} };
    var m2 = f.manager(opts());
    defer m2.deinit();
    try m2.addIssuer(three.issuer(false));
    try m2.manage(&.{"c.example"});
    _ = m2.maintain();
    try testing.expectEqual(@as(usize, 1), f.rec.failed);
    try testing.expect(f.rec.problemIs("issued certificate does not cover every name"));
}

test "issuers: random policy spreads over issuers (seeded)" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    const ok: FakeIssuer.Step = .{ .ok = .{ .chain = chainOf(fx.b1_crt), .key = fx.b1_key } };
    var x: FakeIssuer = .{ .name = "x", .script = &@as([16]FakeIssuer.Step, @splat(ok)) };
    var y: FakeIssuer = .{ .name = "y", .script = &@as([16]FakeIssuer.Step, @splat(ok)) };
    // Sixteen managers, sixteen seeds: each issuer goes first sometimes, and
    // only the first is asked (it succeeds).
    for (0..16) |seed| {
        var o = opts();
        o.issuer_policy = .random;
        var m = f.manager(o);
        m.prng = std.Random.DefaultPrng.init(seed);
        defer m.deinit();
        try m.addIssuer(x.issuer(false));
        try m.addIssuer(y.issuer(false));
        try m.manage(&.{"b.example"});
        f.mem.storage().delete("certificates/b.example.pem") catch {};
        _ = m.maintain();
    }
    try testing.expectEqual(@as(usize, 16), x.calls + y.calls);
    try testing.expect(x.calls > 0 and y.calls > 0);
}

test "schedule: ten days or less renews at half the lifetime" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.short_crt), .key = fx.short_key } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(&.{"s.example"});
    try testing.expectEqual(day0 + 3 * day, m.maintain());
    // The window is a share of the lifetime, so a short certificate is not
    // renewed again at once — autocert with a fixed `RenewBefore` longer than
    // the lifetime re-issues in a loop (tools/autocert_lead).
    try testing.expectEqual(day0 + 3 * day, m.maintain());
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

test "schedule: the largest renewal_window_pct still waits for 1% of a short lifetime" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.short_crt), .key = fx.short_key } }} };
    var o = opts();
    o.renewal_window_pct = 99;
    var m = f.manager(o);
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(&.{"s.example"});
    const six_days: i64 = 6 * day;
    try testing.expectEqual(day0 + 6 * day - @divFloor(six_days * 99, 100), m.maintain());
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

fn maintainOnce(m: *Manager) void {
    _ = m.maintain();
}

test "fleet: two nodes on one storage due at once issue one certificate" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{
            .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
            .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        },
        .io = f.threaded.io(),
        .delay_ms = 200,
    };
    var m1 = f.manager(opts());
    defer m1.deinit();
    var o2 = opts();
    o2.storage = f.mem.storage();
    o2.clock = f.clock.clock();
    o2.random_seed = 8;
    o2.node_id = "node-b";
    var m2 = try Manager.init(f.threaded.io(), testing.allocator, o2);
    defer m2.deinit();
    try m1.addIssuer(fake.issuer(false));
    try m2.addIssuer(fake.issuer(false));
    try m1.manage(a_names);
    try m2.manage(a_names);

    // node-a is inside the CA round trip when node-b's turn comes.
    const th = try std.Thread.spawn(.{}, maintainOnce, .{&m1});
    while (fake.in_flight.load(.acquire) == 0) std.atomic.spinLoopHint();
    try testing.expectEqual(f.clock.t + 60, m2.maintain());
    th.join();
    try testing.expectEqual(@as(usize, 1), fake.calls);

    // node-b's next look adopts node-a's certificate; the CA was asked once.
    f.clock.t += 60;
    _ = m2.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try expectServes(&m1, "a.example", chainOf(fx.a1_crt));
    try expectServes(&m2, "www.a.example", chainOf(fx.a1_crt));
}

test "schedule: renewal_window_pct; the default server name answers an empty SNI" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    var o = opts();
    o.renewal_window_pct = 10; // the last 9 of 90 days
    o.default_server_name = "www.a.example";
    var m = f.manager(o);
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    try testing.expectEqual(day0 + 81 * day, m.maintain());
    try expectServes(&m, "", chainOf(fx.a1_crt));
}

test "ARI: the window decides, polled again at Retry-After, unchanged window keeps its pick" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .ari_window = .{ .start = day0 + 40 * day, .end = day0 + 41 * day, .retry_after_s = 7200 },
    };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(true));
    try m.manage(a_names);
    // Issue; the ARI poll is due at once.
    try testing.expectEqual(f.clock.t, m.maintain());
    // Poll: the renewal moves into the window; next poll in two hours.
    const next = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.window_calls);
    try testing.expectEqual(f.clock.t + 7200, next);
    // Renewal time inside the window, reported once the poll is far.
    f.clock.t += 7200;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), fake.window_calls);
    m.mutex.lockUncancelable(m.io);
    const renew_at = m.entries.items[0].renew_at;
    m.mutex.unlock(m.io);
    try testing.expect(renew_at >= day0 + 40 * day and renew_at <= day0 + 41 * day);
    // Same window again: same pick.
    f.clock.t += 7200;
    _ = m.maintain();
    m.mutex.lockUncancelable(m.io);
    try testing.expectEqual(renew_at, m.entries.items[0].renew_at);
    m.mutex.unlock(m.io);

    // An issuer without ARI: polling stops (ari_at null), 2/3 rule stands.
    var f2: Fixture = undefined;
    f2.init(day0 + day);
    defer f2.deinit();
    var plain: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    var m2 = f2.manager(opts());
    defer m2.deinit();
    try m2.addIssuer(plain.issuer(true)); // offers the hook, answers NotSupported
    try m2.manage(a_names);
    _ = m2.maintain();
    try testing.expectEqual(day0 + 60 * day, m2.maintain());
    try testing.expectEqual(@as(usize, 1), plain.window_calls);
}

test "fleet: another node's lock defers, its stored result is adopted" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    const s = f.mem.storage();
    try testing.expect(try s.tryLock("issue/a.example", "node-b", f.clock.t, 900));

    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    try testing.expectEqual(f.clock.t + 60, m.maintain());
    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expectEqual(@as(usize, 0), f.rec.failed); // waiting is not failing

    // node-b finishes: its certificate lands in storage.
    try s.store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
    f.clock.t += 60;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expectEqual(Manager.Event.Source.storage, f.rec.last_source.?);
    try expectServes(&m, "a.example", chainOf(fx.a1_crt));
}

test "serving: wildcard lookup covers one label; unmanage" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.wild_crt), .key = fx.wild_key } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(&.{ "*.w.example", "w.example" });
    try testing.expectError(error.AlreadyManaged, m.manage(&.{"w.example"}));
    try testing.expectError(error.InvalidName, m.manage(&.{"bad name"}));
    try testing.expectError(error.InvalidName, m.manage(&.{}));
    _ = m.maintain();
    try expectServes(&m, "x.w.example", chainOf(fx.wild_crt));
    try expectServes(&m, "w.example", chainOf(fx.wild_crt));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "a.b.w.example"));
    try testing.expect(!m.unmanage("w.example")); // not the first name
    try testing.expect(m.unmanage("*.w.example"));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "w.example"));
    try m.manage(&.{"w.example"}); // the names are free again
}

// ── on-demand ───────────────────────────────────────────────────────────────

const Policy = struct {
    asked: usize = 0,
    fn allow(ctx: ?*anyopaque, name: []const u8) bool {
        const p: *Policy = @ptrCast(@alignCast(ctx.?));
        p.asked += 1;
        return std.mem.endsWith(u8, name, ".example") and !std.mem.startsWith(u8, name, "evil");
    }
};

test "on-demand: policy, rate limit, failure back-off, then renewed by maintain" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } },
        .{ .fail = .{ .problem = "no" } },
        .{ .ok = .{ .chain = chainOf(fx.od2_crt), .key = fx.od2_key } },
    } };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{
        .ctx = &policy,
        .allow = Policy.allow,
        .rate = .{ .max = 2, .window_s = 60 },
        .failure_backoff_s = 300,
    } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));

    try expectServes(&m, "od.example", chainOf(fx.od1_crt));
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try expectServes(&m, "od.example", chainOf(fx.od1_crt)); // cached
    try testing.expectEqual(@as(usize, 1), fake.calls);

    // Refused by policy: the CA is never asked.
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "evil.example"));
    try testing.expectEqual(@as(usize, 1), fake.calls);
    // A failure: no certificate, and none asked for again during the back-off.
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od2.example"));
    try testing.expectEqual(@as(usize, 2), fake.calls);
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od2.example"));
    try testing.expectEqual(@as(usize, 2), fake.calls);
    // The background never retries a name that has no certificate: only a
    // handshake asking for it does.
    f.clock.t += 3600;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), fake.calls);
    f.clock.t -= 3600;
    // Rate limit: two issuances in the window are used up.
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "other.example"));
    try testing.expectEqual(@as(usize, 2), fake.calls);
    // After the back-off the failed name is tried again.
    f.clock.t += 300;
    try expectServes(&m, "od2.example", chainOf(fx.od2_crt));
    try testing.expectEqual(@as(usize, 3), fake.calls);

    // On-demand names are managed: maintain renews them when due.
    f.clock.t = day0 + 61 * day;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 5), fake.calls); // both due, script exhausted → failures
}

test "on-demand: max_cached forgets an idle name, whose certificate comes back from storage without the CA" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } },
        .{ .ok = .{ .chain = chainOf(fx.od2_crt), .key = fx.od2_key } },
    } };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{
        .ctx = &policy,
        .allow = Policy.allow,
        .rate = .{ .max = 10, .window_s = 60 },
        .max_cached = 1,
    } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try expectServes(&m, "od.example", chainOf(fx.od1_crt));
    try testing.expectEqual(@as(usize, 1), m.entries.items.len);
    // A second name passes the limit of one: the first is forgotten, not served from memory any more.
    try expectServes(&m, "od2.example", chainOf(fx.od2_crt));
    try testing.expectEqual(@as(usize, 1), m.entries.items.len);
    try testing.expectEqual(@as(usize, 2), fake.calls);
    // The first again: the forgotten one is loaded from storage (the issuer's script is spent, so a CA call would fail).
    try expectServes(&m, "od.example", chainOf(fx.od1_crt));
    try testing.expectEqual(@as(usize, 2), fake.calls);
    try testing.expectEqual(@as(usize, 1), m.entries.items.len);
}

fn askThread(m: *Manager, got: *std.atomic.Value(u32)) void {
    var mat = (m.certificate(testing.allocator, "od.example") catch return) orelse return;
    defer mat.deinit(testing.allocator);
    if (std.mem.eql(u8, mat.chain_pem, chainOf(fx.od1_crt))) _ = got.fetchAdd(1, .monotonic);
}

test "on-demand: concurrent handshakes for one name share one issuance" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } }},
        .io = f.threaded.io(),
        .delay_ms = 100,
    };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    var got: std.atomic.Value(u32) = .init(0);
    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, askThread, .{ &m, &got });
    for (threads) |t| t.join();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(u32, 4), got.load(.monotonic));
}

/// MemStorage whose writes fail (reads still work).
const BrokenStore = struct {
    mem: *storage.MemStorage,
    fn storageOf(b: *BrokenStore) storage.Storage {
        return .{ .ptr = b, .vtable = &vt };
    }
    const vt: storage.Storage.VTable = .{ .load = load, .store = store, .delete = del, .tryLock = tryLock, .unlock = unlock };
    fn of(p: *anyopaque) *BrokenStore {
        return @ptrCast(@alignCast(p));
    }
    fn load(p: *anyopaque, gpa: Allocator, path: []const u8) storage.Error![]u8 {
        return of(p).mem.storage().vtable.load(of(p).mem, gpa, path);
    }
    fn store(_: *anyopaque, _: []const u8, _: []const u8) storage.Error!void {
        return error.StorageFailed;
    }
    fn del(_: *anyopaque, _: []const u8) storage.Error!void {}
    fn tryLock(p: *anyopaque, name: []const u8, owner: []const u8, t: i64, lease: u32) storage.Error!bool {
        return of(p).mem.storage().vtable.tryLock(of(p).mem, name, owner, t, lease);
    }
    fn unlock(p: *anyopaque, name: []const u8, owner: []const u8) void {
        of(p).mem.storage().vtable.unlock(of(p).mem, name, owner);
    }
};

test "storage: a failed write still serves the certificate, and says so" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var broken: BrokenStore = .{ .mem = &f.mem };
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    var m = f.manager(opts());
    m.options.storage = broken.storageOf();
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
    try testing.expectEqual(@as(usize, 1), f.rec.storage_failed);
    try expectServes(&m, "a.example", chainOf(fx.a1_crt));
    try testing.expectEqual(@as(usize, 0), f.mem.count());
}

// ── a check that could not be made ──────────────────────────────────────────

test "could not look: no memory while the stored pair is checked orders nothing, and is tried again" {
    var k: usize = 0;
    while (true) : (k += 1) {
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        try f.mem.storage().store("certificates/a.example.pem", fx.a1_key ++ "\n" ++ comptime chainOf(fx.a1_crt));
        var fake: FakeIssuer = .{ .script = &.{} };
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        var m = f.manager(opts());
        m.gpa = failing.allocator();
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        failing.fail_index = failing.alloc_index + k;
        _ = m.maintain();
        const starved = failing.has_induced_failure;
        failing.fail_index = std.math.maxInt(usize);
        try testing.expectEqual(@as(usize, 0), fake.calls);
        if (f.rec.installed == 0) {
            try testing.expectEqual(@as(usize, 1), f.rec.failed);
            try testing.expect(f.rec.problemIs("no memory or no thread to check the stored certificate with"));
            f.clock.t += 60;
            _ = m.maintain();
        }
        try testing.expectEqual(@as(usize, 1), f.rec.installed);
        try testing.expectEqual(@as(usize, 0), fake.calls);
        if (!starved) break;
    }
    try testing.expect(k > 2);
}

test "could not look: no memory after an issuance keeps the certificate, no second order" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .starve = &failing,
    };
    var m = f.manager(opts());
    m.gpa = failing.allocator();
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    failing.fail_index = std.math.maxInt(usize);
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(usize, 0), f.rec.installed);
    try testing.expectEqual(@as(usize, 1), f.rec.failed);
    // Not even the store had memory: the certificate is kept in the manager.
    try testing.expectEqual(@as(usize, 0), f.mem.count());

    f.clock.t += 60;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
    try testing.expectEqual(Manager.Event.Source.issued, f.rec.last_source.?);
    try testing.expectEqual(@as(usize, 1), f.mem.count());
    try expectServes(&m, "a.example", chainOf(fx.a1_crt));
}

test "could not look: no thread for an ML-DSA key, before and after an issuance, orders nothing more" {
    const gpa = testing.allocator;
    var kp: x509.MlDsaKeyPair = .{ .set = .ml_dsa_44, .seed = @splat(0x21) };
    const csr = try x509.csrDer(gpa, &kp, &.{"a.example"});
    defer gpa.free(csr);
    var ca = try SigningCa.init(gpa, 7, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    const chain = try ca.issue(gpa, csr, day0, day0 + 90 * day);
    defer gpa.free(chain);
    const key = try x509.mlDsaPrivateKeyToPem(gpa, &kp);
    defer gpa.free(key);
    const pair = try std.mem.concat(gpa, u8, &.{ key, "\n", chain });
    defer gpa.free(pair);
    var o = opts();
    o.trust_anchors = &.{ca.ca_der};
    defer ownstack.test_refuse_threads = false;

    for ([_]bool{ true, false }) |stored_before| {
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        if (stored_before) try f.mem.storage().store("certificates/a.example.pem", pair);
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chain, .key = key } }} };
        var m = f.manager(o);
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(&.{"a.example"});
        const orders: usize = if (stored_before) 0 else 1;

        ownstack.test_refuse_threads = true;
        _ = m.maintain();
        try testing.expectEqual(orders, fake.calls);
        try testing.expectEqual(@as(usize, 0), f.rec.installed);
        try testing.expectEqual(@as(usize, 1), f.rec.failed);
        try testing.expectEqual(@as(usize, 1), f.mem.count());
        // Still no thread: still no order.
        f.clock.t += 60;
        _ = m.maintain();
        try testing.expectEqual(orders, fake.calls);
        try testing.expectEqual(@as(usize, 2), f.rec.failed);

        ownstack.test_refuse_threads = false;
        f.clock.t += 120;
        _ = m.maintain();
        try testing.expectEqual(orders, fake.calls);
        try testing.expectEqual(@as(usize, 1), f.rec.installed);
        try expectServes(&m, "a.example", chain);
    }
}

/// An ML-DSA-44 key and chains for it under a test CA: checking such a pair
/// needs a thread, which the tests can refuse.
const MlPairs = struct {
    ca: SigningCa,
    key: []u8,
    csr: []u8,

    fn init() !MlPairs {
        const gpa = testing.allocator;
        var kp: x509.MlDsaKeyPair = .{ .set = .ml_dsa_44, .seed = @splat(0x21) };
        const csr = try x509.csrDer(gpa, &kp, &.{"a.example"});
        errdefer gpa.free(csr);
        var ca = try SigningCa.init(gpa, 7, 1735689600, 2051222400);
        errdefer ca.deinit(gpa);
        return .{ .ca = ca, .key = try x509.mlDsaPrivateKeyToPem(gpa, &kp), .csr = csr };
    }

    fn deinit(p: *MlPairs) void {
        p.ca.deinit(testing.allocator);
        testing.allocator.free(p.key);
        testing.allocator.free(p.csr);
    }

    /// 90 days from `from`.
    fn chain(p: *MlPairs, from: i64) ![]u8 {
        return p.ca.issue(testing.allocator, p.csr, from, from + 90 * day);
    }

    fn pair(p: *MlPairs, c: []const u8) ![]u8 {
        return std.mem.concat(testing.allocator, u8, &.{ p.key, "\n", c });
    }
};

const one_name: []const []const u8 = &.{"a.example"};
const one_key = "certificates/a.example.pem";

fn expectStored(f: *Fixture, want: []const u8) !void {
    const got = try f.mem.storage().load(testing.allocator, one_key);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "unchecked: a renewed certificate that could not be checked does not replace the stored one" {
    var p = try MlPairs.init();
    defer p.deinit();
    const old = try p.chain(day0);
    defer testing.allocator.free(old);
    const new = try p.chain(day0 + 60 * day);
    defer testing.allocator.free(new);
    const old_pair = try p.pair(old);
    defer testing.allocator.free(old_pair);
    var o = opts();
    o.trust_anchors = &.{p.ca.ca_der};
    defer ownstack.test_refuse_threads = false;

    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    try f.mem.storage().store(one_key, old_pair);
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = new, .key = p.key } }} };
    var m = f.manager(o);
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(one_name);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), f.rec.installed);

    // Due for renewal, and no thread: the pair held needs no check, so it does
    // not put the order off; the new one cannot be checked.
    f.clock.t = day0 + 61 * day;
    ownstack.test_refuse_threads = true;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
    try expectStored(&f, old_pair);

    ownstack.test_refuse_threads = false;
    f.clock.t += 700;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(usize, 2), f.rec.installed);
    try expectServes(&m, "a.example", new);
}

test "unchecked: a newer certificate in storage is taken, not overwritten" {
    var p = try MlPairs.init();
    defer p.deinit();
    const ours = try p.chain(day0);
    defer testing.allocator.free(ours);
    const newer = try p.chain(day0 + day);
    defer testing.allocator.free(newer);
    const newer_pair = try p.pair(newer);
    defer testing.allocator.free(newer_pair);
    var o = opts();
    o.trust_anchors = &.{p.ca.ca_der};
    defer ownstack.test_refuse_threads = false;

    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = ours, .key = p.key } }} };
    var m = f.manager(o);
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(one_name);
    ownstack.test_refuse_threads = true;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    // Another node stores a newer one.
    try f.mem.storage().store(one_key, newer_pair);
    ownstack.test_refuse_threads = false;
    f.clock.t += 700;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try expectServes(&m, "a.example", newer);
    try expectStored(&f, newer_pair);
}

test "unchecked: an on-demand name keeps it across handshakes when storage refuses it" {
    var p = try MlPairs.init();
    defer p.deinit();
    const chain = try p.chain(day0);
    defer testing.allocator.free(chain);
    defer ownstack.test_refuse_threads = false;

    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var broken: BrokenStore = .{ .mem = &f.mem };
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chain, .key = p.key } }} };
    var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der}, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    m.options.storage = broken.storageOf();
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    ownstack.test_refuse_threads = true;
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "a.example"));
    ownstack.test_refuse_threads = false;
    f.clock.t += 3600;
    try expectServes(&m, "a.example", chain);
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

/// A store whose reads fail while `down`.
const UnreadableStore = struct {
    mem: *storage.MemStorage,
    down: bool = true,
    /// Another node holds every lock.
    lock_busy: bool = false,
    fn storageOf(b: *UnreadableStore) storage.Storage {
        return .{ .ptr = b, .vtable = &vt };
    }
    const vt: storage.Storage.VTable = .{ .load = load, .store = store, .delete = del, .tryLock = tryLock, .unlock = unlock };
    fn of(p: *anyopaque) *UnreadableStore {
        return @ptrCast(@alignCast(p));
    }
    fn load(p: *anyopaque, gpa: Allocator, path: []const u8) storage.Error![]u8 {
        if (of(p).down) return error.StorageFailed;
        return of(p).mem.storage().vtable.load(of(p).mem, gpa, path);
    }
    fn store(p: *anyopaque, path: []const u8, value: []const u8) storage.Error!void {
        return of(p).mem.storage().vtable.store(of(p).mem, path, value);
    }
    fn del(_: *anyopaque, _: []const u8) storage.Error!void {}
    fn tryLock(p: *anyopaque, name: []const u8, owner: []const u8, t: i64, lease: u32) storage.Error!bool {
        if (of(p).lock_busy) return false;
        return of(p).mem.storage().vtable.tryLock(of(p).mem, name, owner, t, lease);
    }
    fn unlock(p: *anyopaque, name: []const u8, owner: []const u8) void {
        of(p).mem.storage().vtable.unlock(of(p).mem, name, owner);
    }
};

test "unreadable storage: no certificate held, the order waits a bounded number of attempts" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var store: UnreadableStore = .{ .mem = &f.mem };
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    var m = f.manager(opts());
    m.options.storage = store.storageOf();
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    for (0..Manager.max_unreadable_loads) |i| {
        _ = m.maintain();
        try testing.expectEqual(@as(usize, 0), fake.calls);
        try testing.expectEqual(i + 1, f.rec.failed);
        f.clock.t += 3600;
    }
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
}

test "unreadable storage: a certificate held and due is ordered at once" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    try f.mem.storage().store(one_key, fx.a1_key ++ "\n" ++ comptime chainOf(fx.a1_crt));
    var store: UnreadableStore = .{ .mem = &f.mem, .down = false };
    var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "no" } }} };
    var m = f.manager(opts());
    m.options.storage = store.storageOf();
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
    store.down = true;
    f.clock.t = day0 + 80 * day;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

test "unreadable storage: an on-demand name counts across handshakes" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var store: UnreadableStore = .{ .mem = &f.mem };
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } }} };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    m.options.storage = store.storageOf();
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    for (0..Manager.max_unreadable_loads) |_| {
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
        try testing.expectEqual(@as(usize, 0), fake.calls);
        f.clock.t += 3600;
    }
    try expectServes(&m, "od.example", chainOf(fx.od1_crt));
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

test "an RSA key of a size that is not offered is InvalidBits" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const kp = try testing.allocator.create(rsa.KeyPair);
    defer testing.allocator.destroy(kp);
    try testing.expectError(error.InvalidBits, jws.generateRsaKeyPairOwnStack(kp, 2047, threaded.io()));
}

test "an RSA certificate key is generated and signs a CSR from a 512 KiB thread" {
    const Job = struct {
        kp: *rsa.KeyPair,
        io: std.Io,
        ok: bool = false,
        fn run(j: *@This()) void {
            jws.generateRsaKeyPairOwnStack(j.kp, 2048, j.io) catch return;
            const csr = x509.csrDer(testing.allocator, j.kp, &.{"a.example"}) catch return;
            testing.allocator.free(csr);
            j.ok = true;
        }
    };
    const kp = try testing.allocator.create(rsa.KeyPair);
    defer testing.allocator.destroy(kp);
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var job: Job = .{ .kp = kp, .io = threaded.io() };
    const thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, Job.run, .{&job});
    thread.join();
    try testing.expect(job.ok);

    defer ownstack.test_refuse_threads = false;
    ownstack.test_refuse_threads = true;
    try testing.expectError(error.ThreadUnavailable, jws.generateRsaKeyPairOwnStack(kp, 2048, threaded.io()));
    try testing.expectError(error.ThreadUnavailable, x509.csrDer(testing.allocator, kp, &.{"a.example"}));
}

test "on-demand: without the option an unknown name gets nothing" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "")); // no default name
}

// ── challenges ──────────────────────────────────────────────────────────────

fn runWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: std.Io.Reader = .fixed(bytes);
    var out: std.Io.Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = r.handler(),
        .context = r,
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn hApp(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll("app");
}

const challenge_req: Client.ChallengeRequest = .{
    .type = .http_01,
    .identifier = "a.example",
    .ip = false,
    .wildcard = false,
    .token = "tok-123_ABC",
    .key_authorization = "tok-123_ABC.THUMB",
};

test "HTTP-01: solver + middleware; redirect fallback; another node answers from storage" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .http_redirect = true, .distributed_challenges = true });
    defer m.deinit();
    const solvers = m.challengeSolvers();
    try testing.expectEqual(Client.ChallengeType.http_01, solvers[0].type);
    try solvers[0].present(solvers[0].ctx, &challenge_req);

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(m.httpMiddleware());
    try r.get("/", hApp);
    var buf: [1024]u8 = undefined;

    const hit = runWire(&r, "GET /.well-known/acme-challenge/tok-123_ABC HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, hit, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, hit, "\r\n\r\ntok-123_ABC.THUMB"));
    const miss = runWire(&r, "GET /.well-known/acme-challenge/nope HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    // Not a base64url token: never looked up (nor read from storage).
    const odd = runWire(&r, "GET /.well-known/acme-challenge/tok.123 HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, odd, "HTTP/1.1 404"));
    try testing.expect(std.mem.startsWith(u8, miss, "HTTP/1.1 404"));
    const redirect = runWire(&r, "GET /x?y=1 HTTP/1.1\r\nHost: a.example:80\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, redirect, "HTTP/1.1 302"));
    try testing.expect(std.mem.find(u8, redirect, "\r\nLocation: https://a.example/x?y=1\r\n") != null);
    const post = runWire(&r, "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, post, "HTTP/1.1 400"));
    const bad_host = runWire(&r, "GET / HTTP/1.1\r\nHost: a.example\"x\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, bad_host, "HTTP/1.1 400"));

    // A second node on the same storage answers the token it never saw.
    var m2 = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer m2.deinit();
    var r2 = router.Router.init(testing.allocator);
    defer r2.deinit();
    try r2.use(m2.httpMiddleware());
    try r2.get("/", hApp);
    const remote = runWire(&r2, "GET /.well-known/acme-challenge/tok-123_ABC HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.endsWith(u8, remote, "\r\n\r\ntok-123_ABC.THUMB"));
    // Without redirect, other paths pass through.
    const app = runWire(&r2, "GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.endsWith(u8, app, "\r\n\r\napp"));

    // Cleanup removes it everywhere.
    solvers[0].cleanup(solvers[0].ctx, &challenge_req);
    const gone = runWire(&r2, "GET /.well-known/acme-challenge/tok-123_ABC HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, gone, "HTTP/1.1 404"));
    try testing.expectEqual(@as(usize, 0), f.mem.count());
}

test "TLS-ALPN-01: solver publishes locally and to storage; another node serves it" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer m.deinit();
    var m2 = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer m2.deinit();
    const solvers = m.challengeSolvers();
    var req = challenge_req;
    req.type = .tls_alpn_01;
    try solvers[1].present(solvers[1].ctx, &req);

    var local = (try m.tlsAlpnMaterial(testing.allocator, "a.example")).?;
    defer local.deinit(testing.allocator);
    var remote = (try m2.tlsAlpnMaterial(testing.allocator, "a.example")).?;
    defer remote.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, local.cert_der, remote.cert_der);
    try testing.expectEqualStrings(local.key_pem, remote.key_pem);
    try testing.expect(std.mem.startsWith(u8, remote.key_pem, "-----BEGIN EC PRIVATE KEY-----"));
    try testing.expectEqual(@as(?Client.TlsAlpnResponder.Material, null), try m2.tlsAlpnMaterial(testing.allocator, "b.example"));

    solvers[1].cleanup(solvers[1].ctx, &req);
    try testing.expectEqual(@as(?Client.TlsAlpnResponder.Material, null), try m2.tlsAlpnMaterial(testing.allocator, "a.example"));
    try testing.expectEqual(@as(?Client.TlsAlpnResponder.Material, null), try m.tlsAlpnMaterial(testing.allocator, "a.example"));
}

// ── accounts, names, limiter ────────────────────────────────────────────────

test "loadOrCreateAccountKey: generated once, then loaded" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    const io = f.threaded.io();
    const s = f.mem.storage();
    var k1: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&k1));
    try Manager.loadOrCreateAccountKey(&k1, io, testing.allocator, s, "ca-one", .es256);
    var k2: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&k2));
    try Manager.loadOrCreateAccountKey(&k2, io, testing.allocator, s, "ca-one", .es256);
    var b1: [jws.AnyPublicKey.max_sec1_len]u8 = undefined;
    var b2: [jws.AnyPublicKey.max_sec1_len]u8 = undefined;
    try testing.expectEqualSlices(u8, k1.publicKey().uncompressedSec1(&b1), k2.publicKey().uncompressedSec1(&b2));
    // Another issuer gets its own account.
    var k3: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&k3));
    try Manager.loadOrCreateAccountKey(&k3, io, testing.allocator, s, "ca-two", .es384);
    try testing.expectEqual(jws.Alg.es384, k3.alg());
    try testing.expectError(error.UnsupportedKeyType, Manager.loadOrCreateAccountKey(&k3, io, testing.allocator, s, "ca-three", .rs256));
    try testing.expectError(error.InvalidKey, Manager.loadOrCreateAccountKey(&k3, io, testing.allocator, s, "../x", .es256));
}

test "loadOrCreateAccountKey: an ML-DSA key is stored as the PKCS#8 seed form and loads back; a stored key wins over `alg`" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    const io = f.threaded.io();
    const s = f.mem.storage();
    inline for (.{ jws.Alg.ml_dsa_44, jws.Alg.ml_dsa_65, jws.Alg.ml_dsa_87 }) |alg| {
        const issuer = "ca-" ++ @tagName(alg);
        var made: jws.AnyKeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&made));
        try Manager.loadOrCreateAccountKey(&made, io, testing.allocator, s, issuer, alg);
        try testing.expectEqual(alg, made.alg());
        try testing.expect(!std.mem.allEqual(u8, &@field(made, @tagName(alg)).seed, 0));

        var path_buf: [storage.max_key_len]u8 = undefined;
        const pem = try s.load(testing.allocator, Manager.accountKeyPath(&path_buf, issuer));
        defer testing.allocator.free(pem);
        try testing.expect(std.mem.startsWith(u8, pem, "-----BEGIN PRIVATE KEY-----"));
        var cert_form: x509.MlDsaKeyPair = undefined; // the same file is a certificate-key PEM
        defer std.crypto.secureZero(u8, std.mem.asBytes(&cert_form));
        try x509.mlDsaPrivateKeyFromPem(&cert_form, pem);
        try testing.expectEqualSlices(u8, &@field(made, @tagName(alg)).seed, &cert_form.seed);

        var back: jws.AnyKeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
        try Manager.loadOrCreateAccountKey(&back, io, testing.allocator, s, issuer, .es256);
        try testing.expectEqual(alg, back.alg());
        try testing.expect(back.publicKey().eql(made.publicKey()));
    }
    // An EC key stored before stays what it is when the caller asks for ML-DSA.
    var ec: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ec));
    try Manager.loadOrCreateAccountKey(&ec, io, testing.allocator, s, "ca-old", .es256);
    var again: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&again));
    try Manager.loadOrCreateAccountKey(&again, io, testing.allocator, s, "ca-old", .ml_dsa_65);
    try testing.expectEqual(jws.Alg.es256, again.alg());
    try testing.expect(again.publicKey().eql(ec.publicKey()));
}

/// A storage whose first `load` misses what is there: the window between
/// `loadOrCreateAccountKey`'s load and its create, in which another node
/// stored its key (audit L7, 2026-10-18).
const RacedStorage = struct {
    inner: storage.Storage,
    missed: bool = false,
    vt: storage.Storage.VTable = undefined,

    fn of(ptr: *anyopaque) *RacedStorage {
        return @ptrCast(@alignCast(ptr));
    }
    fn load(ptr: *anyopaque, gpa: Allocator, path: []const u8) storage.Error![]u8 {
        const r = of(ptr);
        if (!r.missed) {
            r.missed = true;
            return error.NotFound;
        }
        return r.inner.vtable.load(r.inner.ptr, gpa, path);
    }
    fn store(ptr: *anyopaque, path: []const u8, value: []const u8) storage.Error!void {
        return of(ptr).inner.vtable.store(of(ptr).inner.ptr, path, value);
    }
    fn delete(ptr: *anyopaque, path: []const u8) storage.Error!void {
        return of(ptr).inner.vtable.delete(of(ptr).inner.ptr, path);
    }
    fn create(ptr: *anyopaque, path: []const u8, value: []const u8) storage.Error!bool {
        return of(ptr).inner.vtable.create.?(of(ptr).inner.ptr, path, value);
    }
    fn tryLock(ptr: *anyopaque, name: []const u8, owner: []const u8, now: i64, lease_s: u32) storage.Error!bool {
        return of(ptr).inner.vtable.tryLock(of(ptr).inner.ptr, name, owner, now, lease_s);
    }
    fn unlock(ptr: *anyopaque, name: []const u8, owner: []const u8) void {
        of(ptr).inner.vtable.unlock(of(ptr).inner.ptr, name, owner);
    }
    /// Every call forwarded to `inner`; `create` only if `inner` has one.
    fn storage_(r: *RacedStorage) storage.Storage {
        r.vt = .{
            .load = load,
            .store = store,
            .delete = delete,
            .create = if (r.inner.vtable.create != null) create else null,
            .tryLock = tryLock,
            .unlock = unlock,
        };
        return .{ .ptr = r, .vtable = &r.vt };
    }
};

test "loadOrCreateAccountKey: a key stored meanwhile by another node wins (L7)" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    const io = f.threaded.io();
    var first: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&first));
    try Manager.loadOrCreateAccountKey(&first, io, testing.allocator, f.mem.storage(), "ca-one", .es256);
    // The second node's load misses that key; its create must then refuse
    // to replace it and hand back the stored one, not its own fresh key.
    var raced: RacedStorage = .{ .inner = f.mem.storage() };
    var second: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&second));
    try Manager.loadOrCreateAccountKey(&second, io, testing.allocator, raced.storage_(), "ca-one", .es256);
    try testing.expect(raced.missed);
    var b1: [jws.AnyPublicKey.max_sec1_len]u8 = undefined;
    var b2: [jws.AnyPublicKey.max_sec1_len]u8 = undefined;
    try testing.expectEqualSlices(u8, first.publicKey().uncompressedSec1(&b1), second.publicKey().uncompressedSec1(&b2));
    // A backend without `create` (load-then-store) takes the same path.
    var legacy_vt = f.mem.storage().vtable.*;
    legacy_vt.create = null;
    var raced2: RacedStorage = .{ .inner = .{ .ptr = f.mem.storage().ptr, .vtable = &legacy_vt } };
    var third: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&third));
    try Manager.loadOrCreateAccountKey(&third, io, testing.allocator, raced2.storage_(), "ca-one", .es256);
    try testing.expectEqualSlices(u8, first.publicKey().uncompressedSec1(&b1), third.publicKey().uncompressedSec1(&b2));
}

test "issuerName: storage-safe directory names" {
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("acme-v02.api.letsencrypt.org-directory", Manager.issuerName(&buf, Client.letsencrypt_production));
    try testing.expectEqualStrings("127.0.0.1-14000-dir", Manager.issuerName(&buf, "https://127.0.0.1:14000/dir"));
    try testing.expectEqualStrings("-", Manager.issuerName(&buf, "https://"));
    try testing.expect(storage.validKey(Manager.issuerName(&buf, "https://x.example/a b?c=d#e")));
}

// ── review findings (2026-10-16) ────────────────────────────────────────────

fn askName(m: *Manager, name: []const u8, got: *std.atomic.Value(u32)) void {
    var mat = (m.certificate(testing.allocator, name) catch return) orelse return;
    mat.deinit(testing.allocator);
    _ = got.fetchAdd(1, .monotonic);
}

test "review H1: one issuer is never driven by two threads at once" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{
        .script = &.{
            .{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } },
            .{ .ok = .{ .chain = chainOf(fx.od2_crt), .key = fx.od2_key } },
        },
        .io = f.threaded.io(),
        .delay_ms = 100,
    };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    var got: std.atomic.Value(u32) = .init(0);
    // Two different names: two entries, one issuer — the calls must queue.
    // The script answers in call order (od1 first), so the second thread
    // starts only once the first is inside `issue`, holding the issuer: it
    // then has to queue behind it, and the answers meet the right names.
    // Spawned together, od2 won the issuer in ~3 % of runs, got od1's
    // certificate (refused: does not cover the name) and the test failed
    // (scheduled CI 44076840159, reproduced 12/400 locally).
    const t1 = try std.Thread.spawn(.{}, askName, .{ &m, "od.example", &got });
    var spins: usize = 0;
    while (fake.max_in_flight.load(.acquire) == 0) : (spins += 1) {
        if (spins > 50_000_000) break; // never hang: the asserts below then fail
        std.Thread.yield() catch {};
    }
    const t2 = try std.Thread.spawn(.{}, askName, .{ &m, "od2.example", &got });
    t1.join();
    t2.join();
    try testing.expectEqual(@as(usize, 2), fake.calls);
    try testing.expectEqual(@as(u32, 1), fake.max_in_flight.load(.acquire));
    try testing.expectEqual(@as(u32, 2), got.load(.monotonic));
}

test "review M1: an ARI window in the past for a fresh certificate does not loop" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .ari_window = .{ .start = day0 - 10 * day, .end = day0 - 9 * day },
    };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(true));
    try m.manage(a_names);
    _ = m.maintain(); // issue
    const next = m.maintain(); // ARI poll: the window is in the past
    try testing.expectEqual(@as(usize, 1), fake.calls);
    m.mutex.lockUncancelable(m.io);
    const renew_at = m.entries.items[0].renew_at;
    m.mutex.unlock(m.io);
    try testing.expectEqual(day0 + 9 * day, renew_at); // the floor: a tenth of 90 days
    try testing.expect(next > f.clock.t);
}

test "review M2/L13/N5: a failed on-demand name is forgotten after its back-off; limits" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{ .{ .fail = .{ .problem = "no" } }, .{ .fail = .{ .problem = "no" } } } };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .failure_backoff_s = 300 } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    try testing.expectEqual(@as(usize, 1), m.entries.items.len);
    try testing.expectEqual(@as(usize, 1), policy.asked);
    // Within the back-off: refused without asking anyone.
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    try testing.expectEqual(@as(usize, 1), policy.asked);
    // After it: maintain forgets the name.
    f.clock.t += 300;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), m.entries.items.len);
    // The next handshake asks the policy again.
    _ = try m.certificate(testing.allocator, "od.example");
    try testing.expectEqual(@as(usize, 2), policy.asked);
    try testing.expectEqual(@as(usize, 2), fake.calls);

    // L13: at most max_issuers.
    for (0..Manager.max_issuers - 1) |_| try m.addIssuer(fake.issuer(false));
    try testing.expectError(error.TooManyIssuers, m.addIssuer(fake.issuer(false)));
    // N5: a name whose storage key would be invalid is refused up front.
    try testing.expectError(error.InvalidName, m.manage(&.{"fe80::1%eth0"}));
}

test "review L3/L8: Retry-After never parks a valid certificate past its end; malformed SNI" {
    var f: Fixture = undefined;
    f.init(day0 + 70 * day); // a1 (stored) is due
    defer f.deinit();
    try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
    var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "later", .retry_after_s = 365 * day } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(day0 + 90 * day - 3600, f.rec.last_retry_at);
    try expectServes(&m, "a.example", chainOf(fx.a1_crt));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, ".a.example"));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "*.a.example"));
}

fn maintainThread(m: *Manager) void {
    _ = m.maintain();
}

test "review M4: a handshake does not wait for a managed name's first issuance" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .io = f.threaded.io(),
        .delay_ms = 400,
    };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    const th = try std.Thread.spawn(.{}, maintainThread, .{&m});
    defer th.join();
    while (fake.in_flight.load(.acquire) == 0) std.atomic.spinLoopHint();
    const io = f.threaded.io();
    const t0 = std.Io.Clock.awake.now(io);
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "a.example"));
    const waited = t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    try testing.expect(waited < 200);
    try testing.expectEqual(@as(usize, 0), policy.asked); // a managed name is never on-demand
}

test "review M3: run() serves a name managed while it sleeps within a second" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    const io = f.threaded.io();
    var fut = io.async(Manager.run, .{&m});
    // Nothing managed: run sleeps "an hour". Let it get there, then manage.
    const settle: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(200), .clock = .awake };
    try settle.sleep(io);
    try m.manage(a_names);
    var waited: u32 = 0;
    while (f.rec.installed == 0 and waited < 30) : (waited += 1) {
        const step: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(100), .clock = .awake };
        try step.sleep(io);
    }
    fut.cancel(io) catch {};
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
}

// ── audit 2026-10-18: tests asked for by mutation survivors ─────────────────

test "schedule: renewal_window_pct 1 and 99 are percentages; 0 and 100 mean the default" {
    // life = 90 days; renew when pct percent of it remains.
    inline for (.{
        .{ 1, 7_698_240 },
        .{ 99, 77_760 },
        .{ 0, 60 * day },
        .{ 100, 60 * day },
    }) |c| {
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
        var o = opts();
        o.renewal_window_pct = c[0];
        var m = f.manager(o);
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        try testing.expectEqual(day0 + c[1], m.maintain());
    }
}

test "backoff: doubles from one minute for 20 steps then stays; Retry-After only lengthens it, at most a year" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    const fails = @as([22]FakeIssuer.Step, @splat(.{ .fail = .{ .problem = "boom" } }));
    var fake: FakeIssuer = .{ .script = &fails };
    var o = opts();
    o.max_backoff_s = 4_000_000_000;
    var m = f.manager(o);
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    var n: u6 = 1;
    while (n <= 22) : (n += 1) {
        _ = m.maintain();
        const want: i64 = @as(i64, 60) << @min(n - 1, 20);
        try testing.expectEqual(want, f.rec.last_retry_at - f.clock.t);
        f.clock.t = f.rec.last_retry_at;
    }

    // a short Retry-After does not shorten the back-off (third failure: 4 min)
    var f2: Fixture = undefined;
    f2.init(day0 + day);
    defer f2.deinit();
    var fake2: FakeIssuer = .{ .script = &.{
        .{ .fail = .{ .problem = "boom" } },
        .{ .fail = .{ .problem = "boom" } },
        .{ .fail = .{ .problem = "boom", .retry_after_s = 10 } },
    } };
    var m2 = f2.manager(opts());
    defer m2.deinit();
    try m2.addIssuer(fake2.issuer(false));
    try m2.manage(a_names);
    _ = m2.maintain();
    f2.clock.t = f2.rec.last_retry_at;
    _ = m2.maintain();
    f2.clock.t = f2.rec.last_retry_at;
    _ = m2.maintain();
    try testing.expectEqual(@as(i64, 240), f2.rec.last_retry_at - f2.clock.t);

    // a huge one is capped at a year (the configured cap is for the doubling only)
    var f3: Fixture = undefined;
    f3.init(day0 + day);
    defer f3.deinit();
    var fake3: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "boom", .retry_after_s = 400 * day } }} };
    var m3 = f3.manager(opts());
    defer m3.deinit();
    try m3.addIssuer(fake3.issuer(false));
    try m3.manage(a_names);
    _ = m3.maintain();
    try testing.expectEqual(@as(i64, 365 * day), f3.rec.last_retry_at - f3.clock.t);
}

test "backoff: a certificate that ends within the hour is retried in a minute, never in the past" {
    var f: Fixture = undefined;
    f.init(day0 + 90 * day - 1800);
    defer f.deinit();
    try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
    var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "CA down" } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), f.rec.failed);
    try testing.expectEqual(@as(i64, 60), f.rec.last_retry_at - f.clock.t);
}

test "backoff: a success resets the failure count and the retry time" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .fail = .{ .problem = "boom" } },
        .{ .fail = .{ .problem = "boom" } },
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        .{ .fail = .{ .problem = "boom" } },
    } };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    f.clock.t = f.rec.last_retry_at;
    _ = m.maintain();
    f.clock.t = f.rec.last_retry_at;
    try testing.expectEqual(day0 + 60 * day, m.maintain()); // issued; next due is the renewal, not a stale retry
    f.clock.t = day0 + 60 * day;
    _ = m.maintain(); // renewal fails: the FIRST failure of this certificate
    try testing.expectEqual(@as(i64, 60), f.rec.last_retry_at - f.clock.t);
}

test "adoptStored: a stored certificate exactly at its renewal point is renewed, not taken as done" {
    var f: Fixture = undefined;
    f.init(day0 + 60 * day);
    defer f.deinit();
    try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
    var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "CA down" } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

/// A storage that lets another node finish its issuance the moment ours takes
/// the lock (the window between the first look and the lock).
const RacingStorage = struct {
    inner: *storage.MemStorage,
    fired: bool = false,

    const vt: storage.Storage.VTable = .{
        .load = load,
        .store = store,
        .delete = delete,
        .create = null,
        .tryLock = tryLock,
        .unlock = unlock,
    };
    fn storageOf(r: *RacingStorage) storage.Storage {
        return .{ .ptr = r, .vtable = &vt };
    }
    fn of(p: *anyopaque) *RacingStorage {
        return @ptrCast(@alignCast(p));
    }
    fn load(p: *anyopaque, gpa: Allocator, key: []const u8) storage.Error![]u8 {
        return of(p).inner.storage().load(gpa, key);
    }
    fn store(p: *anyopaque, key: []const u8, value: []const u8) storage.Error!void {
        return of(p).inner.storage().store(key, value);
    }
    fn delete(p: *anyopaque, key: []const u8) storage.Error!void {
        return of(p).inner.storage().delete(key);
    }
    fn tryLock(p: *anyopaque, name: []const u8, owner: []const u8, now: i64, lease_s: u32) storage.Error!bool {
        const r = of(p);
        const got = try r.inner.storage().tryLock(name, owner, now, lease_s);
        if (!r.fired) {
            r.fired = true;
            try r.inner.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
        }
        return got;
    }
    fn unlock(p: *anyopaque, name: []const u8, owner: []const u8) void {
        of(p).inner.storage().unlock(name, owner);
    }
};

test "fleet: a result stored while we were taking the lock is adopted, not ordered again" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var racing: RacingStorage = .{ .inner = &f.mem };
    var fake: FakeIssuer = .{ .script = &.{} };
    var o = opts();
    o.storage = racing.storageOf();
    var m = try Manager.init(f.threaded.io(), testing.allocator, .{
        .storage = o.storage,
        .clock = f.clock.clock(),
        .on_event = f.rec.hook(),
        .random_seed = 7,
        .node_id = "node-a",
    });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expect(racing.fired);
    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expectEqual(Manager.Event.Source.storage, f.rec.last_source.?);
}

test "issue: problems name what is wrong; the longest Retry-After of several issuers wins" {
    { // no issuer at all
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var m = f.manager(opts());
        defer m.deinit();
        try m.manage(a_names);
        _ = m.maintain();
        try testing.expectEqual(@as(usize, 1), f.rec.failed);
        try testing.expect(f.rec.problemIs("no issuer configured"));
    }
    { // the key is not the certificate's
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a2_key } }} };
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        _ = m.maintain();
        try testing.expect(f.rec.problemIs("issued certificate does not match its key"));
    }
    { // already expired
        var f: Fixture = undefined;
        f.init(day0 + 95 * day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        _ = m.maintain();
        try testing.expect(f.rec.problemIs("issued certificate is not valid now"));
    }
    { // two issuers both refuse; the longer Retry-After counts, whichever came last
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var first: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "limit", .retry_after_s = 7200 } }} };
        var second: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "down", .retry_after_s = 60 } }} };
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(first.issuer(false));
        try m.addIssuer(second.issuer(false));
        try m.manage(a_names);
        _ = m.maintain();
        try testing.expectEqual(@as(i64, 7200), f.rec.last_retry_at - f.clock.t);
    }
}

const UnmanagingIssuer = struct {
    m: *Manager,
    /// Fail after unmanaging instead of issuing.
    fail: bool = false,
    fn issue(ctx: *anyopaque, gpa: Allocator, req: *const Manager.IssueRequest, diag: *Manager.Diagnostics) Manager.IssueError!Manager.Issued {
        const s: *UnmanagingIssuer = @ptrCast(@alignCast(ctx));
        _ = req;
        _ = s.m.unmanage("a.example"); // while this very issuance is in flight
        if (s.fail) {
            diag.note("refused");
            return error.IssueFailed;
        }
        const chain = try gpa.dupe(u8, chainOf(fx.a1_crt));
        errdefer gpa.free(chain);
        return .{ .chain_pem = chain, .key_pem = try gpa.dupe(u8, fx.a1_key), .not_after = 0 };
    }
};

test "unmanage during an issuance: the result is neither stored nor reported" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    var ui: UnmanagingIssuer = .{ .m = &m };
    try m.addIssuer(.{ .ctx = &ui, .name = "unmanaging", .issue = UnmanagingIssuer.issue });
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), f.rec.installed);
    try testing.expectEqual(@as(usize, 0), f.mem.count());
}

test "maintain: nothing managed looks again in an hour" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    try testing.expectEqual(day0 + 3600, m.maintain());
}

test "names: 100 per certificate, IP literals, storage stems for wildcards and IPv6" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.wild_crt), .key = fx.wild_key } }} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));

    var bufs: [101][16]u8 = undefined;
    var names: [101][]const u8 = undefined;
    for (&names, &bufs, 0..) |*n, *b, i| n.* = std.mem.print(b, "n{d}.example", .{i}) catch unreachable;
    try testing.expectError(error.InvalidName, m.manage(names[0..101]));
    // The wildcard certificate comes first: the single scripted certificate goes to the first entry.
    try m.manage(&.{ "*.w.example", "w.example" });
    try m.manage(names[0..100]);

    try m.manage(&.{"192.0.2.1"});
    try m.manage(&.{"2001:db8::1"});
    // an IPv6 name's lock is keyed by its storage stem, ':' written '+': held by another node, it defers us
    try testing.expect(try f.mem.storage().tryLock("issue/2001+db8++1", "node-b", f.clock.t, 900));
    _ = m.maintain();
    // the wildcard certificate landed under its `_` stem
    const blob = try f.mem.storage().load(testing.allocator, "certificates/_.w.example.pem");
    testing.allocator.free(blob);
    // one certificate per manage() call: the wildcard one, the 100-name one and the IPv4 one asked the
    // issuer; the IPv6 one, whose lock another node holds, did not
    try testing.expectEqual(@as(usize, 3), fake.calls);
}

test "unmanage: a 253-character name is found" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    const long = strRepeat((strRepeat("a", 63) ++ "."), 3) ++ (strRepeat("a", 61));
    try testing.expectEqual(@as(usize, 253), long.len);
    try m.manage(&.{long});
    try testing.expect(m.unmanage(long));
}

test "HTTP-01 edges: HEAD, a 256-character token, host validation, redirect targets, no storage fallback unless distributed" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .http_redirect = true });
    defer m.deinit();
    const solvers = m.challengeSolvers();
    try solvers[0].present(solvers[0].ctx, &challenge_req);
    const tok256 = strRepeat("a", 256);
    try m.http_tokens.set(tok256, "KA256");
    try m.http_tokens.set(strRepeat("b", 257), "KA257");
    // A value only another node would know (storage), without `distributed_challenges`.
    try f.mem.storage().store("challenges/http-01/stored", "FROMSTORAGE");

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(m.httpMiddleware());
    try r.get("/", hApp);
    var buf: [2048]u8 = undefined;

    const head = runWire(&r, "HEAD /.well-known/acme-challenge/tok-123_ABC HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200"));
    const t256 = runWire(&r, "GET /.well-known/acme-challenge/" ++ tok256 ++ " HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.endsWith(u8, t256, "KA256"));
    const t257 = runWire(&r, "GET /.well-known/acme-challenge/" ++ (strRepeat("b", 257)) ++ " HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, t257, "HTTP/1.1 404"));
    const local_only = runWire(&r, "GET /.well-known/acme-challenge/stored HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, local_only, "HTTP/1.1 404"));

    // host: '/' is not a host character; an IPv6 literal keeps its brackets; the LAST colon starts the port
    const slash = runWire(&r, "GET / HTTP/1.1\r\nHost: a.example/evil\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, slash, "HTTP/1.1 400"));
    const brk = runWire(&r, "GET / HTTP/1.1\r\nHost: [a/b]:80\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, brk, "HTTP/1.1 400"));
    const v6 = runWire(&r, "GET /p HTTP/1.1\r\nHost: [::1]:80\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.find(u8, v6, "\r\nLocation: https://[::1]/p\r\n") != null);
    const colons = runWire(&r, "GET / HTTP/1.1\r\nHost: a.example:1:2\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.find(u8, colons, "\r\nLocation: https://a.example:1/\r\n") != null);
    // 0x21 is the first byte a redirect target may carry
    const bang = runWire(&r, "GET /!x HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, bang, "HTTP/1.1 302"));
    try testing.expect(std.mem.find(u8, bang, "\r\nLocation: https://a.example/!x\r\n") != null);
}

test "HTTP-01 distributed: a stored key authorization exactly as long as the buffer is served" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer m.deinit();
    const v = strRepeat("k", jws.max_key_authorization_len);
    try f.mem.storage().store("challenges/http-01/full", v);
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(m.httpMiddleware());
    try r.get("/", hApp);
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, "GET /.well-known/acme-challenge/full HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.endsWith(u8, got, v));
}

test "TLS-ALPN-01: without distributed_challenges the storage copy of another node is not consulted" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer m.deinit();
    var plain = f.manager(.{ .storage = undefined });
    defer plain.deinit();
    const solvers = m.challengeSolvers();
    var req = challenge_req;
    req.type = .tls_alpn_01;
    try solvers[1].present(solvers[1].ctx, &req);
    try testing.expectEqual(@as(?Client.TlsAlpnResponder.Material, null), try plain.tlsAlpnMaterial(testing.allocator, "a.example"));
}

test "on-demand rate limit: max 0 allows nothing; the window is exclusive at its far end" {
    var policy: Policy = .{};
    { // max 0
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } }} };
        var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .rate = .{ .max = 0, .window_s = 60 } } });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
        try testing.expectEqual(@as(usize, 0), fake.calls);
    }
    { // one per 60 s: exactly 60 s later the next one is allowed
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{
            .{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } },
            .{ .ok = .{ .chain = chainOf(fx.od2_crt), .key = fx.od2_key } },
        } };
        var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .rate = .{ .max = 1, .window_s = 60 } } });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try expectServes(&m, "od.example", chainOf(fx.od1_crt));
        f.clock.t += 59;
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od2.example"));
        f.clock.t += 1;
        try expectServes(&m, "od2.example", chainOf(fx.od2_crt));
    }
}

test "issuerName: a trailing slash is not part of the name" {
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("ca.example-dir", Manager.issuerName(&buf, "https://ca.example/dir/"));
}

fn renewAtOf(m: *Manager) i64 {
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    return m.entries.items[0].renew_at;
}

test "ARI: an end-only change re-picks, a window past the end clamps, Retry-After has a floor and a cap" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .ari_window = .{ .start = day0 + 40 * day, .end = day0 + 41 * day, .retry_after_s = 5 },
    };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(true));
    try m.manage(a_names);
    _ = m.maintain(); // issued
    try testing.expectEqual(f.clock.t + 60, m.maintain()); // Retry-After 5 s is raised to a minute
    const first_pick = renewAtOf(&m);

    fake.ari_window.?.end = day0 + 45 * day; // same start, later end
    f.clock.t += 60;
    _ = m.maintain();
    try testing.expect(renewAtOf(&m) != first_pick);

    // A window after the certificate's end: renew an hour before it ends; Retry-After capped at a week.
    fake.ari_window = .{ .start = day0 + 200 * day, .end = day0 + 200 * day + 1, .retry_after_s = 8 * day };
    f.clock.t += 60;
    const next = m.maintain();
    try testing.expectEqual(day0 + 90 * day - 3600, renewAtOf(&m));
    try testing.expectEqual(f.clock.t + 7 * day, next);
}

test "ARI: a window whose end is not after its start is no information" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .ari_window = .{ .start = day0 + 10 * day, .end = day0 + 10 * day, .retry_after_s = 7200 },
    };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(true));
    try m.manage(a_names);
    _ = m.maintain(); // issued
    const own_schedule = renewAtOf(&m);
    // Polled: the empty window leaves the schedule alone, the next poll waits
    // as the CA asked.
    try testing.expectEqual(f.clock.t + 7200, m.maintain());
    try testing.expectEqual(@as(usize, 1), fake.window_calls);
    try testing.expectEqual(own_schedule, renewAtOf(&m));

    // An inverted one likewise.
    fake.ari_window = .{ .start = day0 + 11 * day, .end = day0 + 10 * day, .retry_after_s = 7200 };
    f.clock.t += 7200;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), fake.window_calls);
    try testing.expectEqual(own_schedule, renewAtOf(&m));
}

test "ARI: a renewed certificate takes the CA's window again, even an unchanged one" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{
            .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
            .{ .ok = .{ .chain = chainOf(fx.a2_crt), .key = fx.a2_key } },
        },
        .ari_window = .{ .start = day0 + 56 * day, .end = day0 + 57 * day, .retry_after_s = 3600 },
    };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(true));
    try m.manage(a_names);
    _ = m.maintain(); // a1
    _ = m.maintain(); // window polled, renewal picked inside it
    // a2 starts at day 59: it is accepted only from a day before that.
    f.clock.t = day0 + 58 * day;
    _ = m.maintain(); // due: a2 issued
    try expectServes(&m, "a.example", chainOf(fx.a2_crt));
    _ = m.maintain(); // the same window again, for the new certificate
    try testing.expect(renewAtOf(&m) < day0 + 100 * day); // a2's own 2/3 point is later than that
}

test "on-demand failures: the configured back-off applies to a name without a certificate only" {
    var policy: Policy = .{};
    { // no certificate yet: at least failure_backoff_s, here less than the first doubling step
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "no" } }} };
        var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .failure_backoff_s = 30 } });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
        try testing.expectEqual(@as(i64, 60), f.rec.last_retry_at - f.clock.t);
    }
    { // no certificate yet and a long configured back-off: that one
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "no" } }} };
        var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .failure_backoff_s = 300 } });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
        try testing.expectEqual(@as(i64, 300), f.rec.last_retry_at - f.clock.t);
    }
    { // with a certificate (a failed renewal): the ordinary back-off
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{
            .{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } },
            .{ .fail = .{ .problem = "no" } },
        } };
        var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .failure_backoff_s = 300 } });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try expectServes(&m, "od.example", chainOf(fx.od1_crt));
        f.clock.t = day0 + 61 * day;
        _ = m.maintain();
        try testing.expectEqual(@as(usize, 1), f.rec.failed);
        try testing.expectEqual(@as(i64, 60), f.rec.last_retry_at - f.clock.t);
    }
}

test "on-demand: a failed name is tried again exactly when its back-off ends" {
    var policy: Policy = .{};
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .fail = .{ .problem = "no" } },
        .{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } },
    } };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .failure_backoff_s = 300 } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    const retry_at = f.rec.last_retry_at;
    f.clock.t = retry_at - 1;
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    try testing.expectEqual(@as(usize, 1), fake.calls);
    f.clock.t = retry_at;
    try expectServes(&m, "od.example", chainOf(fx.od1_crt));
    try testing.expectEqual(@as(usize, 2), fake.calls);
}

test "certificate: malformed names never reach the policy; a 253-character name does" {
    var policy: Policy = .{};
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "bad name.example"));
    try testing.expectEqual(@as(usize, 0), policy.asked);
    const long = strRepeat((strRepeat("a", 63) ++ "."), 3) ++ (strRepeat("a", 53)) ++ ".example";
    try testing.expectEqual(@as(usize, 253), long.len);
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, long));
    try testing.expectEqual(@as(usize, 1), policy.asked); // asked: the name was not too long
    // and the same for the TLS-ALPN-01 lookup of a 253-character SNI
    try m.tls_alpn.set(long, "der", "pem");
    var mat = (try m.tlsAlpnMaterial(testing.allocator, long)).?;
    mat.deinit(testing.allocator);
}

// ── review 2026-10-23: Manager / storage fixes ──────────────────────────────

test "backoff: an expired certificate keeps the exponential back-off, capped at ten minutes" {
    var f: Fixture = undefined;
    f.init(day0 + 70 * day);
    defer f.deinit();
    try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
    const fails = @as([5]FakeIssuer.Step, @splat(.{ .fail = .{ .problem = "CA down" } }));
    var fake: FakeIssuer = .{ .script = &fails };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain(); // 1st failure, the certificate is valid: a minute
    try testing.expectEqual(@as(i64, 60), f.rec.last_retry_at - f.clock.t);
    f.clock.t = day0 + 91 * day; // expired: retrying every minute helps nobody
    for ([_]i64{ 120, 240, 480, 600 }) |want| { // failures 2..5; 960 s is capped at 600
        _ = m.maintain();
        try testing.expectEqual(want, f.rec.last_retry_at - f.clock.t);
        f.clock.t = f.rec.last_retry_at;
    }
}

test "backoff: in the last hour a Retry-After is still a floor (at most a day)" {
    { // 3600 s asked, the certificate ends in 30 minutes
        var f: Fixture = undefined;
        f.init(day0 + 90 * day - 1800);
        defer f.deinit();
        try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
        var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "later", .retry_after_s = 3600 } }} };
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        _ = m.maintain();
        try testing.expectEqual(@as(i64, 3600), f.rec.last_retry_at - f.clock.t);
    }
    { // a year asked in the last hour: a day
        var f: Fixture = undefined;
        f.init(day0 + 90 * day - 1800);
        defer f.deinit();
        try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
        var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "later", .retry_after_s = 365 * day } }} };
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        _ = m.maintain();
        try testing.expectEqual(@as(i64, day), f.rec.last_retry_at - f.clock.t);
    }
}

test "on-demand: a handshake waits for an issuance in flight at most wait_ms" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } }},
        .io = f.threaded.io(),
        .delay_ms = 1500,
    };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .wait_ms = 150 } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    var got: std.atomic.Value(u32) = .init(0);
    const starter = try std.Thread.spawn(.{}, askThread, .{ &m, &got });
    defer starter.join();
    while (fake.in_flight.load(.acquire) == 0) std.atomic.spinLoopHint();
    const io = f.threaded.io();
    const t0 = std.Io.Clock.awake.now(io);
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    const waited = t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    try testing.expect(waited >= 140);
    try testing.expect(waited < 1000); // not the whole issuance
    try testing.expectEqual(@as(usize, 1), policy.asked); // the waiter never asked the policy
}

test "manage: a name twice in the list, even in another case, is refused and leaves nothing behind" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    try testing.expectError(error.InvalidName, m.manage(&.{ "a.example", "a.example" }));
    try testing.expectError(error.InvalidName, m.manage(&.{ "a.example", "www.a.example", "A.EXAMPLE" }));
    try testing.expectEqual(@as(usize, 0), m.entries.items.len);
    try testing.expectEqual(@as(u32, 0), m.by_name.count());
    try m.manage(&.{ "a.example", "www.a.example" }); // the names are still free
}

test "failed: the retry time counts from when the attempt ended, not from the round's start" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    const Slow = struct {
        clock: *FakeClock,
        fn issue(ctx: *anyopaque, gpa: Allocator, req: *const Manager.IssueRequest, diag: *Manager.Diagnostics) Manager.IssueError!Manager.Issued {
            _ = gpa;
            _ = req;
            const s: *@This() = @ptrCast(@alignCast(ctx));
            s.clock.t += 300; // the order took five minutes
            diag.note("boom");
            return error.IssueFailed;
        }
    };
    var slow: Slow = .{ .clock = &f.clock };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(.{ .ctx = &slow, .name = "slow", .issue = Slow.issue });
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(day0 + day + 300 + 60, f.rec.last_retry_at);
}

test "certificate: an IP literal SNI reaches neither the policy nor the CA" {
    var policy: Policy = .{};
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "203.0.113.5"));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "2001:db8::1"));
    try testing.expectEqual(@as(usize, 0), policy.asked);
    try testing.expectEqual(@as(usize, 0), fake.calls);
    try testing.expectEqual(@as(usize, 0), m.entries.items.len);
}

test "unmanage during a failed issuance: the failure is not reported" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    var ui: UnmanagingIssuer = .{ .m = &m, .fail = true };
    try m.addIssuer(.{ .ctx = &ui, .name = "unmanaging", .issue = UnmanagingIssuer.issue });
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), f.rec.failed);
    try testing.expectEqual(@as(usize, 0), f.rec.installed);
}

/// MemStorage whose `load` unmanages `a.example` first (a stored certificate
/// is being adopted when the entry is removed).
const UnmanagingStore = struct {
    mem: *storage.MemStorage,
    m: *Manager,
    fn storageOf(b: *UnmanagingStore) storage.Storage {
        var s = b.mem.storage();
        s.ptr = b;
        s.vtable = &vt;
        return s;
    }
    const vt: storage.Storage.VTable = .{
        .load = load,
        .store = store,
        .delete = del,
        .create = create,
        .tryLock = tryLock,
        .unlock = unlock,
    };
    fn of(p: *anyopaque) *UnmanagingStore {
        return @ptrCast(@alignCast(p));
    }
    fn load(p: *anyopaque, gpa: Allocator, path: []const u8) storage.Error![]u8 {
        _ = of(p).m.unmanage("a.example");
        return of(p).mem.storage().load(gpa, path);
    }
    fn store(p: *anyopaque, path: []const u8, value: []const u8) storage.Error!void {
        return of(p).mem.storage().store(path, value);
    }
    fn del(p: *anyopaque, path: []const u8) storage.Error!void {
        return of(p).mem.storage().delete(path);
    }
    fn create(p: *anyopaque, path: []const u8, value: []const u8) storage.Error!bool {
        return of(p).mem.storage().vtable.create.?(of(p).mem, path, value);
    }
    fn tryLock(p: *anyopaque, name: []const u8, owner: []const u8, t: i64, lease: u32) storage.Error!bool {
        return of(p).mem.storage().tryLock(name, owner, t, lease);
    }
    fn unlock(p: *anyopaque, name: []const u8, owner: []const u8) void {
        of(p).mem.storage().unlock(name, owner);
    }
};

test "unmanage while a stored certificate is adopted: nothing is reported" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
    var m = f.manager(opts());
    defer m.deinit();
    var us: UnmanagingStore = .{ .mem = &f.mem, .m = &m };
    m.options.storage = us.storageOf();
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), f.rec.installed);
    try testing.expectEqual(@as(usize, 0), m.entries.items.len);
}

test "ARI: a failed poll waits like a successful one: Retry-After (at most a week), a minute at least" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    var o = opts();
    o.ari_poll_s = 10; // below the floor
    var m = f.manager(o);
    defer m.deinit();
    try m.addIssuer(fake.issuer(true));
    try m.manage(a_names);
    _ = m.maintain(); // issued; the first poll is due at once
    fake.window_fail = true;
    const cases = [_]struct { ra: ?u64, want: i64 }{
        .{ .ra = 10, .want = 60 }, // floor
        .{ .ra = 100_000, .want = 100_000 }, // the CA's word
        .{ .ra = 30 * day, .want = 7 * day }, // capped at a week
        .{ .ra = null, .want = 60 }, // no Retry-After: ari_poll_s, floored
    };
    for (cases) |c| {
        fake.window_fail_retry_after_s = c.ra;
        const before = f.clock.t;
        try testing.expectEqual(before + c.want, m.maintain());
        f.clock.t = before + c.want;
    }
}

test "checkPair: an RSA leaf with its key in PKCS#8 and PKCS#1, and the mismatches" {
    const rfx = @import("testdata/manager_fixtures_rsa.zig");
    const gpa = testing.allocator;
    const t = day0 + 30 * day;
    const chain = rfx.rsa_crt ++ "\n" ++ rfx.ca_pem ++ "\n";
    const names: []const []const u8 = &.{"r.example"};
    // PKCS#8 `PRIVATE KEY` holding RSA: `privateKeyFromPem` refuses it, the RSA
    // path takes it. PKCS#1 `RSA PRIVATE KEY` goes to the RSA path directly.
    const ok = try Manager.checkPair(gpa, names, chain, rfx.rsa_key_pkcs8, t, &.{});
    try testing.expectEqual(day0, ok.not_before);
    _ = try Manager.checkPair(gpa, names, chain, rfx.rsa_key_pkcs1, t, &.{});
    // An EC key for the RSA leaf, and the RSA key for an EC leaf.
    try testing.expectError(error.KeyMismatch, Manager.checkPair(gpa, names, chain, fx.a1_key, t, &.{}));
    try testing.expectError(error.KeyMismatch, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), rfx.rsa_key_pkcs8, t, &.{}));
    try testing.expectError(error.KeyMismatch, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), rfx.rsa_key_pkcs1, t, &.{}));
    // Another RSA key: same type, other modulus.
    try testing.expectError(error.KeyMismatch, Manager.checkPair(gpa, names, chain, rfx.rsa_other_key, t, &.{}));
}

test "checkPair: an RSA leaf needs no more than the documented 512 KiB of the caller" {
    const rfx = @import("testdata/manager_fixtures_rsa.zig");
    const Job = struct {
        key: []const u8,
        result: Manager.CheckError!Manager.LeafValidity = undefined,
        fn run(j: *@This()) void {
            const chain = rfx.rsa_crt ++ "\n" ++ rfx.ca_pem ++ "\n";
            j.result = Manager.checkPair(testing.allocator, &.{"r.example"}, chain, j.key, day0 + 30 * day, &.{});
        }
    };
    for ([_][]const u8{ rfx.rsa_key_pkcs1, rfx.rsa_key_pkcs8 }) |key| {
        var job: Job = .{ .key = key };
        const thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, Job.run, .{&job});
        thread.join();
        try testing.expectEqual(day0, (try job.result).not_before);
    }
}

test "checkPair: a certificate valid only from more than a day ahead is refused" {
    const gpa = testing.allocator;
    // a1 starts at day0: exactly one day ahead is skew, one second more is not.
    _ = try Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, day0 - day, &.{});
    try testing.expectError(error.Expired, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, day0 - day - 1, &.{}));
    try testing.expectError(error.Expired, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, day0 - 2 * day, &.{}));
    // and a stored one is not adopted then
    var f: Fixture = undefined;
    f.init(day0 - 2 * day);
    defer f.deinit();
    try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), f.rec.installed);
}

test "unmanage: trailing dot and case are ignored, a wildcard of 253 characters fits" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    try m.manage(&.{"a.example"});
    try testing.expect(m.unmanage("A.Example."));
    try testing.expect(!m.unmanage("a.example"));
    const long = strRepeat((strRepeat("a", 63) ++ "."), 3) ++ (strRepeat("a", 61));
    try testing.expectEqual(@as(usize, 253), long.len);
    try m.manage(&.{"*." ++ long});
    try testing.expect(m.unmanage("*." ++ long));
    try testing.expect(!m.unmanage(""));
    try testing.expect(!m.unmanage("."));
}

// ── mutation 2026-10-23: survivors of the acme mutation run ─────────────────

test "init: a node_id of exactly 32 characters is the longest accepted; addIssuer wakes the run loop" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    // mutation 2026-10-23: #118 -- `>=` would panic on the 32nd character.
    const id = strRepeat("n", 32);
    var o = opts();
    o.storage = f.mem.storage();
    o.clock = f.clock.clock();
    o.node_id = id;
    var m = try Manager.init(f.threaded.io(), testing.allocator, o);
    defer m.deinit();
    try testing.expectEqualStrings(id, m.node_id_buf[0..m.node_id_len]);

    // mutation 2026-10-23: #120 -- the flag `run` polls every second.
    try testing.expect(!m.wake.load(.acquire));
    var fake: FakeIssuer = .{ .script = &.{} };
    try m.addIssuer(fake.issuer(false));
    try testing.expect(m.wake.load(.acquire));
}

test "maintain: only idle on-demand names left means look again in an hour, not at their back-off" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{} }; // every issuance fails
    var m = f.manager(.{ .storage = undefined, .on_demand = .{
        .ctx = &policy,
        .allow = Policy.allow,
        .failure_backoff_s = 300,
    } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    try testing.expectEqual(@as(usize, 1), fake.calls);
    // mutation 2026-10-23: #137 -- the failed name stays (back-off 300 s) but
    // is idle: it does not bring the next round forward.
    try testing.expectEqual(f.clock.t + 3600, m.maintain());
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

test "issue: with use_ari off no `replaces` is sent on a renewal" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        .{ .ok = .{ .chain = chainOf(fx.a2_crt), .key = fx.a2_key } },
    } };
    // mutation 2026-10-23: #149
    var m = f.manager(.{ .storage = undefined, .use_ari = false });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    f.clock.t = day0 + 60 * day;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), fake.calls); // a renewal, as the default test shows
    try testing.expect(fake.last_replaces == null);
    try expectServes(&m, "a.example", chainOf(fx.a2_crt));
}

test "backoff: max_backoff_s caps the doubling" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    const fails = @as([6]FakeIssuer.Step, @splat(.{ .fail = .{ .problem = "boom" } }));
    var fake: FakeIssuer = .{ .script = &fails };
    // mutation 2026-10-23: #166 -- 60, 120, 240, then 480 would exceed 300.
    var m = f.manager(.{ .storage = undefined, .max_backoff_s = 300 });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    const want = [_]i64{ 60, 120, 240, 300, 300, 300 };
    for (want) |w| {
        _ = m.maintain();
        try testing.expectEqual(w, f.rec.last_retry_at - f.clock.t);
        f.clock.t = f.rec.last_retry_at;
    }
}

test "ARI: of several issuers failing the poll, the longest Retry-After sets the next poll" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var first: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    var second: FakeIssuer = .{ .name = "fake2", .script = &.{} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(first.issuer(true));
    try m.addIssuer(second.issuer(true));
    try m.manage(a_names);
    _ = m.maintain(); // issued by the first; the first poll is due at once
    first.window_fail = true;
    first.window_fail_retry_after_s = 100_000;
    second.window_fail = true;
    second.window_fail_retry_after_s = 1000;
    // mutation 2026-10-23: #182 -- the later, shorter answer must not win.
    const before = f.clock.t;
    try testing.expectEqual(before + 100_000, m.maintain());
    try testing.expectEqual(@as(usize, 1), first.window_calls);
    try testing.expectEqual(@as(usize, 1), second.window_calls);
}

test "HTTP-01 redirect: a Host the parser lets through but a redirect must not carry, an empty Host, an absolute-form target" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .http_redirect = true });
    defer m.deinit();
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(m.httpMiddleware());
    try r.get("/", hApp);
    var buf: [1024]u8 = undefined;

    // mutation 2026-10-23: #207 -- `http.h1.isValidHost` accepts these
    // sub-delimiters and '_', '~', '%'; `validRedirectHost` does not, and the
    // answer is the middleware's own 400 (its body), not the parser's.
    // ('/' and '@' never get this far: the parser refuses them, which is why
    // #215 -- letting them through `validRedirectHost` -- cannot be seen.)
    const odd_hosts = [_][]const u8{ "a_b.example", "a~b", "a%41", "a!b", "a$b", "a&b", "a'b", "a(b)", "a*b", "a+b", "a;b", "a=b" };
    inline for (odd_hosts) |h| {
        const out = runWire(&r, "GET / HTTP/1.1\r\nHost: " ++ h ++ "\r\nConnection: close\r\n\r\n", &buf);
        try testing.expect(std.mem.startsWith(u8, out, "HTTP/1.1 400"));
        try testing.expect(std.mem.endsWith(u8, out, "missing or invalid Host\n"));
    }
    // Control: a plain host passes and is redirected.
    const good = runWire(&r, "GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, good, "HTTP/1.1 302"));

    // mutation 2026-10-23: #208 -- a Host that is only a port reduces to no
    // host; so does an HTTP/1.0 request without a Host header.
    const only_port = runWire(&r, "GET / HTTP/1.1\r\nHost: :80\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, only_port, "HTTP/1.1 400"));
    try testing.expect(std.mem.endsWith(u8, only_port, "missing or invalid Host\n"));
    const no_host = runWire(&r, "GET / HTTP/1.0\r\n\r\n", &buf);
    try testing.expect(std.mem.find(u8, no_host, " 400 ") != null);
    try testing.expect(std.mem.endsWith(u8, no_host, "missing or invalid Host\n"));

    // mutation 2026-10-23: #209 -- absolute-form (the Host must agree with the
    // authority): the redirect goes to the origin-form fallback "/", the
    // target is not appended to the host.
    const absolute = runWire(&r, "GET http://a.example/p?q=1 HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, absolute, "HTTP/1.1 302"));
    try testing.expect(std.mem.find(u8, absolute, "\r\nLocation: https://a.example/\r\n") != null);
}

test "presentHttp01: a storage that refuses the write leaves no token published" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var broken: BrokenStore = .{ .mem = &f.mem };
    var m = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    m.options.storage = broken.storageOf();
    defer m.deinit();
    const solvers = m.challengeSolvers();
    // mutation 2026-10-23: #222 -- the token was set before the write failed
    // and must be taken back, or this node would answer for a challenge the
    // issuance already gave up.
    try testing.expectError(error.SolverFailed, solvers[0].present(solvers[0].ctx, &challenge_req));
    try testing.expectEqual(@as(usize, 0), m.http_tokens.count());
    var buf: [jws.max_key_authorization_len]u8 = undefined;
    try testing.expectEqual(@as(?[]const u8, null), m.http_tokens.lookup(challenge_req.token, &buf));
}

test "on-demand rate limit: a max above 256 is held to the ring's 256 slots" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{} }; // every issuance fails, quickly
    var m = f.manager(.{ .storage = undefined, .on_demand = .{
        .ctx = &policy,
        .allow = Policy.allow,
        .rate = .{ .max = 300, .window_s = 3600 },
        .failure_backoff_s = 3600,
    } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    // mutation 2026-10-23: #251 -- with `max` 300 the 257th event would index
    // slot 256 of a 256-entry ring.
    var name_buf: [32]u8 = undefined;
    var i: usize = 0;
    while (i < 257) : (i += 1) {
        const name = std.mem.print(&name_buf, "n{d}.example", .{i}) catch unreachable;
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, name));
    }
    try testing.expectEqual(@as(usize, 256), fake.calls); // the 257th was refused by the limiter
}

// ── AcmeIssuer against a minimal CA (no account, no orders) ─────────────────

/// Serves a directory, a newNonce that never sends `Replay-Nonce`, and an
/// ARI answer with a Retry-After — enough for the two `AcmeIssuer` paths the
/// full mock CA of `Client.zig`'s tests leaves unpinned.
const MiniCa = struct {
    port: u16 = 0,
    /// Requests to newNonce (HEAD or GET) so far.
    nonce_hits: std.atomic.Value(u32) = .init(0),

    fn of(ctx: *router.Ctx) *MiniCa {
        return @ptrCast(@alignCast(ctx.state.?));
    }

    fn directory(ctx: *router.Ctx) anyerror!void {
        const p = of(ctx).port;
        var buf: [512]u8 = undefined;
        const body = try std.mem.print(
            &buf,
            "{{\"newNonce\":\"http://127.0.0.1:{d}/new-nonce\",\"newAccount\":\"http://127.0.0.1:{d}/new-acct\"," ++
                "\"newOrder\":\"http://127.0.0.1:{d}/new-order\",\"renewalInfo\":\"http://127.0.0.1:{d}/ari\"}}",
            .{ p, p, p, p },
        );
        ctx.res.setStatus(200);
        try ctx.res.setHeader("Content-Type", "application/json");
        try ctx.res.writeAll(body);
    }

    fn newNonce(ctx: *router.Ctx) anyerror!void {
        _ = of(ctx).nonce_hits.fetchAdd(1, .acq_rel);
        ctx.res.setStatus(200); // no Replay-Nonce header
    }

    fn renewalInfo(ctx: *router.Ctx) anyerror!void {
        ctx.res.setStatus(200);
        try ctx.res.setHeader("Content-Type", "application/json");
        try ctx.res.setHeader("Retry-After", "21600");
        try ctx.res.writeAll(
            \\{"suggestedWindow":{"start":"2025-01-02T04:00:00Z","end":"2025-01-03T04:00:00Z"}}
        );
    }
};

const MiniLab = struct {
    threaded: std.Io.Threaded,
    ca: MiniCa,
    ca_router: router.Router,
    ca_server: http.Server,
    transport: http.Client,
    thread: ?std.Thread = null,
    dir_url_buf: [64]u8 = undefined,
    dir_url: []const u8 = "",

    fn serveWrap(s: *http.Server) void {
        s.serve() catch {};
    }

    fn start(lab: *MiniLab) !void {
        lab.threaded = std.Io.Threaded.init(testing.allocator, .{});
        errdefer lab.threaded.deinit();
        const io = lab.threaded.io();
        lab.ca = .{};
        lab.thread = null;
        lab.dir_url = "";
        lab.ca_router = router.Router.init(testing.allocator);
        errdefer lab.ca_router.deinit();
        lab.ca_router.state = &lab.ca;
        try lab.ca_router.get("/dir", MiniCa.directory);
        try lab.ca_router.head("/new-nonce", MiniCa.newNonce);
        try lab.ca_router.get("/new-nonce", MiniCa.newNonce);
        try lab.ca_router.get("/ari/:id", MiniCa.renewalInfo);
        lab.ca_server = http.Server.init(io, testing.allocator, .{
            .handler = lab.ca_router.handler(),
            .context = &lab.ca_router,
        });
        errdefer lab.ca_server.deinit();
        lab.ca_server.bind() catch |err| {
            return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        };
        lab.ca.port = lab.ca_server.boundAddress().getPort();
        lab.dir_url = try std.mem.print(&lab.dir_url_buf, "http://127.0.0.1:{d}/dir", .{lab.ca.port});
        lab.transport = http.Client.init(io, testing.allocator, .{});
        errdefer lab.transport.deinit();
        lab.thread = try std.Thread.spawn(.{}, serveWrap, .{&lab.ca_server});
    }

    fn stop(lab: *MiniLab) void {
        lab.transport.deinit(); // idle keep-alive connections first, or the shutdown drains them for ~10 s
        if (lab.thread) |t| {
            lab.ca_server.shutdown();
            t.join();
        }
        lab.ca_server.deinit();
        lab.ca_router.deinit();
        lab.threaded.deinit();
    }
};

test "AcmeIssuer.windowFn: the CA's ARI Retry-After reaches the manager's window" {
    var lab: MiniLab = undefined;
    try lab.start();
    defer lab.stop();
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(77)));
    var c = Client.init(lab.threaded.io(), testing.allocator, &lab.transport, &account_key, .{ .directory_url = lab.dir_url });
    defer c.deinit();
    var ai: Manager.AcmeIssuer = .{ .client = &c, .name = "mini" };
    const iss = ai.issuer();
    var diag: Manager.Diagnostics = .{};
    const w = try iss.renewal_window.?(iss.ctx, chainOf(fx.a1_crt), &diag);
    try testing.expectEqual(@as(i64, day), w.end - w.start);
    // mutation 2026-10-23: #248 -- dropped on the way from `Client.RenewalInfo`.
    try testing.expectEqual(@as(?u64, 21600), w.retry_after_s);
}

test "AcmeIssuer.issueFn: only a CA refusal (AcmeProblem) is retried without `replaces`" {
    var lab: MiniLab = undefined;
    try lab.start();
    defer lab.stop();
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(78)));
    var c = Client.init(lab.threaded.io(), testing.allocator, &lab.transport, &account_key, .{ .directory_url = lab.dir_url });
    defer c.deinit();
    var ai: Manager.AcmeIssuer = .{ .client = &c, .name = "mini" };
    const iss = ai.issuer();
    var diag: Manager.Diagnostics = .{};

    // Without `replaces`: one attempt; it reaches newNonce, which answers
    // without Replay-Nonce (MalformedResponse, not a CA problem document).
    const names: []const []const u8 = &.{"a.example"};
    const plain: Manager.IssueRequest = .{ .names = names };
    try testing.expectError(error.IssueFailed, iss.issue(iss.ctx, testing.allocator, &plain, &diag));
    const per_attempt = lab.ca.nonce_hits.load(.acquire);
    try testing.expect(per_attempt >= 1);

    // With `replaces`: the same single attempt -- a transport-level failure
    // says nothing about `replaces`. mutation 2026-10-23: #243 -- retrying on
    // any error doubles the requests.
    const renewal: Manager.IssueRequest = .{ .names = names, .replaces = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" };
    try testing.expectError(error.IssueFailed, iss.issue(iss.ctx, testing.allocator, &renewal, &diag));
    try testing.expectEqual(2 * per_attempt, lab.ca.nonce_hits.load(.acquire));
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    const rep_result = comptime blk: {
        @setEvalBranchQuota(n * (s.len + 4) + 1000);
        var buf: [s.len * n:0]u8 = undefined;
        for (0..n) |i| @memcpy(buf[i * s.len ..][0..s.len], s);
        const rep_final = buf;
        break :blk rep_final;
    };
    return &rep_result;
}

/// A policy that, while it is being asked, has the name `manage`d and
/// issued — what a second handshake (or the operator) racing this one does.
const RacingPolicy = struct {
    m: *Manager = undefined,
    fn allow(ctx: ?*anyopaque, name: []const u8) bool {
        const p: *RacingPolicy = @ptrCast(@alignCast(ctx.?));
        p.m.manage(&.{name}) catch return false;
        _ = p.m.maintain();
        return true;
    }
};

// mutation 2026-10-23: #199
test "on-demand: a name managed while the policy was asked is served from that entry" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: RacingPolicy = .{};
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } }} };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = RacingPolicy.allow } });
    defer m.deinit();
    policy.m = &m;
    try m.addIssuer(fake.issuer(false));
    // The on-demand add finds the name taken (AlreadyManaged) and serves the
    // managed entry's certificate instead of none.
    try expectServes(&m, "od.example", chainOf(fx.od1_crt));
    try testing.expectEqual(@as(usize, 1), fake.calls);
}

// ── no-panic sweep 2026-10-28 ───────────────────────────────────────────────

test "no-panic A-9: a new on-demand name drops the failed ones whose back-off is over, without maintain" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    const fails = @as([4]FakeIssuer.Step, @splat(.{ .fail = .{ .problem = "no" } }));
    var fake: FakeIssuer = .{ .script = &fails };
    var m = f.manager(.{
        .storage = undefined,
        .on_demand = .{
            .ctx = &policy,
            .allow = Policy.allow,
            .failure_backoff_s = 300,
            .rate = .{ .max = 100, .window_s = 0 }, // no limit
        },
    });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    for ([_][]const u8{ "a1.example", "a2.example", "a3.example" }) |name| {
        try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, name));
    }
    try testing.expectEqual(@as(usize, 3), m.entries.items.len);
    // Still within the back-off: nothing is forgotten yet.
    f.clock.t += 299;
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "a4.example"));
    try testing.expectEqual(@as(usize, 4), m.entries.items.len);
    // Past it, the next new name sweeps them all.
    f.clock.t += 1000;
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "a5.example"));
    try testing.expectEqual(@as(usize, 1), m.entries.items.len);
}

test "no-panic A-6: max_backoff_s = 0 is floored to one second" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    const fails = @as([2]FakeIssuer.Step, @splat(.{ .fail = .{ .problem = "boom" } }));
    var fake: FakeIssuer = .{ .script = &fails };
    var m = f.manager(.{ .storage = undefined, .max_backoff_s = 0 });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(i64, 1), f.rec.last_retry_at - f.clock.t);
}

test "no-panic A-6: lock_poll_s = 0 is floored to one second" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(.{ .storage = undefined, .lock_poll_s = 0 });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    // Another node holds the lock: look again in a second, not at once.
    try testing.expect(try f.mem.storage().tryLock("issue/a.example", "node-b", f.clock.t, 900));
    try testing.expectEqual(f.clock.t + 1, m.maintain());
}

test "no-panic A-5: a clock at the i64 extremes saturates instead of overflowing" {
    var f: Fixture = undefined;
    f.init(std.math.maxInt(i64) - 10);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &@as([2]FakeIssuer.Step, @splat(.{ .fail = .{ .problem = "boom" } })) };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), f.rec.failed);
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), f.rec.last_retry_at);

    // checkPair at both ends of time: expired / not yet valid, never an overflow.
    const gpa = testing.allocator;
    try testing.expectError(error.Expired, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, std.math.maxInt(i64), &.{}));
    try testing.expectError(error.Expired, Manager.checkPair(gpa, a_names, chainOf(fx.a1_crt), fx.a1_key, std.math.minInt(i64), &.{}));
}

test "no-panic A-5: a failed renewal of a held certificate and a lock held elsewhere near the i64 maximum saturate" {
    const max = std.math.maxInt(i64);
    { // failed(): the cap and the Retry-After floor of a manager that holds a certificate
        var f: Fixture = undefined;
        f.init(day0 + 70 * day);
        defer f.deinit();
        try f.mem.storage().store("certificates/a.example.pem", comptime (fx.a1_key ++ "\n" ++ chainOf(fx.a1_crt)));
        const script = [_]FakeIssuer.Step{
            .{ .fail = .{ .problem = "boom" } },
            .{ .fail = .{ .problem = "boom", .retry_after_s = 30 } },
        };
        var fake: FakeIssuer = .{ .script = &script };
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        _ = m.maintain(); // adopts the stored certificate, the renewal fails
        try testing.expectEqual(@as(usize, 1), f.rec.failed);
        f.clock.t = max - 10; // the certificate is long expired; 120 s back-off and a 30 s floor overflow
        _ = m.maintain();
        try testing.expectEqual(@as(usize, 2), f.rec.failed);
        try testing.expectEqual(@as(i64, max), f.rec.last_retry_at);
    }
    { // obtain(): another node holds the lock, the poll time saturates
        var f: Fixture = undefined;
        f.init(max - 10);
        defer f.deinit();
        var fake: FakeIssuer = .{ .script = &.{} };
        var m = f.manager(opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        try testing.expect(try f.mem.storage().tryLock("issue/a.example", "node-b", f.clock.t, 900));
        try testing.expectEqual(@as(i64, max), m.maintain());
        try testing.expectEqual(@as(usize, 0), fake.calls);
    }
}

test "no-panic A-5: run() with the next due time far ahead of a clock far behind it sleeps, never overflows" {
    var f: Fixture = undefined;
    f.init(-10);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    // The entry waits until just before the end of time: `next - now`
    // does not fit an i64 (an hour's sleep after the clamp).
    m.mutex.lockUncancelable(m.io);
    m.entries.items[0].retry_at = std.math.maxInt(i64) - 1;
    m.mutex.unlock(m.io);
    const io = f.threaded.io();
    var fut = io.async(Manager.run, .{&m});
    const settle: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(300), .clock = .awake };
    try settle.sleep(io);
    fut.cancel(io) catch {};
    try testing.expectEqual(@as(usize, 0), fake.calls);
}

test "no-panic A-10: a chain of more than max_chain_certs certificates is MalformedChain" {
    const gpa = testing.allocator;
    const t = day0 + 30 * day;
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    try text.appendSlice(gpa, fx.a1_crt);
    try text.append(gpa, '\n');
    for (0..Client.max_chain_certs - 1) |_| try text.appendSlice(gpa, fx.ca_pem);
    // Exactly the limit: judged on its merits (not MalformedChain).
    if (Manager.checkPair(gpa, a_names, text.items, fx.a1_key, t, &.{})) |_| {} else |err| try testing.expect(err != error.MalformedChain);
    try text.appendSlice(gpa, fx.ca_pem);
    try testing.expectError(error.MalformedChain, Manager.checkPair(gpa, a_names, text.items, fx.a1_key, t, &.{}));
}

test "mutation 2026-11-06: unmanage frees the names; absurd names are not found; SNI limits and case" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    try m.manage(&.{"a.example"});
    try testing.expect(!m.unmanage(""));
    try testing.expect(!m.unmanage("..."));
    try testing.expect(!m.unmanage(strRepeat("a", 300)));
    try testing.expect(m.unmanage("a.example"));
    try m.manage(&.{"a.example"}); // the name is free again

    const long = strRepeat("a", 254);
    try testing.expect((try m.certificate(testing.allocator, long)) == null);
    try testing.expect((try m.tlsAlpnMaterial(testing.allocator, long)) == null);
    try m.tls_alpn.set("a.example", "CERT", "KEY");
    var mat = (try m.tlsAlpnMaterial(testing.allocator, "A.Example.")).?;
    mat.deinit(testing.allocator);
}

test "mutation 2026-11-06: a stored account key that is not a key is MalformedKey" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    const s = f.mem.storage();
    var path_buf: [storage.max_key_len]u8 = undefined;
    try s.store(Manager.accountKeyPath(&path_buf, "ca-bad"), "not a key");
    var k: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&k));
    try testing.expectError(error.MalformedKey, Manager.loadOrCreateAccountKey(&k, f.threaded.io(), testing.allocator, s, "ca-bad", .es256));
}

test "init: an invalid node_id is InvalidNodeId, not a panic" {
    var mem = storage.MemStorage.init(testing.allocator);
    defer mem.deinit();
    const long: [33]u8 = @splat('x');
    const bad = [_][]const u8{ "", "a/b", &long, "sp ace" };
    for (bad) |id| try testing.expectError(error.InvalidNodeId, Manager.init(testing.io, testing.allocator, .{ .storage = mem.storage(), .node_id = id }));
    var m = try Manager.init(testing.io, testing.allocator, .{ .storage = mem.storage(), .node_id = "node-a" });
    m.deinit();
}

// ── mutation run, wave 2 (2026-11-06) ───────────────────────────────────────

const wave2_builtin = @import("builtin");
const wave2_wipe = @import("wipe_test.zig");
const wave2_x509 = @import("x509.zig");

/// Freed-memory checks need the optimized modes (`Allocator.free` poisons a block
/// in Debug and ReleaseSafe before the backend sees it).
fn wave2Optimized() !void {
    if (wave2_builtin.mode == .debug or wave2_builtin.mode == .safe) return error.SkipZigTest;
}

/// `Fixture.manager` with a chosen allocator.
fn wave2Manager(f: *Fixture, gpa: Allocator, extra: Manager.Options) Manager {
    var o = extra;
    o.storage = f.mem.storage();
    o.clock = f.clock.clock();
    o.on_event = f.rec.hook();
    o.random_seed = 7;
    o.node_id = "node-a";
    return Manager.init(f.threaded.io(), gpa, o) catch unreachable; // a valid node_id
}

test "wave 2: the blob written to storage, the blob read back and a rejected issuance's key are wiped before they are freed" {
    try wave2Optimized();
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    const blob_len = fx.a1_key.len + 1 + chainOf(fx.a1_crt).len;
    var spy: wave2_wipe.Spy = .{ .child = testing.allocator, .watch_len = blob_len };
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }} };
    {
        var m = wave2Manager(&f, spy.allocator(), opts());
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(a_names);
        _ = m.maintain();
        try testing.expectEqual(@as(usize, 1), f.rec.installed);
        try testing.expectEqual(@as(usize, 1), spy.zero_frees); // storePair's blob
        // The fleet lock was released: another node can take it at once.
        try testing.expect(try f.mem.storage().tryLock("issue/a.example", "node-b", f.clock.t, 60));
    }
    {
        var m2 = wave2Manager(&f, spy.allocator(), opts());
        defer m2.deinit();
        var fake2: FakeIssuer = .{ .script = &.{} };
        try m2.addIssuer(fake2.issuer(false));
        try m2.manage(a_names);
        f.clock.t += 61;
        _ = m2.maintain();
        try testing.expectEqual(@as(usize, 0), fake2.calls);
        try testing.expectEqual(@as(usize, 2), spy.zero_frees); // adoptStored's blob
    }
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);

    // An issuance whose key is not the certificate's: the key is wiped as it is dropped.
    var spy2: wave2_wipe.Spy = .{ .child = testing.allocator, .watch_len = fx.b1_key.len };
    var f2: Fixture = undefined;
    f2.init(day0 + day);
    defer f2.deinit();
    var bad: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.b1_key } }} };
    var m3 = wave2Manager(&f2, spy2.allocator(), opts());
    defer m3.deinit();
    try m3.addIssuer(bad.issuer(false));
    try m3.manage(a_names);
    _ = m3.maintain();
    try testing.expectEqual(@as(usize, 1), f2.rec.failed);
    try testing.expectEqual(@as(usize, 1), spy2.zero_frees);
    try testing.expectEqual(@as(usize, 0), spy2.dirty_frees);
}

test "wave 2: unmanage leaves no name behind in the index" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    try m.manage(a_names);
    try testing.expectEqual(@as(u32, 2), m.by_name.count());
    try testing.expect(m.unmanage("a.example"));
    try testing.expectEqual(@as(u32, 0), m.by_name.count());
    try testing.expectEqual(@as(usize, 0), m.entries.items.len);
}

/// MemStorage that counts writes and deletes and can fail writes.
const Wave2Store = struct {
    mem: *storage.MemStorage,
    stores: u32 = 0,
    deletes: u32 = 0,
    loads: u32 = 0,
    fail_store: ?storage.Error = null,
    fn storageOf(b: *Wave2Store) storage.Storage {
        return .{ .ptr = b, .vtable = &vt };
    }
    const vt: storage.Storage.VTable = .{ .load = load, .store = store, .delete = del, .tryLock = tryLock, .unlock = unlock };
    fn of(p: *anyopaque) *Wave2Store {
        return @ptrCast(@alignCast(p));
    }
    fn load(p: *anyopaque, gpa: Allocator, path: []const u8) storage.Error![]u8 {
        of(p).loads += 1;
        return of(p).mem.storage().vtable.load(of(p).mem, gpa, path);
    }
    fn store(p: *anyopaque, path: []const u8, value: []const u8) storage.Error!void {
        const s = of(p);
        s.stores += 1;
        if (s.fail_store) |e| return e;
        return s.mem.storage().vtable.store(s.mem, path, value);
    }
    fn del(p: *anyopaque, path: []const u8) storage.Error!void {
        const s = of(p);
        s.deletes += 1;
        return s.mem.storage().vtable.delete(s.mem, path);
    }
    fn tryLock(p: *anyopaque, name: []const u8, owner: []const u8, t: i64, lease: u32) storage.Error!bool {
        return of(p).mem.storage().vtable.tryLock(of(p).mem, name, owner, t, lease);
    }
    fn unlock(p: *anyopaque, name: []const u8, owner: []const u8) void {
        of(p).mem.storage().vtable.unlock(of(p).mem, name, owner);
    }
};

test "wave 2: without distributed_challenges the solvers never touch storage" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var w2: Wave2Store = .{ .mem = &f.mem };
    var m = f.manager(opts());
    m.options.storage = w2.storageOf();
    defer m.deinit();
    const solvers = m.challengeSolvers();
    try solvers[0].present(solvers[0].ctx, &challenge_req);
    solvers[0].cleanup(solvers[0].ctx, &challenge_req);
    var req = challenge_req;
    req.type = .tls_alpn_01;
    try solvers[1].present(solvers[1].ctx, &req);
    solvers[1].cleanup(solvers[1].ctx, &req);
    try testing.expectEqual(@as(u32, 0), w2.stores);
    try testing.expectEqual(@as(u32, 0), w2.deletes);
}

test "wave 2: TLS-ALPN-01 distributed: a failed write is SolverFailed (OutOfMemory stays) and leaves nothing served; the stored copy is complete" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var w2: Wave2Store = .{ .mem = &f.mem };
    var m = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    m.options.storage = w2.storageOf();
    defer m.deinit();
    const solvers = m.challengeSolvers();
    var req = challenge_req;
    req.type = .tls_alpn_01;

    w2.fail_store = error.StorageFailed;
    try testing.expectError(error.SolverFailed, solvers[1].present(solvers[1].ctx, &req));
    try testing.expectEqual(@as(?Client.TlsAlpnResponder.Material, null), try m.tlsAlpnMaterial(testing.allocator, "a.example"));
    w2.fail_store = error.OutOfMemory;
    try testing.expectError(error.OutOfMemory, solvers[1].present(solvers[1].ctx, &req));
    try testing.expectEqual(@as(?Client.TlsAlpnResponder.Material, null), try m.tlsAlpnMaterial(testing.allocator, "a.example"));

    // Only a hostname costs a storage read: an SNI that merely looks like a key is not looked up.
    const loads_before = w2.loads;
    try testing.expectEqual(@as(?Client.TlsAlpnResponder.Material, null), try m.tlsAlpnMaterial(testing.allocator, "bad_name.example"));
    try testing.expectEqual(loads_before, w2.loads);

    // Stored, another node reads back the same certificate and key (cert first, then key).
    w2.fail_store = null;
    try solvers[1].present(solvers[1].ctx, &req);
    var here = (try m.tlsAlpnMaterial(testing.allocator, "a.example")).?;
    defer here.deinit(testing.allocator);
    var other = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer other.deinit();
    var there = (try other.tlsAlpnMaterial(testing.allocator, "a.example")).?;
    defer there.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, here.cert_der, there.cert_der);
    try testing.expectEqualStrings(here.key_pem, there.key_pem);
}

/// Keeps a copy of every large block at the moment it is freed.
const Snoop = struct {
    child: Allocator,
    log: [16][]u8 = undefined,
    n: usize = 0,

    fn allocator(s: *Snoop) Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *Snoop = @ptrCast(@alignCast(ctx));
        return s.child.rawAlloc(len, alignment, ra);
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const s: *Snoop = @ptrCast(@alignCast(ctx));
        if (memory.len >= 64 and s.n < s.log.len) {
            if (s.child.dupe(u8, memory)) |copy| {
                s.log[s.n] = copy;
                s.n += 1;
            } else |_| {}
        }
        s.child.rawFree(memory, alignment, ra);
    }
    fn saw(s: *const Snoop, needle: []const u8) bool {
        for (s.log[0..s.n]) |b| if (std.mem.find(u8, b, needle) != null) return true;
        return false;
    }
    fn deinit(s: *Snoop) void {
        for (s.log[0..s.n]) |b| s.child.free(b);
    }
};

test "wave 2: the TLS-ALPN-01 blobs (written by present, read by tlsAlpnMaterial) are wiped before they are freed" {
    try wave2Optimized();
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var snoop: Snoop = .{ .child = testing.allocator };
    defer snoop.deinit();
    var m = wave2Manager(&f, snoop.allocator(), .{ .storage = undefined, .distributed_challenges = true });
    defer m.deinit();
    const solvers = m.challengeSolvers();
    var req = challenge_req;
    req.type = .tls_alpn_01;
    try solvers[1].present(solvers[1].ctx, &req);

    var mat = (try m.tlsAlpnMaterial(testing.allocator, "a.example")).?;
    defer mat.deinit(testing.allocator);
    const needle = mat.key_pem[40..72]; // inside the first base64 line of the key
    try testing.expect(!snoop.saw(needle)); // present's blob

    var other = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer other.deinit();
    var read = (try other.tlsAlpnMaterial(snoop.allocator(), "a.example")).?;
    defer read.deinit(snoop.allocator());
    try testing.expectEqualStrings(mat.key_pem, read.key_pem);
    try testing.expect(!snoop.saw(needle)); // the blob tlsAlpnMaterial loaded
}

test "wave 2: HTTP-01 answers GET and HEAD only, serves token characters only, and not a stored value longer than the buffer" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .distributed_challenges = true });
    defer m.deinit();
    const solvers = m.challengeSolvers();
    try solvers[0].present(solvers[0].ctx, &challenge_req);
    try f.mem.storage().store("challenges/http-01/a.b", "STORED");
    try f.mem.storage().store("challenges/http-01/big", strRepeat("k", jws.max_key_authorization_len + 1));
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(m.httpMiddleware());
    try r.get("/", hApp);
    var buf: [2048]u8 = undefined;

    const post = runWire(&r, "POST /.well-known/acme-challenge/tok-123_ABC HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(!std.mem.startsWith(u8, post, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, post, "tok-123_ABC.THUMB") == null);
    const dotted = runWire(&r, "GET /.well-known/acme-challenge/a.b HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, dotted, "HTTP/1.1 404"));
    try testing.expect(std.mem.find(u8, dotted, "STORED") == null);
    const big = runWire(&r, "GET /.well-known/acme-challenge/big HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, big, "HTTP/1.1 404"));
}

test "wave 2: the on-demand failure floor does not apply to a name that is managed" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "no" } }} };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow, .failure_backoff_s = 900 } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    // One minute (the first back-off step), not the 900 s an on-demand name would wait.
    try testing.expectEqual(f.clock.t + 60, m.maintain());
    try testing.expectEqual(@as(usize, 1), f.rec.failed);
}

test "wave 2: ARI: a window that moves at one end only is picked from again" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .ari_window = .{ .start = day0 + 40 * day, .end = day0 + 41 * day, .retry_after_s = 7200 },
    };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(true));
    try m.manage(a_names);
    _ = m.maintain(); // issues
    _ = m.maintain(); // first poll

    // Only `start` moves: the new pick lies inside the new, narrow window.
    fake.ari_window = .{ .start = day0 + 41 * day - 1000, .end = day0 + 41 * day, .retry_after_s = 7200 };
    f.clock.t += 7200;
    _ = m.maintain();
    m.mutex.lockUncancelable(m.io);
    var renew_at = m.entries.items[0].renew_at;
    m.mutex.unlock(m.io);
    try testing.expect(renew_at >= day0 + 41 * day - 1000 and renew_at <= day0 + 41 * day);

    // Only `end` moves: again inside the new window.
    fake.ari_window = .{ .start = day0 + 41 * day - 1000, .end = day0 + 41 * day - 990, .retry_after_s = 7200 };
    f.clock.t += 7200;
    _ = m.maintain();
    m.mutex.lockUncancelable(m.io);
    renew_at = m.entries.items[0].renew_at;
    m.mutex.unlock(m.io);
    try testing.expect(renew_at >= day0 + 41 * day - 1000 and renew_at <= day0 + 41 * day - 990);
}

const Wave2Unmanage = struct {
    fn ask(m: *Manager) void {
        var mat = (m.certificate(testing.allocator, "od.example") catch return) orelse return;
        mat.deinit(testing.allocator);
    }
};

test "wave 2: an on-demand entry unmanaged while its issuance runs is freed when that ends" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } }},
        .io = f.threaded.io(),
        .delay_ms = 300,
    };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{ .ctx = &policy, .allow = Policy.allow } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    const t = try std.Thread.spawn(.{}, Wave2Unmanage.ask, .{&m});
    var spins: u32 = 0;
    while (fake.in_flight.load(.acquire) == 0 and spins < 400) : (spins += 1) {
        const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(10), .clock = .awake };
        d.sleep(f.threaded.io()) catch {};
    }
    try testing.expect(m.unmanage("od.example")); // busy: freed by the step that ends
    t.join();
    // testing.allocator reports the entry if it was not freed.
}

const Wave2Maintain = struct {
    fn run(m: *Manager) void {
        _ = m.maintain();
    }
};

test "wave 2: a second maintain leaves a name that another maintain is issuing for alone, and does not ask for an immediate call" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{
        .script = &.{.{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } }},
        .io = f.threaded.io(),
        .delay_ms = 400,
    };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    const t = try std.Thread.spawn(.{}, Wave2Maintain.run, .{&m});
    var spins: u32 = 0;
    while (fake.in_flight.load(.acquire) == 0 and spins < 400) : (spins += 1) {
        const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(10), .clock = .awake };
        d.sleep(f.threaded.io()) catch {};
    }
    try testing.expectEqual(@as(u32, 1), fake.in_flight.load(.acquire));
    // The only entry is busy elsewhere: look again in an hour, and do not drive it.
    try testing.expectEqual(f.clock.t + 3600, m.maintain());
    t.join();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try testing.expectEqual(@as(usize, 1), f.rec.installed);
}

test "wave 2: HTTP-01 redirect accepts a hyphen in the host; an empty token is never served; a chain with a truncated block is malformed" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .http_redirect = true });
    defer m.deinit();
    try m.http_tokens.set("", "EMPTYTOKEN");
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(m.httpMiddleware());
    try r.get("/", hApp);
    var buf: [2048]u8 = undefined;
    const hy = runWire(&r, "GET /p HTTP/1.1\r\nHost: a-b.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.find(u8, hy, "\r\nLocation: https://a-b.example/p\r\n") != null);
    const empty = runWire(&r, "GET /.well-known/acme-challenge/ HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.find(u8, empty, "EMPTYTOKEN") == null);

    const t = day0 + 30 * day;
    const truncated = comptime chainOf(fx.a1_crt) ++ "-----BEGIN CERTIFICATE-----\nMIIB\n";
    try testing.expectError(error.MalformedChain, Manager.checkPair(testing.allocator, a_names, truncated, fx.a1_key, t, &.{}));
}

test "wave 2: the account key's PEM is wiped before it is freed, on creation and on loading" {
    try wave2Optimized();
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    // The PEM of a P-256 key has one length.
    var probe_key: jws.AnyKeyPair = undefined;
    try jws.generateAnyKeyPair(&probe_key, .es256, f.threaded.io());
    defer std.crypto.secureZero(u8, std.mem.asBytes(&probe_key));
    const probe_pem = try wave2_x509.ecPrivateKeyToPem(testing.allocator, &probe_key);
    defer {
        std.crypto.secureZero(u8, probe_pem);
        testing.allocator.free(probe_pem);
    }
    var spy: wave2_wipe.Spy = .{ .child = testing.allocator, .watch_len = probe_pem.len };
    var k: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&k));
    try Manager.loadOrCreateAccountKey(&k, f.threaded.io(), spy.allocator(), f.mem.storage(), "wipe-ca", .es256); // creates
    try testing.expectEqual(@as(usize, 1), spy.zero_frees);
    try Manager.loadOrCreateAccountKey(&k, f.threaded.io(), spy.allocator(), f.mem.storage(), "wipe-ca", .es256); // loads
    try testing.expectEqual(@as(usize, 2), spy.zero_frees);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

// ── delta mutation run 2026-11-25: on-demand max_cached eviction ─────────────

fn entryNamed(m: *Manager, name: []const u8) ?@TypeOf(m.entries.items[0]) {
    for (m.entries.items) |e| if (std.mem.eql(u8, e.names[0], name)) return e;
    return null;
}

test "mutation 2026-11-25: max_cached never forgets a busy name or a name without a certificate (and does not spin looking for one)" {
    // Busy entry only: nothing idle to forget; the new name is simply added.
    {
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var policy: Policy = .{};
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } }} };
        var m = f.manager(.{ .storage = undefined, .on_demand = .{
            .ctx = &policy,
            .allow = Policy.allow,
            .rate = .{ .max = 10, .window_s = 60 },
            .max_cached = 1,
        } });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try expectServes(&m, "od.example", chainOf(fx.od1_crt));
        m.entries.items[0].busy = true; // a renewal in progress, say
        defer m.entries.items[0].busy = false;
        const got = try m.certificate(testing.allocator, "od2.example"); // the script is spent: no certificate
        try testing.expect(got == null);
        try testing.expectEqual(@as(usize, 2), m.entries.items.len);
        try testing.expect(entryNamed(&m, "od.example") != null);
    }
    // A name without a certificate (its issuance failed) only: also nothing to forget.
    {
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var policy: Policy = .{};
        var fake: FakeIssuer = .{ .script = &.{.{ .fail = .{ .problem = "scripted" } }} };
        var m = f.manager(.{ .storage = undefined, .on_demand = .{
            .ctx = &policy,
            .allow = Policy.allow,
            .rate = .{ .max = 10, .window_s = 60 },
            .max_cached = 1,
        } });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try testing.expect((try m.certificate(testing.allocator, "x.example")) == null);
        try testing.expectEqual(@as(usize, 1), m.entries.items.len);
        try testing.expect((try m.certificate(testing.allocator, "y.example")) == null);
        try testing.expectEqual(@as(usize, 2), m.entries.items.len);
    }
}

test "mutation 2026-11-25: max_cached forgets the one idle name with a certificate, not a busy one or one without a certificate" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var policy: Policy = .{};
    var fake: FakeIssuer = .{
        .script = &.{
            .{ .fail = .{ .problem = "scripted" } }, // x.example: an entry without a certificate, first in the list
            .{ .ok = .{ .chain = chainOf(fx.od1_crt), .key = fx.od1_key } },
            .{ .ok = .{ .chain = chainOf(fx.od2_crt), .key = fx.od2_key } },
        },
    };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{
        .ctx = &policy,
        .allow = Policy.allow,
        .rate = .{ .max = 10, .window_s = 60 },
        .max_cached = 3,
    } });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try testing.expect((try m.certificate(testing.allocator, "x.example")) == null);
    try expectServes(&m, "od.example", chainOf(fx.od1_crt));
    try expectServes(&m, "od2.example", chainOf(fx.od2_crt));
    try testing.expectEqual(@as(usize, 3), m.entries.items.len);
    entryNamed(&m, "od.example").?.busy = true;
    defer if (entryNamed(&m, "od.example")) |e| {
        e.busy = false;
    };
    // A fourth name: the only idle name holding a certificate is od2.example.
    try testing.expect((try m.certificate(testing.allocator, "y.example")) == null);
    try testing.expect(entryNamed(&m, "od2.example") == null);
    try testing.expect(entryNamed(&m, "x.example") != null);
    const kept = entryNamed(&m, "od.example") orelse return error.BusyNameForgotten;
    try testing.expect(!kept.removed);
    try testing.expect(entryNamed(&m, "y.example") != null);
}

// ── delta mutation 2026-12-27 ───────────────────────────────────────────────

/// Rounds of `maintain`, an hour apart, during which nothing is ordered: the
/// whole allowance of an unreadable storage is still there.
fn expectFullWait(f: *Fixture, m: *Manager, fake: *const FakeIssuer) !void {
    const calls = fake.calls;
    for (0..Manager.max_unreadable_loads) |_| {
        f.clock.t += 3600;
        _ = m.maintain();
        try testing.expectEqual(calls, fake.calls);
    }
}

test "unreadable storage: an order, an empty store and a readable one each restore the whole allowance" {
    var p = try MlPairs.init();
    defer p.deinit();
    const chain = try p.chain(day0);
    defer testing.allocator.free(chain);
    const pair = try p.pair(chain);
    defer testing.allocator.free(pair);
    defer ownstack.test_refuse_threads = false;

    for (0..3) |case| {
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var store: UnreadableStore = .{ .mem = &f.mem };
        var fake: FakeIssuer = .{ .script = &.{} };
        var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
        m.options.storage = store.storageOf();
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(one_name);
        _ = m.maintain();
        f.clock.t += 3600;
        _ = m.maintain();
        try testing.expectEqual(@as(usize, 0), fake.calls);
        f.clock.t += 3600;
        switch (case) {
            // Two more rounds: the third attempt of the wait, then the order
            // (which the issuer refuses).
            0 => {
                _ = m.maintain();
                f.clock.t += 3600;
                _ = m.maintain();
                try testing.expectEqual(@as(usize, 1), fake.calls);
            },
            // Readable and empty, while another node is issuing.
            1 => {
                store.down = false;
                store.lock_busy = true;
                _ = m.maintain();
                store.down = true;
                store.lock_busy = false;
            },
            // Readable with a pair that cannot be checked for want of a thread.
            else => {
                try f.mem.storage().store(one_key, pair);
                store.down = false;
                ownstack.test_refuse_threads = true;
                _ = m.maintain();
                ownstack.test_refuse_threads = false;
                store.down = true;
            },
        }
        try expectFullWait(&f, &m, &fake);
    }
}

test "unreadable storage: the on-demand entry that is waiting counts against max_cached" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var store: UnreadableStore = .{ .mem = &f.mem };
    var policy: Policy = .{};
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(.{ .storage = undefined, .on_demand = .{
        .ctx = &policy,
        .allow = Policy.allow,
        .rate = .{ .max = 10, .window_s = 60 },
        .max_cached = 1,
    } });
    m.options.storage = store.storageOf();
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od.example"));
    try testing.expectEqual(@as(?Manager.Material, null), try m.certificate(testing.allocator, "od2.example"));
    try testing.expectEqual(@as(usize, 1), m.entries.items.len);
}

test "renewAt: it wakes the run loop, keeps a back-off for a later time and bounds the name" {
    var f: Fixture = undefined;
    f.init(day0 + 58 * day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        .{ .fail = .{ .problem = "down" } },
    } };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    m.wake.store(false, .release);
    try testing.expect(m.renewAt("a.example", null));
    try testing.expect(m.wake.load(.acquire));
    const failed_at = f.clock.t;
    try testing.expectEqual(failed_at + 60, m.maintain());
    // Asked for later: the retry already owed keeps its time.
    try testing.expect(m.renewAt("a.example", failed_at + 3600));
    try testing.expectEqual(failed_at + 60, m.maintain());
    try testing.expect(!m.renewAt(&@as([256]u8, @splat('a')), null));
}

test "renewAt: a request for a later time outlives the issuances before it" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{
        .{ .ok = .{ .chain = chainOf(fx.a1_crt), .key = fx.a1_key } },
        .{ .ok = .{ .chain = chainOf(fx.a2_crt), .key = fx.a2_key } },
    } };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    const at = f.clock.t + 3600;
    try testing.expect(m.renewAt("a.example", at));
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    f.clock.t = at;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), fake.calls);
}

/// Asks for a renewal while its first issuance is still running.
const RenewingIssuer = struct {
    m: *Manager,
    calls: usize = 0,
    fn issue(ctx: *anyopaque, gpa: Allocator, req: *const Manager.IssueRequest, diag: *Manager.Diagnostics) Manager.IssueError!Manager.Issued {
        const s: *RenewingIssuer = @ptrCast(@alignCast(ctx));
        _ = req;
        _ = diag;
        s.calls += 1;
        if (s.calls == 1) _ = s.m.renewAt("a.example", null);
        const chain = try gpa.dupe(u8, chainOf(fx.a1_crt));
        errdefer gpa.free(chain);
        return .{ .chain_pem = chain, .key_pem = try gpa.dupe(u8, fx.a1_key), .not_after = 0 };
    }
};

test "renewAt: a request made while the certificate was being obtained is not cleared by it" {
    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var m = f.manager(opts());
    defer m.deinit();
    var iss: RenewingIssuer = .{ .m = &m };
    try m.addIssuer(.{ .ctx = &iss, .name = "renewing", .issue = RenewingIssuer.issue });
    try m.manage(a_names);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), iss.calls);
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), iss.calls);
    f.clock.t += 60;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), iss.calls);
}

test "renewAt: a newer certificate another node stored satisfies the request" {
    var f: Fixture = undefined;
    f.init(day0 + 58 * day);
    defer f.deinit();
    try f.mem.storage().store(one_key, fx.a1_key ++ "\n" ++ comptime chainOf(fx.a1_crt));
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(opts());
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(a_names);
    _ = m.maintain();
    try f.mem.storage().store(one_key, fx.a2_key ++ "\n" ++ comptime chainOf(fx.a2_crt));
    try testing.expect(m.renewAt("a.example", null));
    _ = m.maintain();
    try expectServes(&m, "a.example", chainOf(fx.a2_crt));
    f.clock.t += 60;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), fake.calls);
}

/// An allocator that refuses exactly one allocation, the `k`-th from `arm`.
const FailOnce = struct {
    child: Allocator,
    left: ?usize = null,
    fired: bool = false,

    fn allocator(a: *FailOnce) Allocator {
        return .{ .ptr = a, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const a: *FailOnce = @ptrCast(@alignCast(ctx));
        if (a.left) |n| {
            if (n == 0) {
                a.left = null;
                a.fired = true;
                return null;
            }
            a.left = n - 1;
        }
        return a.child.rawAlloc(len, al, ra);
    }
    fn resize(ctx: *anyopaque, b: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
        const a: *FailOnce = @ptrCast(@alignCast(ctx));
        return a.child.rawResize(b, al, n, ra);
    }
    fn remap(ctx: *anyopaque, b: []u8, al: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const a: *FailOnce = @ptrCast(@alignCast(ctx));
        return a.child.rawRemap(b, al, n, ra);
    }
    fn free(ctx: *anyopaque, b: []u8, al: std.mem.Alignment, ra: usize) void {
        const a: *FailOnce = @ptrCast(@alignCast(ctx));
        a.child.rawFree(b, al, ra);
    }
};

test "unchecked: a newer stored certificate survives whichever allocation of the later check fails" {
    var p = try MlPairs.init();
    defer p.deinit();
    const ours = try p.chain(day0);
    defer testing.allocator.free(ours);
    const newer = try p.chain(day0 + day);
    defer testing.allocator.free(newer);
    const newer_pair = try p.pair(newer);
    defer testing.allocator.free(newer_pair);
    defer ownstack.test_refuse_threads = false;

    var k: usize = 0;
    while (true) : (k += 1) {
        errdefer std.debug.print("allocation {d}\n", .{k});
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var once: FailOnce = .{ .child = testing.allocator };
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = ours, .key = p.key } }} };
        var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
        m.gpa = once.allocator();
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(one_name);
        ownstack.test_refuse_threads = true;
        _ = m.maintain();
        try f.mem.storage().store(one_key, newer_pair);
        ownstack.test_refuse_threads = false;
        f.clock.t += 700;
        once.left = k;
        _ = m.maintain();
        const fired = once.fired;
        once.left = null;
        try expectStored(&f, newer_pair);
        try testing.expectEqual(@as(usize, 1), fake.calls);
        if (!fired) break;
    }
    try testing.expect(k > 2);
}

test "unchecked: a stored certificate starting at the same moment does not win over the kept one" {
    var p = try MlPairs.init();
    defer p.deinit();
    const ours = try p.chain(day0);
    defer testing.allocator.free(ours);
    const twin = try p.chain(day0);
    defer testing.allocator.free(twin);
    try testing.expect(!std.mem.eql(u8, ours, twin));
    const twin_pair = try p.pair(twin);
    defer testing.allocator.free(twin_pair);
    defer ownstack.test_refuse_threads = false;

    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = ours, .key = p.key } }} };
    var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(one_name);
    ownstack.test_refuse_threads = true;
    _ = m.maintain();
    try f.mem.storage().store(one_key, twin_pair);
    ownstack.test_refuse_threads = false;
    f.clock.t += 700;
    _ = m.maintain();
    try expectServes(&m, "a.example", ours);
}

test "adoptStored: a certificate that starts when the held one does is not newer" {
    var p = try MlPairs.init();
    defer p.deinit();
    const held = try p.chain(day0);
    defer testing.allocator.free(held);
    const twin = try p.chain(day0);
    defer testing.allocator.free(twin);
    const held_pair = try p.pair(held);
    defer testing.allocator.free(held_pair);
    const twin_pair = try p.pair(twin);
    defer testing.allocator.free(twin_pair);

    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    try f.mem.storage().store(one_key, held_pair);
    var fake: FakeIssuer = .{ .script = &.{} };
    var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(one_name);
    _ = m.maintain();
    try f.mem.storage().store(one_key, twin_pair);
    f.clock.t = day0 + 61 * day;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 1), fake.calls);
    try expectServes(&m, "a.example", held);
}

test "unchecked: kept through further refusals where storage takes nothing, and freed with the manager" {
    var p = try MlPairs.init();
    defer p.deinit();
    const chain = try p.chain(day0);
    defer testing.allocator.free(chain);
    defer ownstack.test_refuse_threads = false;

    for ([_]bool{ true, false }) |thread_returns| {
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var broken: BrokenStore = .{ .mem = &f.mem };
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chain, .key = p.key } }} };
        var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
        m.options.storage = broken.storageOf();
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(one_name);
        ownstack.test_refuse_threads = true;
        _ = m.maintain();
        f.clock.t += 3600;
        _ = m.maintain();
        if (thread_returns) {
            ownstack.test_refuse_threads = false;
            f.clock.t += 3600;
            _ = m.maintain();
            try expectServes(&m, "a.example", chain);
        }
        try testing.expectEqual(@as(usize, 1), fake.calls);
    }
}

test "unchecked: one that fails the later check is dropped once and ordered again" {
    var p = try MlPairs.init();
    defer p.deinit();
    const chain = try p.chain(day0);
    defer testing.allocator.free(chain);
    defer ownstack.test_refuse_threads = false;

    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = chain, .key = p.key } }} };
    var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
    defer m.deinit();
    try m.addIssuer(fake.issuer(false));
    try m.manage(one_name);
    ownstack.test_refuse_threads = true;
    _ = m.maintain();
    ownstack.test_refuse_threads = false;
    // Expired by the time it can be checked.
    f.clock.t = day0 + 95 * day;
    _ = m.maintain();
    try testing.expect(f.rec.problemIs("issued certificate is not valid now"));
    f.clock.t += 3600;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 2), fake.calls);
}

test "unchecked: an emptied store is not refilled while a certificate is held, nor an unreadable one written over" {
    var p = try MlPairs.init();
    defer p.deinit();
    const old = try p.chain(day0);
    defer testing.allocator.free(old);
    const new = try p.chain(day0 + 60 * day);
    defer testing.allocator.free(new);
    const old_pair = try p.pair(old);
    defer testing.allocator.free(old_pair);
    defer ownstack.test_refuse_threads = false;

    { // held: the unchecked renewal is not written into an emptied store
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        try f.mem.storage().store(one_key, old_pair);
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = new, .key = p.key } }} };
        var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(one_name);
        _ = m.maintain();
        try f.mem.storage().delete(one_key);
        f.clock.t = day0 + 61 * day;
        ownstack.test_refuse_threads = true;
        _ = m.maintain();
        ownstack.test_refuse_threads = false;
        try testing.expectEqual(@as(usize, 1), fake.calls);
        try testing.expectEqual(@as(usize, 0), f.mem.count());
    }
    { // unreadable at the later check: served, the store left alone
        var f: Fixture = undefined;
        f.init(day0 + day);
        defer f.deinit();
        var store: UnreadableStore = .{ .mem = &f.mem, .down = false };
        var fake: FakeIssuer = .{ .script = &.{.{ .ok = .{ .chain = old, .key = p.key } }} };
        var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
        m.options.storage = store.storageOf();
        defer m.deinit();
        try m.addIssuer(fake.issuer(false));
        try m.manage(one_name);
        ownstack.test_refuse_threads = true;
        _ = m.maintain();
        ownstack.test_refuse_threads = false;
        try f.mem.storage().store(one_key, "somebody else's");
        store.down = true;
        f.clock.t += 700;
        _ = m.maintain();
        try expectServes(&m, "a.example", old);
        try expectStored(&f, "somebody else's");
    }
}

/// Unmanages the name while issuing a pair that needs a thread to be checked.
const UnmanagingMlIssuer = struct {
    m: *Manager,
    chain: []const u8,
    key: []const u8,
    fn issue(ctx: *anyopaque, gpa: Allocator, req: *const Manager.IssueRequest, diag: *Manager.Diagnostics) Manager.IssueError!Manager.Issued {
        const s: *UnmanagingMlIssuer = @ptrCast(@alignCast(ctx));
        _ = req;
        _ = diag;
        _ = s.m.unmanage("a.example");
        const chain = try gpa.dupe(u8, s.chain);
        errdefer gpa.free(chain);
        return .{ .chain_pem = chain, .key_pem = try gpa.dupe(u8, s.key), .not_after = 0 };
    }
};

test "unmanage during an issuance that cannot be checked: nothing is stored or reported" {
    var p = try MlPairs.init();
    defer p.deinit();
    const chain = try p.chain(day0);
    defer testing.allocator.free(chain);
    defer ownstack.test_refuse_threads = false;

    var f: Fixture = undefined;
    f.init(day0 + day);
    defer f.deinit();
    var m = f.manager(.{ .storage = undefined, .trust_anchors = &.{p.ca.ca_der} });
    defer m.deinit();
    var iss: UnmanagingMlIssuer = .{ .m = &m, .chain = chain, .key = p.key };
    try m.addIssuer(.{ .ctx = &iss, .name = "unmanaging", .issue = UnmanagingMlIssuer.issue });
    try m.manage(one_name);
    ownstack.test_refuse_threads = true;
    _ = m.maintain();
    try testing.expectEqual(@as(usize, 0), f.mem.count());
    try testing.expectEqual(@as(usize, 0), f.rec.failed);
}

test "loadOrCreateAccountKey: no thread for an ML-DSA key is ThreadUnavailable, new or stored" {
    var f: Fixture = undefined;
    f.init(day0);
    defer f.deinit();
    const io = f.threaded.io();
    var key: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    defer ownstack.test_refuse_threads = false;
    ownstack.test_refuse_threads = true;
    try testing.expectError(error.ThreadUnavailable, Manager.loadOrCreateAccountKey(&key, io, testing.allocator, f.mem.storage(), "ca", .ml_dsa_44));
    ownstack.test_refuse_threads = false;
    try Manager.loadOrCreateAccountKey(&key, io, testing.allocator, f.mem.storage(), "ca", .ml_dsa_44);
    ownstack.test_refuse_threads = true;
    try testing.expectError(error.ThreadUnavailable, Manager.loadOrCreateAccountKey(&key, io, testing.allocator, f.mem.storage(), "ca", .ml_dsa_44));
}
