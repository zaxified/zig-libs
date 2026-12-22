// SPDX-License-Identifier: MIT

//! LIVE oracle for `pgnotify`: the PostgreSQL server of the pinned release,
//! in its container, driven through `pg`.
//!
//! ## What it checks
//!
//! A listener on two channels — `orders` and one whose name needs quoting
//! (`Mixed "Case"`) — runs on a thread of its own while a second session:
//!
//!   - sends NOTIFY on each channel, `pg_notify`, two NOTIFYs in one
//!     transaction (delivered at COMMIT, in order) and one in a transaction
//!     rolled back (never delivered): channels, payloads, order and the
//!     sender's backend PID must arrive as sent;
//!   - terminates the listener's backend (`pg_terminate_backend`): the
//!     handler must see `.disconnected`, then `.connected` again, and a
//!     NOTIFY after that must arrive;
//!   - adds a channel while running (`Listener.listen`) and receives a NOTIFY on it,
//!     removes it (`unlisten`) and shows that a NOTIFY on it is no longer delivered,
//!     then changes the set once more (one added, `Mixed "Case"` removed), terminates
//!     the backend and shows that the new session LISTENs on the changed set;
//!   - makes the handler fail on one payload: the session must end with
//!     that error and come back;
//!   - a second listener with `Options.config_for_attempt` (a function that gives
//!     each attempt its own `application_name`) and `on_handler_error = .continue`:
//!     `pg_stat_activity` shows `cfg-attempt-0`, after `pg_terminate_backend` the new
//!     session is `cfg-attempt-1`; a handler that fails on one payload gives a
//!     `.handler_error` event, the session stays up (no `.disconnected`, same
//!     session count) and the next NOTIFY is delivered;
//!   - idles: `.idle` events must come about every `idle_interval`, with a
//!     connection that answers a query;
//!   - and `stop` must end `run` within a second.
//!
//! ## Usage
//!
//!     zig build interop-pgnotify
//!
//! ## What it needs
//!
//!   - `podman` (rootless) and the pinned image (the digest of
//!     `modules/pg/tools/interop.zig`; pulled if missing).
//!
//! PostgreSQL is a black box here (PostgreSQL License): not distributed with
//! the module.

const std = @import("std");
const pg = @import("pg");
const pgnotify = @import("pgnotify");
const net = std.Io.net;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";

/// Longer than PostgreSQL's 63-byte identifiers (and than the 320-byte LISTEN buffer the
/// first version had): LISTEN and NOTIFY both cut it to 63 bytes.
const long_channel: [200]u8 = @splat('q');

var failures: usize = 0;

fn check(ok: bool, comptime what: []const u8, args: anytype) void {
    if (ok) return;
    std.debug.print("FAIL: " ++ what ++ "\n", args);
    failures += 1;
}

const Kind = std.meta.Tag(pgnotify.Event);

const Seen = struct {
    kind: Kind,
    text: [96]u8 = undefined,
    len: usize = 0,
    pid: i32 = 0,

    fn str(s: *const Seen) []const u8 {
        return s.text[0..s.len];
    }
};

const Recorder = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    seen: [256]Seen = undefined,
    n: usize = 0,
    idle_ok: usize = 0,

    fn call(ctx: ?*anyopaque, ev: pgnotify.Event) anyerror!void {
        const r: *Recorder = @ptrCast(@alignCast(ctx.?));
        if (ev == .idle) {
            // the idle connection answers a query
            const v = try one(ev.idle, "SELECT 41 + 1");
            r.mutex.lockUncancelable(r.io);
            defer r.mutex.unlock(r.io);
            if (std.mem.eql(u8, v.slice(), "42")) r.idle_ok += 1;
            return;
        }
        var s: Seen = .{ .kind = ev };
        switch (ev) {
            .notification => |n| {
                const t = std.mem.print(&s.text, "{s}={s}", .{ n.channel, n.payload }) catch "";
                s.len = t.len;
                s.pid = n.pid;
            },
            .disconnected => |f| {
                const t = std.mem.print(&s.text, "{t}", .{f.err}) catch "";
                s.len = t.len;
            },
            .handler_error => |h| {
                const t = std.mem.print(&s.text, "{t}@{t}", .{ h.err, h.during }) catch "";
                s.len = t.len;
            },
            else => {},
        }
        r.mutex.lockUncancelable(r.io);
        if (r.n < r.seen.len) {
            r.seen[r.n] = s;
            r.n += 1;
        }
        r.mutex.unlock(r.io);
        if (ev == .notification and std.mem.endsWith(u8, ev.notification.payload, "boom")) return error.HandlerFailed;
    }

    fn count(r: *Recorder) usize {
        r.mutex.lockUncancelable(r.io);
        defer r.mutex.unlock(r.io);
        return r.n;
    }

    fn at(r: *Recorder, i: usize) Seen {
        r.mutex.lockUncancelable(r.io);
        defer r.mutex.unlock(r.io);
        return r.seen[i];
    }

    /// Waits until `want` events are recorded (at most 10 s).
    fn waitFor(r: *Recorder, want: usize) !void {
        for (0..1000) |_| {
            if (r.count() >= want) return;
            try r.io.sleep(.fromMilliseconds(10), .awake);
        }
        std.debug.print("interop-pgnotify: waited for {d} events, have {d}\n", .{ want, r.count() });
        return error.Timeout;
    }
};

/// `Options.config_for_attempt`: every attempt gets a config of its own, named after the attempt.
const Rotating = struct {
    gpa: std.mem.Allocator,
    port: u16,
    cur: ?pg.Config = null,
    calls: usize = 0,

    fn call(ctx: ?*anyopaque, attempt: usize) anyerror!pg.Config {
        const r: *Rotating = @ptrCast(@alignCast(ctx.?));
        r.deinit(); // the previous session has ended
        r.calls += 1;
        var buf: [256]u8 = undefined;
        const ci = try std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=cfg-attempt-{d}", .{ r.port, attempt });
        r.cur = try pg.Config.fromConninfo(r.gpa, ci, .none, null);
        return r.cur.?;
    }

    fn deinit(r: *Rotating) void {
        if (r.cur) |*c| c.deinit();
        r.cur = null;
    }
};

const Small = struct {
    buf: [32]u8 = undefined,
    len: usize = 0,
    fn slice(s: *const Small) []const u8 {
        return s.buf[0..s.len];
    }
};

fn one(c: *pg.conn.Conn, sql: []const u8) !Small {
    var rows = try c.query(sql, .{});
    defer rows.deinit();
    var out: Small = .{};
    while (try rows.next()) |row| {
        const v = row.get(0) orelse "";
        out.len = @min(v.len, out.buf.len);
        @memcpy(out.buf[0..out.len], v[0..out.len]);
    }
    return out;
}

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;

    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-pgnotify: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-pgnotify: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    std.debug.print("interop-pgnotify: step server\n", .{});
    var server = try Server.start(gpa, io, env);
    defer server.stop(gpa, io, env);

    var ci_buf: [192]u8 = undefined;
    const ci = try std.mem.print(&ci_buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=listener", .{server.port});
    var cfg = try pg.Config.fromConninfo(gpa, ci, .none, null);
    defer cfg.deinit();

    var rec: Recorder = .{ .io = io };
    var l: pgnotify.Listener = .init(gpa, io, &cfg, .{
        .channels = &.{ "orders", "Mixed \"Case\"", &long_channel },
        .reconnect_min = .fromMilliseconds(50),
        .reconnect_max = .fromMilliseconds(400),
        .idle_interval = .fromMilliseconds(200),
        .poll = .fromMilliseconds(50),
    }, .{ .ctx = &rec, .call = Recorder.call });
    defer l.deinit();
    const thread = try std.Thread.spawn(.{}, pgnotify.Listener.run, .{&l});
    var joined = false;
    defer if (!joined) {
        l.stop();
        thread.join();
    };

    const c = try connect(gpa, io, server.port);
    defer c.close();
    const sender_pid = c.backend_pid orelse 0;

    std.debug.print("interop-pgnotify: step deliver\n", .{});
    try rec.waitFor(1);
    check(rec.at(0).kind == .connected and l.connected(), "first event {t}", .{rec.at(0).kind});
    try exec(c, "NOTIFY orders, 'a'");
    try exec(c, "NOTIFY \"Mixed \"\"Case\"\"\", 'b'");
    try exec(c, "SELECT pg_notify('orders', 'c')");
    try exec(c, "BEGIN");
    try exec(c, "NOTIFY orders, 'd1'");
    try exec(c, "NOTIFY orders, 'd2'");
    try exec(c, "COMMIT");
    try exec(c, "BEGIN");
    try exec(c, "NOTIFY orders, 'never'");
    try exec(c, "ROLLBACK");
    try exec(c, "NOTIFY elsewhere, 'not ours'");
    try exec(c, "NOTIFY " ++ long_channel ++ ", 'l'");
    try exec(c, "NOTIFY orders, 'end'");
    const want = [_][]const u8{ "orders=a", "Mixed \"Case\"=b", "orders=c", "orders=d1", "orders=d2", long_channel[0..63] ++ "=l", "orders=end" };
    try rec.waitFor(1 + want.len);
    for (want, 1..) |w, i| {
        const s = rec.at(i);
        check(s.kind == .notification and std.mem.eql(u8, s.str(), w), "event {d}: {t} {s}, want {s}", .{ i, s.kind, s.str(), w });
        check(s.pid == sender_pid, "event {d}: pid {d}, want {d}", .{ i, s.pid, sender_pid });
    }

    std.debug.print("interop-pgnotify: step idle\n", .{});
    try io.sleep(.fromMilliseconds(700), .awake);
    {
        rec.mutex.lockUncancelable(io);
        defer rec.mutex.unlock(io);
        check(rec.idle_ok >= 2, "idle events with a working connection: {d}", .{rec.idle_ok});
    }

    std.debug.print("interop-pgnotify: step terminate\n", .{});
    var base = rec.count();
    _ = try one(c, "SELECT pg_terminate_backend(pid)::text FROM pg_stat_activity WHERE application_name = 'listener'");
    try rec.waitFor(base + 2);
    check(rec.at(base).kind == .disconnected, "after terminate: {t}", .{rec.at(base).kind});
    check(rec.at(base + 1).kind == .connected, "then: {t}", .{rec.at(base + 1).kind});
    check(l.sessions.load(.acquire) == 2, "sessions {d}", .{l.sessions.load(.acquire)});
    check(l.epoch() == 2, "epoch {d}: two sessions, nothing dropped", .{l.epoch()});
    try exec(c, "NOTIFY orders, 'after'");
    try rec.waitFor(base + 3);
    check(std.mem.eql(u8, rec.at(base + 2).str(), "orders=after"), "after reconnect: {s}", .{rec.at(base + 2).str()});

    std.debug.print("interop-pgnotify: step listen\n", .{});
    // a channel added while running: NOTIFYs are repeated until one arrives (the LISTEN runs within `poll`)
    try l.listen("added");
    base = rec.count();
    try notifyUntilSeen(&rec, c, "NOTIFY added, 'p'", "added=p", base);

    std.debug.print("interop-pgnotify: step unlisten\n", .{});
    // ... and removed again: the server must not deliver it any more (a marker on `orders` comes after it)
    try l.unlisten("added");
    try io.sleep(.fromMilliseconds(1000), .awake);
    base = rec.count();
    try exec(c, "NOTIFY added, 'gone'");
    try exec(c, "NOTIFY orders, 'marker'");
    try rec.waitFor(base + 1);
    try io.sleep(.fromMilliseconds(300), .awake);
    check(rec.count() == base + 1 and std.mem.eql(u8, rec.at(base).str(), "orders=marker"), "after unlisten: {d} events, first {s}", .{ rec.count() - base, rec.at(base).str() });

    std.debug.print("interop-pgnotify: step changed set after reconnect\n", .{});
    // the set is now: orders, long, `added`, without `Mixed "Case"`; a new session must LISTEN on exactly that
    try l.listen("added");
    try l.unlisten("Mixed \"Case\"");
    base = rec.count();
    try notifyUntilSeen(&rec, c, "NOTIFY added, 'p'", "added=p", base);
    try io.sleep(.fromMilliseconds(500), .awake);
    base = rec.count();
    _ = try one(c, "SELECT pg_terminate_backend(pid)::text FROM pg_stat_activity WHERE application_name = 'listener'");
    try rec.waitFor(base + 2);
    check(rec.at(base).kind == .disconnected and rec.at(base + 1).kind == .connected, "after second terminate: {t} {t}", .{ rec.at(base).kind, rec.at(base + 1).kind });
    base = rec.count();
    try exec(c, "NOTIFY \"Mixed \"\"Case\"\"\", 're'");
    try exec(c, "NOTIFY added, 're'");
    try exec(c, "NOTIFY orders, 're'");
    try rec.waitFor(base + 2);
    try io.sleep(.fromMilliseconds(300), .awake);
    check(rec.count() == base + 2 and std.mem.eql(u8, rec.at(base).str(), "added=re") and std.mem.eql(u8, rec.at(base + 1).str(), "orders=re"), "changed set after reconnect: {d} events, {s} {s}", .{ rec.count() - base, rec.at(base).str(), rec.at(base + 1).str() });

    std.debug.print("interop-pgnotify: step handler error\n", .{});
    base = rec.count();
    try exec(c, "NOTIFY orders, 'boom'");
    try rec.waitFor(base + 3);
    check(rec.at(base).kind == .notification, "boom delivered: {t}", .{rec.at(base).kind});
    check(rec.at(base + 1).kind == .disconnected and std.mem.eql(u8, rec.at(base + 1).str(), "HandlerFailed"), "handler error ends the session: {t} {s}", .{ rec.at(base + 1).kind, rec.at(base + 1).str() });
    check(rec.at(base + 2).kind == .connected, "and it comes back: {t}", .{rec.at(base + 2).kind});

    std.debug.print("interop-pgnotify: step config per attempt and handler errors that continue\n", .{});
    {
        var rot: Rotating = .{ .gpa = gpa, .port = server.port };
        defer rot.deinit();
        var rec2: Recorder = .{ .io = io };
        var l2: pgnotify.Listener = .init(gpa, io, &cfg, .{
            .channels = &.{"c2"},
            .reconnect_min = .fromMilliseconds(50),
            .reconnect_max = .fromMilliseconds(400),
            .poll = .fromMilliseconds(50),
            .on_handler_error = .@"continue",
            .config_for_attempt = .{ .ctx = &rot, .call = Rotating.call },
        }, .{ .ctx = &rec2, .call = Recorder.call });
        const t2 = try std.Thread.spawn(.{}, pgnotify.Listener.run, .{&l2});
        var joined2 = false;
        defer if (!joined2) {
            l2.stop();
            t2.join();
        };
        try rec2.waitFor(1);
        check(rec2.at(0).kind == .connected, "second listener: first event {t}", .{rec2.at(0).kind});
        var names = try one(c, "SELECT string_agg(application_name, ',') FROM pg_stat_activity WHERE application_name LIKE 'cfg-attempt-%'");
        check(std.mem.eql(u8, names.slice(), "cfg-attempt-0"), "application_name of attempt 0: {s}", .{names.slice()});
        _ = try one(c, "SELECT pg_terminate_backend(pid)::text FROM pg_stat_activity WHERE application_name LIKE 'cfg-attempt-%'");
        try rec2.waitFor(3);
        check(rec2.at(1).kind == .disconnected and rec2.at(2).kind == .connected, "second listener after terminate: {t} {t}", .{ rec2.at(1).kind, rec2.at(2).kind });
        names = try one(c, "SELECT string_agg(application_name, ',') FROM pg_stat_activity WHERE application_name LIKE 'cfg-attempt-%'");
        check(std.mem.eql(u8, names.slice(), "cfg-attempt-1"), "application_name of attempt 1: {s}", .{names.slice()});
        check(rot.calls == 2, "config calls {d}", .{rot.calls});
        // the handler fails once: reported, same session, the next NOTIFY arrives
        try exec(c, "NOTIFY c2, 'boom'");
        try exec(c, "NOTIFY c2, 'next'");
        try rec2.waitFor(6);
        check(rec2.at(3).kind == .notification and std.mem.eql(u8, rec2.at(3).str(), "c2=boom"), "boom: {t} {s}", .{ rec2.at(3).kind, rec2.at(3).str() });
        check(rec2.at(4).kind == .handler_error and std.mem.eql(u8, rec2.at(4).str(), "HandlerFailed@notification"), "handler_error: {t} {s}", .{ rec2.at(4).kind, rec2.at(4).str() });
        check(rec2.at(5).kind == .notification and std.mem.eql(u8, rec2.at(5).str(), "c2=next"), "next: {t} {s}", .{ rec2.at(5).kind, rec2.at(5).str() });
        check(l2.sessions.load(.acquire) == 2 and rot.calls == 2, "no reconnect after a handler error: sessions {d}, config calls {d}", .{ l2.sessions.load(.acquire), rot.calls });
        l2.stop();
        t2.join();
        joined2 = true;
    }

    std.debug.print("interop-pgnotify: step stop\n", .{});
    const t0 = std.Io.Clock.awake.now(io);
    l.stop();
    thread.join();
    joined = true;
    const took = t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
    check(took < 1000, "stop took {d} ms", .{took});
    check(!l.connected(), "connected after stop", .{});

    if (failures != 0) {
        std.debug.print("interop-pgnotify: {d} failure(s)\n", .{failures});
        return 1;
    }
    std.debug.print("interop-pgnotify: all checks passed\n", .{});
    return 0;
}

/// Sends `sql` every 50 ms until an event with the text `want` is recorded after index `from` (at most 10 s).
fn notifyUntilSeen(rec: *Recorder, c: *pg.conn.Conn, sql: []const u8, want: []const u8, from: usize) !void {
    for (0..200) |_| {
        try exec(c, sql);
        try rec.io.sleep(.fromMilliseconds(50), .awake);
        for (from..rec.count()) |i| {
            if (std.mem.eql(u8, rec.at(i).str(), want)) return;
        }
    }
    std.debug.print("interop-pgnotify: `{s}` never delivered\n", .{want});
    return error.Timeout;
}

fn connect(gpa: std.mem.Allocator, io: std.Io, port: u16) !*pg.conn.Conn {
    var buf: [192]u8 = undefined;
    const ci = try std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=sender", .{port});
    var cfg = try pg.Config.fromConninfo(gpa, ci, .none, null);
    defer cfg.deinit();
    var d: pg.conn.Diagnostic = .{};
    return pg.conn.connect(gpa, io, &cfg, &d) catch |e| {
        std.debug.print("interop-pgnotify: connect failed: {t} {s}\n", .{ e, d.message() });
        return e;
    };
}

fn exec(c: *pg.conn.Conn, sql: []const u8) !void {
    _ = c.exec(sql, .{}) catch |e| {
        const msg: []const u8 = if (c.serverError()) |se| se.messageText() else "";
        std.debug.print("interop-pgnotify: {s}: {t} {s}\n", .{ sql, e, msg });
        return e;
    };
}

const Server = struct {
    id: []u8,
    port: u16,

    fn start(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !Server {
        const port = try freePort(io);
        var port_arg: [16]u8 = undefined;
        const port_set = try std.mem.print(&port_arg, "port={d}", .{port});
        const raw_id = try run(gpa, io, env, &.{
            "podman",                     "run",                             "-d",     "--rm",                     "--network", "host",
            "-e",                         "POSTGRES_HOST_AUTH_METHOD=trust", "-e",     "POSTGRES_PASSWORD=unused", image,       "-c",
            "listen_addresses=127.0.0.1", "-c",                              port_set,
        });
        defer gpa.free(raw_id);
        const id = try gpa.dupe(u8, std.mem.trim(u8, raw_id, " \n"));
        errdefer {
            kill(gpa, io, env, id);
            gpa.free(id);
        }
        for (0..300) |_| {
            if (ready(gpa, io, port)) return .{ .id = id, .port = port };
            try io.sleep(.fromMilliseconds(200), .awake);
        }
        return error.ServerNotReady;
    }

    fn stop(s: *Server, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) void {
        kill(gpa, io, env, s.id);
        gpa.free(s.id);
    }

    fn kill(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, id: []const u8) void {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {
            std.debug.print("interop-pgnotify: could not remove container {s}\n", .{id});
        }
    }

    fn freePort(io: std.Io) !u16 {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = try ip.listen(io, .{ .reuse_address = true });
        defer l.deinit(io);
        return l.socket.address.getPort();
    }

    fn ready(gpa: std.mem.Allocator, io: std.Io, port: u16) bool {
        var buf: [128]u8 = undefined;
        const ci = std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable connect_timeout=2", .{port}) catch return false;
        var p = pg.conninfo.parse(gpa, ci) catch return false;
        defer p.deinit();
        var r = pg.config.resolve(gpa, &p, .none, null) catch return false;
        defer r.deinit();
        var cfg = pg.Config.fromResolved(gpa, &r, .none) catch return false;
        defer cfg.deinit();
        const c = pg.conn.connect(gpa, io, &cfg, null) catch return false;
        defer c.close();
        _ = c.exec("SELECT 1", .{}) catch return false;
        return true;
    }
};

fn run(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const res = try std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } } });
    defer gpa.free(res.stderr);
    errdefer gpa.free(res.stdout);
    switch (res.term) {
        .exited => |code| if (code == 0) return res.stdout,
        else => {},
    }
    std.debug.print("interop-pgnotify: {s} failed: {s}\n", .{ argv[0], res.stderr });
    return error.CommandFailed;
}
