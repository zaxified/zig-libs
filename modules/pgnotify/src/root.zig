// SPDX-License-Identifier: MIT

//! pgnotify — PostgreSQL LISTEN that stays up: a connection of its own that
//! LISTENs on the channels it is given, hands every NOTIFY to a handler, and
//! when the connection fails or the server restarts, connects again after a
//! growing pause and LISTENs again, telling the handler each time so that it
//! can catch up on what it missed.
//!
//!     var l: pgnotify.Listener = .init(gpa, io, &cfg, .{ .channels = &.{"orders"} }, .{ .ctx = &app, .call = App.onEvent });
//!     var task = try io.concurrent(pgnotify.Listener.run, .{&l}); // or a thread
//!     …
//!     l.stop();
//!     task.await(io);
//!
//! The handler runs on the listener's task, one event at a time:
//!
//!   - `.connected` — the connection is up and LISTENs on every channel. A
//!     notification sent while no session listened is lost (PostgreSQL
//!     keeps none for absent listeners), so this is where a consumer reloads
//!     or reads a log table: pgxlisten's backlog handler.
//!   - `.notification` — one NOTIFY, in the order the server sent them.
//!   - `.idle` — every `Options.idle_interval` while connected, with the
//!     connection: room for a small periodic query on the same session.
//!   - `.disconnected` — the session ended (or never started) with an error;
//!     the next attempt follows after the pause.
//!
//! `Listener.listen` / `unlisten` change the channel set from any task while
//! `run` is going (the live session runs them between two waits; later sessions
//! start from the changed set); a listener that used them needs `deinit`.
//!
//! An error returned by the handler from `.connected`, `.notification` or
//! `.idle` ends the session as a connection failure does (and is reported
//! by `.disconnected`); one from `.disconnected` is ignored. With
//! `Options.on_handler_error = .@"continue"` (pgxlisten's way) the session goes
//! on instead and the error is reported as a `.handler_error` event.
//!
//! `.connected` is sent after the `LISTEN`s ran, and a NOTIFY that arrives
//! between them and the consumer's catch-up read comes twice: in what the
//! catch-up read returns and as a `.notification`. The handler must be
//! prepared for the duplicate (idempotent, or keyed by what the payload names).
//!
//! `Options.config_for_attempt` yields a fresh `pg.Config` at each attempt (a
//! rotated password, a token with a lifetime, the next host of a failover list).
//!
//! Everything an event points to (the connection, the notification, the
//! failure's message) is valid only during that handler call: copy what
//! outlives it.

const std = @import("std");
const pg = @import("pg");

const Conn = pg.conn.Conn;
const Duration = std.Io.Duration;

pub const meta = .{
    .doc = "PostgreSQL LISTEN that stays up over pg: its own connection, LISTEN on every channel, each NOTIFY to a handler, reconnect with a growing pause and LISTEN again, a connected event to catch up on, idle ticks on the same session; jackc/pgxlisten as the model",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows }, // not wasm32: wasi is single-threaded and the listener runs on a task of its own
    .platform = .any,
    .role = .client,
    // `run` on one task; `stop` and `connected` from any other.
    .concurrency = .threadsafe,
    .model_after = "jackc/pgxlisten (Go: Listener with per-channel handlers, a reconnect delay, a backlog handler on connect)",
    .deps = .{"pg"}, // pg: the connection, LISTEN, waitNotification
};

pub const Options = struct {
    /// Channel names as SQL identifiers name them, unquoted ("orders",
    /// "Mixed Case"); each is quoted for `LISTEN`. An empty name, or one the
    /// server refuses, fails every session (`.disconnected`).
    channels: []const []const u8,
    /// The pause after the first failure; doubled after each failure in a
    /// row up to `reconnect_max`, back to this once a session connected.
    reconnect_min: Duration = .fromMilliseconds(500),
    reconnect_max: Duration = .fromSeconds(30),
    /// `.idle` events this often while connected; null: none.
    idle_interval: ?Duration = null,
    /// The longest one wait lasts before `stop` is looked at again: how late
    /// `run` may return after `stop`.
    poll: Duration = .fromMilliseconds(250),
    /// What a failed handler call does (see `HandlerErrorPolicy`). The default is the
    /// behaviour since the first release: the session ends.
    on_handler_error: HandlerErrorPolicy = .reconnect,
    /// A function that yields the `pg.Config` of each attempt to connect; null: the `*const pg.Config`
    /// `Listener.init` was given, every time.
    config_for_attempt: ?ConfigSource = null,
};

/// What the listener does when the handler returns an error from `.connected`, `.notification` or
/// `.idle`.
pub const HandlerErrorPolicy = enum {
    /// The session ends with `.disconnected`, and after the pause the listener connects, LISTENs and
    /// signals `.connected` again (the consumer catches up). The default.
    reconnect,
    /// The session stays up; the error is reported as `.handler_error`, and nothing is silent. The
    /// notification (or the catch-up after `.connected`) the handler failed on is not repeated. An
    /// `error.Canceled` still ends `run`: a cancellation is never swallowed.
    @"continue",
};

/// A function that yields the `pg.Config` for one attempt to connect (pgxlisten's `Connect`).
pub const ConfigSource = struct {
    ctx: ?*anyopaque = null,
    /// `attempt` counts the attempts since `run` started, from 0 (failed ones included). The config, and
    /// whatever its slices point to, must stay valid until the session it served has ended. An error
    /// counts as a failed attempt: `.disconnected` carries it (with an empty message) and the pause follows.
    call: *const fn (ctx: ?*anyopaque, attempt: usize) anyerror!pg.Config,
};

pub const Failure = struct {
    err: anyerror,
    /// The server's or the connect attempt's own words, when there are any:
    /// at most 256 bytes (cut on a UTF-8 boundary), valid during the call.
    message: []const u8,
};

/// The events whose handler call may fail.
pub const Kind = enum { connected, notification, idle };

/// A failed handler call under `HandlerErrorPolicy.@"continue"`.
pub const HandlerError = struct {
    err: anyerror,
    /// The event the handler failed on.
    during: Kind,
};

pub const Event = union(enum) {
    /// The connection is up and LISTENs on every channel. Notifications sent while no session listened
    /// are lost: catch up here. **A notification may arrive twice:** the `LISTEN`s ran before this event,
    /// so one sent just after them is both in what a catch-up read returns and delivered as a
    /// `.notification` that follows (pgxlisten's backlog handler has the same property). Make the
    /// handling idempotent.
    connected: *Conn,
    notification: *const pg.conn.Notification,
    idle: *Conn,
    disconnected: Failure,
    /// Only with `Options.on_handler_error = .@"continue"`: the handler returned an error from
    /// `during` and the session went on. An error from this event itself is ignored.
    handler_error: HandlerError,
};

pub const Handler = struct {
    ctx: ?*anyopaque = null,
    call: *const fn (ctx: ?*anyopaque, event: Event) anyerror!void,
};

pub const Listener = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    cfg: *const pg.Config,
    opts: Options,
    handler: Handler,
    stopping: std.atomic.Value(bool) = .init(false),
    up: std.atomic.Value(bool) = .init(false),
    /// Attempts to connect made by `run` (`ConfigSource.call`'s argument); touched by `run` only.
    attempts: usize = 0,
    /// Sessions that connected, the first included.
    /// `usize`: 32-bit targets (mips32) have no 64-bit atomics.
    sessions: std.atomic.Value(usize) = .init(0),
    /// Notifications `pg` dropped because more than
    /// `Config.max_pending_notifications` waited (summed over sessions, the
    /// live one included).
    dropped: std.atomic.Value(usize) = .init(0),
    /// Guards `chans`, `seeded` and `pending`: `listen` and `unlisten` run on any task, `run` on its own.
    mu: std.Io.Mutex = .init,
    /// Once `listen` or `unlisten` has been called: the channels the next session LISTENs on
    /// (`Options.channels` as changed since), owned by the listener. Before that `Options.channels` is used
    /// and nothing is allocated.
    chans: std.ArrayList([]u8) = .empty,
    seeded: bool = false,
    /// Changes the live session has not run yet, in call order.
    pending: std.ArrayList(Change) = .empty,

    const Change = struct { listen: bool, name: []u8 };

    /// `cfg` must outlive the listener.
    pub fn init(gpa: std.mem.Allocator, io: std.Io, cfg: *const pg.Config, opts: Options, handler: Handler) Listener {
        return .{ .gpa = gpa, .io = io, .cfg = cfg, .opts = opts, .handler = handler };
    }

    /// Frees what `listen` and `unlisten` allocated; call after `run` has returned (a listener that never
    /// used them owns nothing).
    pub fn deinit(l: *Listener) void {
        for (l.chans.items) |n| l.gpa.free(n);
        l.chans.deinit(l.gpa);
        l.dropPending();
        l.pending.deinit(l.gpa);
    }

    /// Also LISTEN on `channel` (an identifier, unquoted, as in `Options.channels`), from any task, while
    /// `run` is going. The live session runs the `LISTEN` between two waits, so it takes effect within about
    /// `Options.poll` (or at once when the session is not up yet), and every later session listens on it
    /// too. A channel already in the set is left alone. Delivery of what was sent before the `LISTEN` ran
    /// is not promised: the `.connected` rule of catching up applies here too.
    ///
    /// The name is not checked here: an empty one, or one the server refuses,
    /// fails the live session and every later one (`.disconnected`) until
    /// `unlisten` removes it.
    pub fn listen(l: *Listener, channel: []const u8) std.mem.Allocator.Error!void {
        return l.change(true, channel);
    }

    /// Stop listening on `channel`, with the same timing as `listen`; later sessions do not LISTEN on it
    /// either. A channel that is not in the set is left alone. A notification already received (waiting
    /// in the connection's queue) is still delivered.
    pub fn unlisten(l: *Listener, channel: []const u8) std.mem.Allocator.Error!void {
        return l.change(false, channel);
    }

    fn change(l: *Listener, add: bool, channel: []const u8) std.mem.Allocator.Error!void {
        l.mu.lockUncancelable(l.io);
        defer l.mu.unlock(l.io);
        try l.seed();
        var at: ?usize = null;
        for (l.chans.items, 0..) |n, i| if (std.mem.eql(u8, n, channel)) {
            at = i;
            break;
        };
        if (add == (at != null)) return;
        try l.pending.ensureUnusedCapacity(l.gpa, 1);
        const op = try l.gpa.dupe(u8, channel);
        errdefer l.gpa.free(op);
        if (add) {
            try l.chans.ensureUnusedCapacity(l.gpa, 1);
            l.chans.appendAssumeCapacity(try l.gpa.dupe(u8, channel));
        } else {
            l.gpa.free(l.chans.orderedRemove(at.?));
        }
        l.pending.appendAssumeCapacity(.{ .listen = add, .name = op });
    }

    /// The first change copies `Options.channels` into `chans` (caller holds `mu`).
    fn seed(l: *Listener) std.mem.Allocator.Error!void {
        if (l.seeded) return;
        errdefer {
            for (l.chans.items) |n| l.gpa.free(n);
            l.chans.clearRetainingCapacity();
        }
        try l.chans.ensureTotalCapacity(l.gpa, l.opts.channels.len + 1);
        for (l.opts.channels) |n| l.chans.appendAssumeCapacity(try l.gpa.dupe(u8, n));
        l.seeded = true;
    }

    fn dropPending(l: *Listener) void {
        for (l.pending.items) |op| l.gpa.free(op.name);
        l.pending.clearRetainingCapacity();
    }

    /// Runs the changes made since the last call on the live session.
    fn applyPending(l: *Listener, c: *Conn) !void {
        l.mu.lockUncancelable(l.io);
        var ops = l.pending;
        l.pending = .empty;
        l.mu.unlock(l.io);
        defer {
            for (ops.items) |op| l.gpa.free(op.name);
            ops.deinit(l.gpa);
        }
        for (ops.items) |op| try l.command(c, if (op.listen) "LISTEN " else "UNLISTEN ", op.name);
    }

    fn command(l: *Listener, c: *Conn, verb: []const u8, channel: []const u8) !void {
        // any length: PostgreSQL itself cuts a channel name to 63 bytes (with a NOTICE),
        // and NOTIFY cuts it the same way
        var aw: std.Io.Writer.Allocating = .init(l.gpa);
        defer aw.deinit();
        try commandSql(c, &aw.writer, verb, channel);
        _ = try c.exec(aw.written(), .{});
    }

    /// Listens until `stop`: connect, LISTEN, deliver, and again after a
    /// failure. Returns within about `Options.poll` of `stop`, or at once
    /// when `io` cancels it.
    pub fn run(l: *Listener) void {
        // the pause before the last attempt; null: no failure in a row yet
        var delay: ?Duration = null;
        while (!l.stopping.load(.acquire)) {
            var msg_buf: [256]u8 = undefined;
            var msg: []const u8 = "";
            const before = l.sessions.load(.acquire);
            l.session(&msg_buf, &msg) catch |e| {
                if (e == error.Canceled) return;
                // ignored, but a cancellation is delivered once: swallowed, `cancel` would wait for ever
                l.handler.call(l.handler.ctx, .{ .disconnected = .{ .err = e, .message = msg } }) catch |he| {
                    if (he == error.Canceled) return;
                };
            };
            if (l.stopping.load(.acquire)) return;
            // the first failure in a row (or the first after a session that connected) pauses `reconnect_min`
            const pause_for: Duration = if (delay == null or l.sessions.load(.acquire) != before)
                l.opts.reconnect_min
            else
                nextDelay(delay.?, l.opts.reconnect_max);
            delay = pause_for;
            l.pause(pause_for) catch return;
        }
    }

    /// Asks `run` to return; safe from any task.
    pub fn stop(l: *Listener) void {
        l.stopping.store(true, .release);
    }

    /// A session is up and listening.
    pub fn connected(l: *const Listener) bool {
        return l.up.load(.acquire);
    }

    /// Notifications lost on live sessions because the connection's queue was
    /// full (`Config.max_pending_notifications`): when it grows, what the
    /// handler saw is incomplete and it should catch up as after `.connected`.
    /// Grows while the session is up: a loss is counted before the next event
    /// is handed over, and at the latest when the wait it happened in ends
    /// (`Options.poll`). Safe from any task.
    pub fn notificationsDropped(l: *const Listener) usize {
        return l.dropped.load(.acquire);
    }

    /// Grows whenever the notifications seen may be incomplete: with every
    /// session that connected (nobody listened before it) and with every
    /// notification lost on a live one. A consumer that keeps a copy of the
    /// data remembers the value from before it read the data, and reads again
    /// when this differs. 0 before the first session. Safe from any task.
    pub fn epoch(l: *const Listener) usize {
        return l.sessions.load(.acquire) +% l.dropped.load(.acquire);
    }

    /// Adds what `c` dropped since `seen` to the counter.
    fn countDropped(l: *Listener, c: *const Conn, seen: *u64) void {
        const now = c.notifications_dropped;
        if (now == seen.*) return;
        _ = l.dropped.fetchAdd(@truncate(now - seen.*), .acq_rel);
        seen.* = now;
    }

    fn pause(l: *Listener, d: Duration) std.Io.Cancelable!void {
        const deadline = std.Io.Clock.Timestamp.fromNow(l.io, .{ .raw = bounded(d), .clock = .awake });
        while (!l.stopping.load(.acquire)) {
            const left = deadline.durationFromNow(l.io).raw;
            if (left.nanoseconds <= 0) return;
            try l.io.sleep(if (left.nanoseconds < l.opts.poll.nanoseconds) left else l.opts.poll, .awake);
        }
    }

    fn session(l: *Listener, msg_buf: []u8, msg: *[]const u8) !void {
        var diag: pg.conn.Diagnostic = .{};
        const attempt = l.attempts;
        l.attempts +%= 1;
        var fresh: pg.Config = undefined;
        const cfg: *const pg.Config = if (l.opts.config_for_attempt) |src| blk: {
            fresh = try src.call(src.ctx, attempt);
            break :blk &fresh;
        } else l.cfg;
        const c = pg.conn.connect(l.gpa, l.io, cfg, &diag) catch |e| {
            msg.* = copy(msg_buf, diag.message());
            return e;
        };
        defer c.close();
        errdefer if (c.serverError()) |se| {
            msg.* = copy(msg_buf, se.messageText());
        };
        // the set as it is now; changes made before this point are in it, so the queue starts empty
        var snap: std.ArrayList([]u8) = .empty;
        defer {
            for (snap.items) |n| l.gpa.free(n);
            snap.deinit(l.gpa);
        }
        var use_snap = false;
        {
            l.mu.lockUncancelable(l.io);
            defer l.mu.unlock(l.io);
            if (l.seeded) {
                use_snap = true;
                try snap.ensureTotalCapacity(l.gpa, l.chans.items.len);
                for (l.chans.items) |n| snap.appendAssumeCapacity(try l.gpa.dupe(u8, n));
                l.dropPending();
            }
        }
        if (use_snap) {
            for (snap.items) |ch| try l.command(c, "LISTEN ", ch);
        } else {
            for (l.opts.channels) |ch| try l.command(c, "LISTEN ", ch);
        }
        // what the LISTEN replies dropped is not counted: `.connected` is the catch-up for it
        var dropped_seen = c.notifications_dropped;
        defer l.countDropped(c, &dropped_seen);
        l.up.store(true, .release);
        defer l.up.store(false, .release);
        _ = l.sessions.fetchAdd(1, .acq_rel);
        try l.deliver(.{ .connected = c });

        var last_idle = std.Io.Clock.awake.now(l.io);
        while (!l.stopping.load(.acquire)) {
            try l.applyPending(c);
            // a handler's own command may have dropped some
            l.countDropped(c, &dropped_seen);
            var wait = bounded(l.opts.poll);
            if (l.opts.idle_interval) |every| {
                var since = last_idle.durationTo(std.Io.Clock.awake.now(l.io));
                if (since.nanoseconds >= every.nanoseconds) {
                    try l.deliver(.{ .idle = c });
                    last_idle = std.Io.Clock.awake.now(l.io);
                    since = last_idle.durationTo(std.Io.Clock.awake.now(l.io));
                }
                // the wait ends when the next tick is due (after a tick too), but lasts at least a
                // millisecond, so that an interval of zero still reads the connection
                const left = every.nanoseconds -| since.nanoseconds;
                if (left < wait.nanoseconds) wait = .{ .nanoseconds = @max(left, std.time.ns_per_ms) };
            }
            var n = (try c.waitNotification(wait)) orelse continue;
            defer n.deinit(c.gpa);
            l.countDropped(c, &dropped_seen);
            try l.deliver(.{ .notification = &n });
        }
    }

    /// One handler call for `.connected`, `.notification` or `.idle`, with the error policy applied.
    fn deliver(l: *Listener, ev: Event) !void {
        l.handler.call(l.handler.ctx, ev) catch |e| {
            if (e == error.Canceled or l.opts.on_handler_error == .reconnect) return e;
            const during: Kind = switch (ev) {
                .connected => .connected,
                .notification => .notification,
                .idle => .idle,
                else => unreachable,
            };
            l.handler.call(l.handler.ctx, .{ .handler_error = .{ .err = e, .during = during } }) catch |he| {
                if (he == error.Canceled) return he;
            };
        };
    }
};

/// `LISTEN "<channel>"` or `UNLISTEN "<channel>"` (`verb` with its trailing space), the name quoted as an identifier by the
/// connection's rules (PQescapeIdentifier).
fn commandSql(c: *const Conn, w: *std.Io.Writer, verb: []const u8, channel: []const u8) !void {
    try w.writeAll(verb);
    try c.escapeIdentifier(w, channel);
}

/// The pause after one more failure in a row: double, at most `max`.
pub fn nextDelay(d: Duration, max: Duration) Duration {
    if (d.nanoseconds >= @divTrunc(max.nanoseconds, 2)) return max;
    return .{ .nanoseconds = @max(d.nanoseconds *| 2, 1) };
}

/// A configured duration as clock arithmetic can take it: not negative, and
/// short enough (292 years) to add to any timestamp.
fn bounded(d: Duration) Duration {
    return .{ .nanoseconds = std.math.clamp(d.nanoseconds, 0, std.math.maxInt(i64)) };
}

/// `s` cut to `buf`, never inside a UTF-8 sequence.
fn copy(buf: []u8, s: []const u8) []const u8 {
    var n = @min(buf.len, s.len);
    if (n < s.len) while (n > 0 and s[n] & 0xC0 == 0x80) : (n -= 1) {};
    @memcpy(buf[0..n], s[0..n]);
    return buf[0..n];
}

// ── tests ─────────────────────────────────────────────────────────────────────
//
// The listening itself runs against a real server in `tools/interop.zig`
// (the pinned PostgreSQL: NOTIFY from another session, the listener's
// backend terminated and the session coming back, a channel name that
// needs quoting, idle ticks, stop). These tests cover the parts that need
// no server.

const testing = std.testing;

test "copy: a failure message is cut on a UTF-8 boundary, never inside a sequence" {
    var buf: [4]u8 = undefined;
    try testing.expectEqualStrings("abcd", copy(&buf, "abcdef"));
    try testing.expectEqualStrings("abc", copy(&buf, "abc"));
    // a sequence that ends exactly at the cut stays whole
    try testing.expectEqualStrings("ab\u{10D}", copy(&buf, "ab\u{10D}d"));
    try testing.expectEqualStrings("a\u{20AC}", copy(&buf, "a\u{20AC}x"));
    try testing.expectEqualStrings("\u{1F600}", copy(&buf, "\u{1F600}x"));
    // a sequence the cut would split is left out whole
    try testing.expectEqualStrings("abc", copy(&buf, "abc\u{10D}"));
    try testing.expectEqualStrings("ab", copy(&buf, "ab\u{20AC}"));
    try testing.expectEqualStrings("a", copy(&buf, "a\u{1F600}"));
    try testing.expectEqualStrings("", copy(buf[0..0], "x"));
}

test "copy: input that is not UTF-8 (continuation bytes only) is cut without crashing, as a prefix" {
    // RFC 3629 forbids a continuation byte (10xxxxxx) at the start of a sequence: there is no
    // boundary to back off to, and the cut must still return (a prefix of at most `buf.len`).
    var buf: [4]u8 = undefined;
    const garbage = "\x80\x80\x80\x80\x80\x80";
    const got = copy(&buf, garbage);
    try testing.expect(got.len <= buf.len);
    try testing.expect(std.mem.startsWith(u8, garbage, got));
}

test {
    _ = @import("session_test.zig");
}

test "the pause doubles up to its maximum, and never stays at zero" {
    const max: Duration = .fromSeconds(30);
    var d: Duration = .fromMilliseconds(500);
    const want = [_]i96{ 1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000 };
    for (want) |ms| {
        d = nextDelay(d, max);
        try testing.expectEqual(ms, d.toMilliseconds());
    }
    try testing.expectEqual(@as(i96, 1), nextDelay(.{ .nanoseconds = 0 }, max).nanoseconds);
    try testing.expectEqual(max, nextDelay(.fromSeconds(1000), max));
    // below half the maximum the pause just doubles
    try testing.expectEqual(@as(i96, 20_000), nextDelay(.fromSeconds(10), max).toMilliseconds());
    try testing.expectEqual(@as(i96, 24_000), nextDelay(.fromSeconds(12), max).toMilliseconds());
}

const Recorder = struct {
    events: std.ArrayList(std.meta.Tag(Event)) = .empty,
    last_err: ?anyerror = null,
    listener: ?*Listener = null,

    fn call(ctx: ?*anyopaque, ev: Event) anyerror!void {
        const r: *Recorder = @ptrCast(@alignCast(ctx.?));
        try r.events.append(testing.allocator, ev);
        if (ev == .disconnected) {
            r.last_err = ev.disconnected.err;
            if (r.events.items.len >= 3) r.listener.?.stop();
        }
    }
};

test "a server that cannot be reached: disconnected events, a growing pause, stop ends run" {
    const io = testing.io;
    // A dialer that always fails: no socket, no server.
    const Dial = struct {
        fn dial(_: ?*anyopaque, _: std.Io, _: pg.conn.DialTarget, _: []u8, _: []u8) pg.conn.DialError!pg.conn.Transport {
            return error.ConnectFailed;
        }
    };
    const cfg: pg.Config = .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "u", .tls = .{ .mode = .disable }, .dial = .{ .dial = Dial.dial } };
    var rec: Recorder = .{};
    defer rec.events.deinit(testing.allocator);
    var l: Listener = .init(testing.allocator, io, &cfg, .{
        .channels = &.{"c"},
        .reconnect_min = .fromMilliseconds(1),
        .reconnect_max = .fromMilliseconds(4),
        .poll = .fromMilliseconds(1),
    }, .{ .ctx = &rec, .call = Recorder.call });
    rec.listener = &l;
    l.run();
    try testing.expectEqual(@as(usize, 3), rec.events.items.len);
    for (rec.events.items) |e| try testing.expectEqual(std.meta.Tag(Event).disconnected, e);
    try testing.expect(rec.last_err != null);
    try testing.expect(!l.connected());
    try testing.expectEqual(@as(usize, 0), l.sessions.load(.acquire));
}

test "no-panic 2026-12-22: a cancellation that reaches the handler of an ignored event ends the session" {
    const io = testing.io;
    const Cancels = struct {
        calls: usize = 0,
        listener: *Listener = undefined,
        fn call(ctx: ?*anyopaque, ev: Event) anyerror!void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.calls += 1;
            if (s.calls >= 3) s.listener.stop(); // so that a swallowed cancellation fails, not hangs
            return if (ev == .idle) error.Boom else error.Canceled;
        }
    };
    const Dial = struct {
        fn dial(_: ?*anyopaque, _: std.Io, _: pg.conn.DialTarget, _: []u8, _: []u8) pg.conn.DialError!pg.conn.Transport {
            return error.ConnectFailed;
        }
    };
    const cfg: pg.Config = .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "u", .tls = .{ .mode = .disable }, .dial = .{ .dial = Dial.dial } };
    var seen: Cancels = .{};
    var l: Listener = .init(testing.allocator, io, &cfg, .{
        .channels = &.{"c"},
        .reconnect_min = .fromMilliseconds(1),
        .poll = .fromMilliseconds(1),
        .on_handler_error = .@"continue",
    }, .{ .ctx = &seen, .call = Cancels.call });
    seen.listener = &l;
    // from `.disconnected`
    l.run();
    try testing.expectEqual(@as(usize, 1), seen.calls);
    // from `.handler_error` (the `.idle` it reports on carries a connection nobody reads here)
    seen.calls = 0;
    try testing.expectError(error.Canceled, l.deliver(.{ .idle = undefined }));
    try testing.expectEqual(@as(usize, 2), seen.calls);
}

test "stop before run: run returns at once" {
    const cfg: pg.Config = .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "u" };
    var rec: Recorder = .{};
    defer rec.events.deinit(testing.allocator);
    var l: Listener = .init(testing.allocator, testing.io, &cfg, .{ .channels = &.{} }, .{ .ctx = &rec, .call = Recorder.call });
    l.stop();
    l.run();
    try testing.expectEqual(@as(usize, 0), rec.events.items.len);
}

test "durations at the ends of their type do not overflow the delay arithmetic" {
    const low: Duration = .{ .nanoseconds = std.math.minInt(i96) };
    const high: Duration = .{ .nanoseconds = std.math.maxInt(i96) };
    try testing.expectEqual(@as(i96, 1), nextDelay(low, .fromSeconds(30)).nanoseconds);
    try testing.expectEqual(high, nextDelay(high, high));
    try testing.expectEqual(@as(i96, 0), bounded(low).nanoseconds);
    try testing.expectEqual(@as(i96, std.math.maxInt(i64)), bounded(high).nanoseconds);

    var l: Listener = .{
        .gpa = testing.allocator,
        .io = testing.io,
        .cfg = undefined,
        .opts = .{ .channels = &.{} },
        .handler = undefined,
    };
    l.stop();
    try l.pause(high);
}
