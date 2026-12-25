// SPDX-License-Identifier: MIT

//! `Listener` over an in-memory transport (`pg.Config.dial`): the server's
//! side of every connection is a fixed byte string (what a PostgreSQL server
//! would send: login, the replies to LISTEN, NOTIFYs, then the stream's end),
//! what the client writes is kept. No socket and no live server; the live
//! oracle is `tools/interop.zig`. The expected events and texts come from
//! the SPEC and from PostgreSQL's protocol and `PQescapeIdentifier` rules
//! (an identifier is quoted with double quotes), not from what the module
//! prints.

const std = @import("std");
const pg = @import("pg");
const root = @import("root.zig");

const Listener = root.Listener;
const Event = root.Event;
const Tag = std.meta.Tag(Event);
const testing = std.testing;
const Writer = std.Io.Writer;

inline fn msg(comptime tag: u8, comptime payload: []const u8) []const u8 {
    comptime {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        return &[_]u8{tag} ++ len ++ payload[0..payload.len].*;
    }
}

const trust_ok = msg('R', "\x00\x00\x00\x00") ++ msg('S', "client_encoding\x00UTF8\x00") ++
    msg('K', "\x00\x00\x30\x39\x01\x02\x03\x04") ++ msg('Z', "I");
const parsed_bound = msg('1', "") ++ msg('2', "");
/// The reply to `LISTEN <channel>` (an extended-protocol command without rows).
const listen_ok = parsed_bound ++ msg('n', "") ++ msg('C', "LISTEN\x00") ++ msg('Z', "I");

inline fn note(comptime channel: []const u8, comptime payload: []const u8) []const u8 {
    return msg('A', "\x00\x00\x30\x39" ++ channel ++ "\x00" ++ payload ++ "\x00");
}

const Pipe = struct {
    gpa: std.mem.Allocator,
    /// What the server sends on the n-th connection that gets through (the
    /// last one repeats).
    scripts: []const []const u8,
    /// Dial n fails (`ConnectFailed`) when `fail[n]`; beyond the slice none.
    fail: []const bool = &.{},
    /// The first dial is cancelled.
    cancel_first: bool = false,
    readers: [16]std.Io.Reader = undefined,
    client: Writer = undefined,
    written: std.ArrayList(u8) = .empty,
    dials: usize = 0,
    through: usize = 0,
    closed: usize = 0,
    /// After its bytes the server says nothing: a read blocks until the
    /// waiting task cancels it (a quiet socket).
    block: ?std.Io = null,
    blocker: Blocking = undefined,

    const vtable: pg.conn.Transport.VTable = .{ .close = close, .readCanceled = readCanceled };

    const Blocking = struct {
        data: []const u8,
        pos: usize = 0,
        io: std.Io,
        canceled: bool = false,
        r: std.Io.Reader,

        fn stream(r: *std.Io.Reader, w: *Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const t: *Blocking = @fieldParentPtr("r", r);
            t.canceled = false;
            if (t.pos < t.data.len) {
                const n = try w.write(limit.sliceConst(t.data[t.pos..]));
                t.pos += n;
                return n;
            }
            t.io.sleep(.fromSeconds(3600), .awake) catch {
                t.canceled = true;
            };
            return error.ReadFailed;
        }
    };

    fn readCanceled(ctx: ?*anyopaque) bool {
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        return p.blocker.canceled;
    }

    fn deinit(p: *Pipe) void {
        p.written.deinit(p.gpa);
    }

    fn dial(ctx: ?*anyopaque, _: std.Io, _: pg.conn.DialTarget, read_buffer: []u8, write_buffer: []u8) pg.conn.DialError!pg.conn.Transport {
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        const n = p.dials;
        p.dials += 1;
        if (p.cancel_first and n == 0) return error.Canceled;
        if (n < p.fail.len and p.fail[n]) return error.ConnectFailed;
        const k = @min(p.through, p.scripts.len - 1);
        p.readers[p.through % p.readers.len] = .fixed(p.scripts[k]);
        var r = &p.readers[p.through % p.readers.len];
        p.through += 1;
        p.client = .{ .buffer = write_buffer, .vtable = &.{ .drain = drain } };
        if (p.block) |bio| {
            p.blocker = .{ .data = p.scripts[k], .io = bio, .r = .{ .vtable = &.{ .stream = Blocking.stream }, .buffer = read_buffer, .seek = 0, .end = 0 } };
            r = &p.blocker.r;
        }
        return .{ .reader = r, .writer = &p.client, .ctx = p, .vtable = &vtable };
    }

    fn close(ctx: ?*anyopaque, _: std.Io) void {
        const p: *Pipe = @ptrCast(@alignCast(ctx.?));
        p.closed += 1;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const p: *Pipe = @fieldParentPtr("client", w);
        p.written.appendSlice(p.gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            p.written.appendSlice(p.gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| p.written.appendSlice(p.gpa, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    fn sent(p: *const Pipe, needle: []const u8) bool {
        return std.mem.find(u8, p.written.items, needle) != null;
    }

    fn count(p: *const Pipe, needle: []const u8) usize {
        return std.mem.count(u8, p.written.items, needle);
    }
};

const Now = @TypeOf(std.Io.Clock.awake.now(@as(std.Io, undefined)));

const Rec = struct {
    const Item = struct {
        tag: Tag,
        text: [320]u8 = undefined,
        len: usize = 0,
        up: bool = false,
        err: ?anyerror = null,
        /// `notificationsDropped` and `epoch` as the handler sees them.
        dropped: usize = 0,
        epoch: usize = 0,
        at: Now,
    };
    items: [32]Item = undefined,
    n: usize = 0,
    l: *Listener = undefined,
    io: std.Io,
    /// `stop` once this many `.disconnected` were seen.
    stop_at: usize = 99,
    disconnects: usize = 0,
    /// The handler returns `error.Boom` for this event.
    fail_on: ?Tag = null,
    /// ... at most this many times.
    fail_n: usize = 99,
    fail_with: anyerror = error.Boom,
    /// The handler fails on this event too.
    also_fail_on: ?Tag = null,
    failed: usize = 0,
    stop_after_idles: usize = 99,
    idles: usize = 0,
    /// The handler takes this long on a notification.
    note_ms: i64 = 0,
    /// `stop` when this event is seen.
    stop_on: ?Tag = null,
    /// Run this command on the connection of every `.connected` event (a handler may use it).
    connected_exec: ?[]const u8 = null,
    /// On every `.connected` event the handler calls `listen` / `unlisten` with these.
    add_on_connected: ?[]const u8 = null,
    del_on_connected: ?[]const u8 = null,

    fn call(ctx: ?*anyopaque, ev: Event) anyerror!void {
        const r: *Rec = @ptrCast(@alignCast(ctx.?));
        var it: Item = .{ .tag = ev, .up = r.l.connected(), .dropped = r.l.notificationsDropped(), .epoch = r.l.epoch(), .at = std.Io.Clock.awake.now(r.io) };
        switch (ev) {
            .notification => |nf| it.len = (std.mem.print(&it.text, "{s}|{s}", .{ nf.channel, nf.payload }) catch unreachable).len,
            .handler_error => |h| {
                it.err = h.err;
                it.len = (std.mem.print(&it.text, "{t}", .{h.during}) catch unreachable).len;
            },
            .disconnected => |f| {
                it.err = f.err;
                @memcpy(it.text[0..f.message.len], f.message);
                it.len = f.message.len;
            },
            else => {},
        }
        r.items[r.n] = it;
        r.n += 1;
        if (ev == .connected) {
            if (r.connected_exec) |sql| _ = try ev.connected.exec(sql, .{});
        }
        if (ev == .connected) {
            if (r.add_on_connected) |n| try r.l.listen(n);
            if (r.del_on_connected) |n| try r.l.unlisten(n);
        }
        if (ev == .disconnected) {
            r.disconnects += 1;
            if (r.disconnects >= r.stop_at) r.l.stop();
        }
        if (ev == .idle) {
            r.idles += 1;
            if (r.idles >= r.stop_after_idles) r.l.stop();
        }
        if (ev == .notification and r.note_ms > 0) r.io.sleep(.fromMilliseconds(r.note_ms), .awake) catch {};
        if (r.stop_on) |t| if (t == ev) r.l.stop();
        if (r.fail_on) |t| if ((t == ev or (if (r.also_fail_on) |a| a == ev else false)) and r.failed < r.fail_n) {
            r.failed += 1;
            return r.fail_with;
        };
    }

    fn text(r: *const Rec, i: usize) []const u8 {
        return r.items[i].text[0..r.items[i].len];
    }

    fn tags(r: *const Rec, want: []const Tag) !void {
        try testing.expectEqual(want.len, r.n);
        for (want, 0..) |t, i| try testing.expectEqual(t, r.items[i].tag);
    }

    /// `tags` for an idle interval of zero: after an `.idle` (and the `.handler_error` it caused) more
    /// of them may come. Each turn waits a millisecond for input, and on a loaded machine that can be
    /// over before the bytes are read: one more turn, one more tick.
    fn tagsIdleAgain(r: *const Rec, want: []const Tag) !void {
        var i: usize = 0;
        for (want, 0..) |t, w| {
            try testing.expect(i < r.n);
            try testing.expectEqual(t, r.items[i].tag);
            i += 1;
            const idle = t == .idle or (t == .handler_error and w > 0 and want[w - 1] == .idle);
            if (idle and w + 1 < want.len and want[w + 1] != .handler_error) {
                while (i < r.n and r.items[i].tag == .idle) i += 1;
            }
        }
        try testing.expectEqual(r.n, i);
    }

    /// Nanoseconds from event `a` to event `b`.
    fn gap(r: *const Rec, a: usize, b: usize) i96 {
        return r.items[a].at.durationTo(r.items[b].at).nanoseconds;
    }
};

fn cfgFor(p: *Pipe) pg.Config {
    return .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "u", .tls = .{ .mode = .disable }, .dial = .{ .ctx = p, .dial = Pipe.dial } };
}

fn opts(channels: []const []const u8) root.Options {
    return .{ .channels = channels, .reconnect_min = .fromMilliseconds(1), .reconnect_max = .fromMilliseconds(4), .poll = .fromMilliseconds(1) };
}

test "a session LISTENs on every channel, quoted, then delivers in order; the next session does the same" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{
        trust_ok ++ listen_ok ++ listen_ok ++ note("orders", "p1") ++ note("Mixed Case", "p2"),
        trust_ok ++ listen_ok ++ listen_ok,
    } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 2 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{ "orders", "Mixed Case" }), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .connected, .notification, .notification, .disconnected, .connected, .disconnected });
    try testing.expectEqualStrings("orders|p1", rec.text(1));
    try testing.expectEqualStrings("Mixed Case|p2", rec.text(2));
    // connected: the session is up (`connected()`), disconnected: it is not
    try testing.expect(rec.items[0].up);
    try testing.expect(rec.items[1].up);
    try testing.expect(!rec.items[3].up);
    try testing.expect(rec.items[4].up);
    try testing.expect(!rec.items[5].up);
    try testing.expectEqual(error.ConnectionLost, rec.items[3].err.?);
    try testing.expectEqual(@as(usize, 2), l.sessions.load(.acquire));
    try testing.expect(!l.connected());
    try testing.expectEqual(@as(usize, 2), p.closed);
    // PQescapeIdentifier: double quotes, once per session and channel
    try testing.expectEqual(@as(usize, 2), p.count("LISTEN \"orders\""));
    try testing.expectEqual(@as(usize, 2), p.count("LISTEN \"Mixed Case\""));
}

test "no channel, no LISTEN: the session is up at once" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .connected, .disconnected });
    try testing.expect(!p.sent("LISTEN"));
}

test "a server error on LISTEN ends the session with the server's words" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{
        trust_ok ++ msg('E', "SERROR\x00VERROR\x00C42501\x00Mpermission denied for channel\x00\x00") ++ msg('Z', "I"),
    } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{.disconnected});
    try testing.expectEqual(error.ServerError, rec.items[0].err.?);
    try testing.expectEqualStrings("permission denied for channel", rec.text(0));
    try testing.expectEqual(@as(usize, 0), l.sessions.load(.acquire));
    try testing.expectEqual(@as(usize, 1), p.closed);
}

test "the server's words are cut at 256 bytes" {
    const long: [300]u8 = @splat('x');
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{
        trust_ok ++ msg('E', "SERROR\x00VERROR\x00C42501\x00M" ++ long ++ "\x00\x00") ++ msg('Z', "I"),
    } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try testing.expectEqual(@as(usize, 256), rec.items[0].len);
    try testing.expectEqualSlices(u8, long[0..256], rec.text(0));
}

test "a login the server refuses: disconnected with its words, never connected" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{
        msg('E', "SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed for user \"u\"\x00\x00"),
    } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{.disconnected});
    try testing.expect(std.mem.find(u8, rec.text(0), "password authentication failed") != null);
    try testing.expectEqual(@as(usize, 0), l.sessions.load(.acquire));
    try testing.expect(!l.connected());
}

test "an error from the handler ends the session as a connection failure does" {
    inline for (.{ Tag.connected, Tag.notification }) |t| {
        var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")} };
        defer p.deinit();
        const cfg = cfgFor(&p);
        var rec: Rec = .{ .io = testing.io, .stop_at = 1, .fail_on = t };
        var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
        rec.l = &l;
        l.run();
        if (t == .connected) {
            try rec.tags(&.{ .connected, .disconnected });
            try testing.expectEqual(error.Boom, rec.items[1].err.?);
        } else {
            try rec.tags(&.{ .connected, .notification, .disconnected });
            try testing.expectEqual(error.Boom, rec.items[2].err.?);
        }
        try testing.expect(!rec.items[rec.n - 1].up);
        try testing.expectEqual(@as(usize, 1), l.sessions.load(.acquire));
    }
}

test "an error from the handler on .disconnected is ignored: the listener goes on" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok}, .fail = &.{ true, true, true, true } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 3, .fail_on = .disconnected };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .disconnected, .disconnected, .disconnected });
    try testing.expectEqual(@as(usize, 3), p.dials);
}

test "a cancelled connect ends run without a disconnected event" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok}, .cancel_first = true };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try testing.expectEqual(@as(usize, 0), rec.n);
    try testing.expectEqual(@as(usize, 1), p.dials);
}

test "idle events come with the connection while up, every interval; none without an interval" {
    // an interval of zero is due at every turn of the loop: before each wait
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var o = opts(&.{"c"});
    o.idle_interval = .{ .nanoseconds = 0 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tagsIdleAgain(&.{ .connected, .idle, .notification, .idle, .disconnected });
    for (rec.items[0..rec.n]) |it| try testing.expect(it.up or it.tag != .idle);

    var p2: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")} };
    defer p2.deinit();
    const cfg2 = cfgFor(&p2);
    var rec2: Rec = .{ .io = testing.io, .stop_at = 1 };
    var o2 = opts(&.{"c"});
    o2.idle_interval = .fromSeconds(3600);
    var l2: Listener = .init(testing.allocator, testing.io, &cfg2, o2, .{ .ctx = &rec2, .call = Rec.call });
    rec2.l = &l2;
    l2.run();
    try rec2.tags(&.{ .connected, .notification, .disconnected });
}

test "a channel name of any length is LISTENed whole (the server cuts it to 63 bytes, as NOTIFY does)" {
    const long: [400]u8 = @splat('c');
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{&long}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .connected, .disconnected }); // the script's stream ends after LISTEN
    try testing.expectEqual(@as(usize, 1), l.sessions.load(.acquire));
    try testing.expect(p.sent("LISTEN \"" ++ long ++ "\""));
}

const StopAfter = struct {
    fn run(l: *Listener, io: std.Io, ms: i64) void {
        io.sleep(.fromMilliseconds(ms), .awake) catch {};
        l.stop();
    }
};

test "stop ends a long pause within about one poll, not at its end" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok}, .fail = &.{ true, true, true, true } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io };
    var o = opts(&.{"c"});
    o.reconnect_min = .fromSeconds(60);
    o.reconnect_max = .fromSeconds(120);
    o.poll = .fromMilliseconds(5);
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    const t0 = std.Io.Clock.awake.now(testing.io);
    const th = try std.Thread.spawn(.{}, StopAfter.run, .{ &l, testing.io, 40 });
    l.run();
    th.join();
    // one failed connect, one pause cut short by stop
    try rec.tags(&.{.disconnected});
    try testing.expect(t0.durationTo(std.Io.Clock.awake.now(testing.io)).toSeconds() < 10);
}

test "the pause between failed connects grows as the SPEC says; a session that connected resets it" {
    const ms = std.time.ns_per_ms;
    // three failures in a row, a session that connects and then ends, one more failure
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok}, .fail = &.{ true, true, true, true, false, true } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 6 };
    var o = opts(&.{"c"});
    o.reconnect_min = .fromMilliseconds(20);
    o.reconnect_max = .fromSeconds(5);
    o.poll = .fromMilliseconds(5);
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .disconnected, .disconnected, .disconnected, .disconnected, .connected, .disconnected, .disconnected });
    // the n-th pause in a row is at least min * 2^(n-1)
    try testing.expect(rec.gap(0, 1) >= 20 * ms);
    try testing.expect(rec.gap(1, 2) >= 40 * ms);
    try testing.expect(rec.gap(2, 3) >= 80 * ms);
    // the session that connected resets the pause to min: far below what
    // the four failures had grown it to (160 ms, then 320 ms)
    try testing.expect(rec.gap(5, 6) >= 20 * ms);
    try testing.expect(rec.gap(5, 6) < 250 * ms);
}

test "the first pause after a failure is reconnect_min, not twice it" {
    const ms = std.time.ns_per_ms;
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok}, .fail = &.{ true, true } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 2 };
    var o = opts(&.{"c"});
    o.reconnect_min = .fromMilliseconds(300);
    o.reconnect_max = .fromSeconds(5);
    // the pause sleeps in steps of at most `poll`: 290 ms, then the 10 ms left
    o.poll = .fromMilliseconds(290);
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .disconnected, .disconnected });
    // 300 ms; the defect paused 600 ms: the bound sits halfway, so load cannot cross it
    try testing.expect(rec.gap(0, 1) >= 300 * ms);
    try testing.expect(rec.gap(0, 1) < 450 * ms);
}

test "the pause is capped at reconnect_max" {
    const ms = std.time.ns_per_ms;
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok}, .fail = &.{ true, true, true, true, true } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 5 };
    var o = opts(&.{"c"});
    o.reconnect_min = .fromMilliseconds(10);
    o.reconnect_max = .fromMilliseconds(30);
    o.poll = .fromMilliseconds(5);
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    // pauses 10, 20, 30, 30 ms
    try testing.expect(rec.gap(0, 1) >= 10 * ms);
    try testing.expect(rec.gap(1, 2) >= 20 * ms);
    try testing.expect(rec.gap(2, 3) >= 30 * ms);
    try testing.expect(rec.gap(3, 4) >= 30 * ms);
    try testing.expect(rec.gap(3, 4) < 200 * ms);
}

test "stop seen by the session between two events: it returns without a disconnected event" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_on = .notification };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    // the stream ends after the notification, but nobody looks: `stop` was asked for
    try rec.tags(&.{ .connected, .notification });
    try testing.expectEqual(@as(usize, 1), p.closed);
}

test "idle ticks keep their interval on a quiet connection, counted from the last one and shortened by a slow handler" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ms = std.time.ns_per_ms;
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")}, .block = io };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = io, .stop_after_idles = 2, .note_ms = 90 };
    var o = opts(&.{"c"});
    o.idle_interval = .fromMilliseconds(150);
    o.poll = .fromSeconds(1);
    var l: Listener = .init(testing.allocator, io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    // the notification is there at once; its handler takes 90 ms of the 150, so the wait
    // that follows is the 60 ms left, not the interval and not the poll
    try rec.tags(&.{ .connected, .notification, .idle, .idle });
    // upper bounds halfway to the defect's full `poll` (1 s), so load cannot cross them
    try testing.expect(rec.gap(0, 2) >= 150 * ms);
    try testing.expect(rec.gap(0, 2) < 500 * ms);
    // a quiet wait of `interval` from the last tick
    try testing.expect(rec.gap(2, 3) >= 150 * ms);
    try testing.expect(rec.gap(2, 3) < 500 * ms);
}

test "a wait that times out is not the end of the session" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")}, .block = io };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = io, .stop_after_idles = 1 };
    var o = opts(&.{"c"});
    o.idle_interval = .fromMilliseconds(60);
    o.poll = .fromMilliseconds(10);
    var l: Listener = .init(testing.allocator, io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    // several polls pass without a message before the idle tick; one session throughout
    try rec.tags(&.{ .connected, .notification, .idle });
    try testing.expectEqual(@as(usize, 1), p.dials);
    try testing.expectEqual(@as(usize, 1), l.sessions.load(.acquire));
}

test "notificationsDropped counts what a live session lost, summed over sessions, not what the LISTEN reply lost" {
    // PostgreSQL protocol: a NotificationResponse ('A') may arrive in any reply. `max_pending_notifications`
    // is 2: a notification arriving at a full queue drops the oldest one (pg's Config documentation).
    // session 1: three notes inside the LISTEN reply (queue 2, one dropped before the session is up: not
    // counted), then the handler's own command is answered with four more (four drops, all counted)
    const listen3 = parsed_bound ++ note("c", "1") ++ note("c", "2") ++ note("c", "3") ++ msg('n', "") ++ msg('C', "LISTEN\x00") ++ msg('Z', "I");
    const set4 = parsed_bound ++ note("c", "4") ++ note("c", "5") ++ note("c", "6") ++ note("c", "7") ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I");
    // session 2: an empty queue takes two, the third drops one
    const set3 = parsed_bound ++ note("c", "a") ++ note("c", "b") ++ note("c", "c") ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I");
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{
        trust_ok ++ listen3 ++ set4,
        trust_ok ++ listen_ok ++ set3,
    } };
    defer p.deinit();
    var cfg = cfgFor(&p);
    cfg.max_pending_notifications = 2;
    var rec: Rec = .{ .io = testing.io, .stop_at = 2, .connected_exec = "SET application_name = 'x'" };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"c"}), .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    try testing.expectEqual(@as(usize, 0), l.notificationsDropped());
    l.run();
    try testing.expectEqual(@as(usize, 2), l.sessions.load(.acquire));
    try testing.expectEqual(@as(usize, 4 + 1), l.notificationsDropped());
}

test "notificationsDropped and epoch grow while the session is up: the next event already sees the loss" {
    // The queue takes two; the handler's own command is answered with four notes: two are lost, two
    // delivered. One session throughout, and it never ends by itself (a quiet socket).
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const set4 = parsed_bound ++ note("c", "1") ++ note("c", "2") ++ note("c", "3") ++ note("c", "4") ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I");
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ set4}, .block = io };
    defer p.deinit();
    var cfg = cfgFor(&p);
    cfg.max_pending_notifications = 2;
    var rec: Rec = .{ .io = io, .stop_after_idles = 1, .connected_exec = "SET application_name = 'x'" };
    var o = opts(&.{"c"});
    o.idle_interval = .fromMilliseconds(60);
    o.poll = .fromMilliseconds(10);
    var l: Listener = .init(testing.allocator, io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    try testing.expectEqual(@as(usize, 0), l.epoch());
    l.run();
    try rec.tags(&.{ .connected, .notification, .notification, .idle });
    try testing.expectEqualStrings("c|3", rec.text(1));
    try testing.expectEqualStrings("c|4", rec.text(2));
    const want_dropped = [_]usize{ 0, 2, 2, 2 };
    for (want_dropped, rec.items[0..4]) |d, it| {
        try testing.expectEqual(d, it.dropped);
        try testing.expectEqual(1 + d, it.epoch); // one session
    }
    // counted once, not again when the session ends
    try testing.expectEqual(@as(usize, 2), l.notificationsDropped());
    try testing.expectEqual(@as(usize, 3), l.epoch());
}

test "a loss while the listener waits is seen by the notification that follows it" {
    // After LISTEN the server sends five notes by itself; the queue takes two.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const burst = note("c", "1") ++ note("c", "2") ++ note("c", "3") ++ note("c", "4") ++ note("c", "5");
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ burst}, .block = io };
    defer p.deinit();
    var cfg = cfgFor(&p);
    cfg.max_pending_notifications = 2;
    var rec: Rec = .{ .io = io, .stop_after_idles = 1 };
    var o = opts(&.{"c"});
    o.idle_interval = .fromMilliseconds(60);
    o.poll = .fromMilliseconds(10);
    var l: Listener = .init(testing.allocator, io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    // what was delivered plus what was counted as lost is what the server sent, seen before the first one
    try testing.expectEqual(Tag.connected, rec.items[0].tag);
    try testing.expectEqual(Tag.notification, rec.items[1].tag);
    const lost = rec.items[1].dropped;
    try testing.expect(lost > 0);
    try testing.expectEqual(@as(usize, 5), (rec.n - 2) + lost);
    try testing.expectEqualStrings("c|5", rec.text(rec.n - 2));
    try testing.expectEqual(lost, l.notificationsDropped());
}

test "a loss in a handler's own command is counted before an idle tick that comes first, and when that handler fails" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const set4 = parsed_bound ++ note("c", "1") ++ note("c", "2") ++ note("c", "3") ++ note("c", "4") ++ msg('n', "") ++ msg('C', "SET\x00") ++ msg('Z', "I");
    for ([_]bool{ false, true }) |fails| {
        var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ set4}, .block = io };
        defer p.deinit();
        var cfg = cfgFor(&p);
        cfg.max_pending_notifications = 2;
        var rec: Rec = .{ .io = io, .stop_after_idles = 1, .stop_at = 1, .connected_exec = "SET application_name = 'x'" };
        if (fails) rec.fail_on = .connected;
        var o = opts(&.{"c"});
        o.idle_interval = .fromNanoseconds(0); // due at once, before the two notes that wait
        var l: Listener = .init(testing.allocator, io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
        rec.l = &l;
        l.run();
        // `stop` is looked at between waits: a note already queued still comes after the idle tick
        try rec.tags(if (fails) &.{ .connected, .disconnected } else &.{ .connected, .idle, .notification });
        try testing.expectEqual(@as(usize, 2), rec.items[1].dropped);
        try testing.expectEqual(@as(usize, 2), l.notificationsDropped());
    }
}

test "listen and unlisten while running: the live session runs them between waits, the next session starts from the changed set" {
    // session 1: LISTEN orders, LISTEN mixed, then (from the handler) LISTEN "late" and UNLISTEN "orders";
    // session 2 must LISTEN on mixed and late only. Every command is answered by one `listen_ok`-shaped reply.
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{
        trust_ok ++ listen_ok ++ listen_ok ++ listen_ok ++ listen_ok,
        trust_ok ++ listen_ok ++ listen_ok,
    } };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 2, .add_on_connected = "late", .del_on_connected = "orders" };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{ "orders", "Mixed Case" }), .{ .ctx = &rec, .call = Rec.call });
    defer l.deinit();
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .connected, .disconnected, .connected, .disconnected });
    // session 1: the two from the options, then the changes; session 2: the changed set (mixed, late)
    try testing.expectEqual(@as(usize, 1), p.count("UNLISTEN \"orders\""));
    try testing.expectEqual(@as(usize, 2), p.count("LISTEN \"orders\"")); // the session-1 LISTEN, and inside "UNLISTEN"
    try testing.expectEqual(@as(usize, 2), p.count("LISTEN \"Mixed Case\""));
    try testing.expectEqual(@as(usize, 2), p.count("LISTEN \"late\""));
    // order within session 1: the options' channels, then late, then the unlisten
    const w = p.written.items;
    const i_orders = std.mem.find(u8, w, "LISTEN \"orders\"").?;
    const i_late = std.mem.find(u8, w, "LISTEN \"late\"").?;
    const i_un = std.mem.find(u8, w, "UNLISTEN \"orders\"").?;
    try testing.expect(i_orders < i_late and i_late < i_un);
}

test "listen before run and a repeated listen: the set has each channel once, an unknown unlisten is nothing" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ listen_ok} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{"a"}), .{ .ctx = &rec, .call = Rec.call });
    defer l.deinit();
    rec.l = &l;
    try l.listen("a"); // already there
    try l.listen("b");
    try l.listen("b");
    try l.unlisten("nope");
    l.run();
    try rec.tags(&.{ .connected, .disconnected });
    try testing.expectEqual(@as(usize, 1), p.count("LISTEN \"a\""));
    try testing.expectEqual(@as(usize, 1), p.count("LISTEN \"b\""));
    try testing.expect(!p.sent("UNLISTEN"));
    // the session started from the set: nothing is left to run on it
    try testing.expectEqual(@as(usize, 0), l.pending.items.len);
}

test "unlisten before run removes an option channel; a channel name needing quotes is quoted" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1 };
    var l: Listener = .init(testing.allocator, testing.io, &cfg, opts(&.{ "a", "b" }), .{ .ctx = &rec, .call = Rec.call });
    defer l.deinit();
    rec.l = &l;
    try l.unlisten("a");
    try l.listen("we\"ird");
    l.run();
    try testing.expect(!p.sent("\"a\""));
    try testing.expect(p.sent("LISTEN \"b\""));
    try testing.expect(p.sent("LISTEN \"we\"\"ird\""));
}

test "on_handler_error = .continue: the session stays up, the error is an event, the next notification is delivered" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x") ++ note("c", "y")} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1, .fail_on = .notification, .fail_n = 1 };
    var o = opts(&.{"c"});
    o.on_handler_error = .@"continue";
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    // x fails, is reported once, y arrives on the same session; only the end of the script ends it
    try rec.tags(&.{ .connected, .notification, .handler_error, .notification, .disconnected });
    try testing.expectEqualStrings("c|x", rec.text(1));
    try testing.expectEqual(error.Boom, rec.items[2].err.?);
    try testing.expectEqualStrings("notification", rec.text(2));
    try testing.expectEqualStrings("c|y", rec.text(3));
    try testing.expect(rec.items[2].up and rec.items[3].up);
    try testing.expectEqual(error.ConnectionLost, rec.items[4].err.?);
    try testing.expectEqual(@as(usize, 1), l.sessions.load(.acquire));
}

test "on_handler_error = .continue: .connected and .idle failures are reported with their kind; an error from .handler_error is ignored" {
    inline for (.{ Tag.connected, Tag.idle }) |t| {
        var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")} };
        defer p.deinit();
        const cfg = cfgFor(&p);
        var rec: Rec = .{ .io = testing.io, .stop_at = 1, .fail_on = t, .fail_n = 1 };
        var o = opts(&.{"c"});
        o.on_handler_error = .@"continue";
        o.idle_interval = .{ .nanoseconds = 0 };
        var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
        rec.l = &l;
        l.run();
        if (t == .connected) {
            try rec.tagsIdleAgain(&.{ .connected, .handler_error, .idle, .notification, .idle, .disconnected });
            try testing.expectEqualStrings("connected", rec.text(1));
        } else {
            try rec.tagsIdleAgain(&.{ .connected, .idle, .handler_error, .notification, .idle, .disconnected });
            try testing.expectEqualStrings("idle", rec.text(2));
        }
        try testing.expectEqual(@as(usize, 1), l.sessions.load(.acquire));
    }
    // the handler that fails on .handler_error too: ignored, the session goes on
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x") ++ note("c", "y")} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1, .fail_on = .notification, .also_fail_on = .handler_error };
    var o = opts(&.{"c"});
    o.on_handler_error = .@"continue";
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .connected, .notification, .handler_error, .notification, .handler_error, .disconnected });
}

test "the default policy is .reconnect: an explicit .reconnect behaves as the default" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x")} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1, .fail_on = .notification };
    try testing.expectEqual(root.HandlerErrorPolicy.reconnect, (root.Options{ .channels = &.{} }).on_handler_error);
    var o = opts(&.{"c"});
    o.on_handler_error = .reconnect;
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .connected, .notification, .disconnected });
    try testing.expectEqual(error.Boom, rec.items[2].err.?);
}

const Attempts = struct {
    pipe: *Pipe,
    calls: usize = 0,
    seen: [8]usize = undefined,
    /// Attempt numbers that fail with `error.NoToken`.
    fail_at: usize = 99,
    const names = [_][]const u8{ "attempt-zero", "attempt-one", "attempt-two", "attempt-three" };

    fn call(ctx: ?*anyopaque, attempt: usize) anyerror!pg.Config {
        const a: *Attempts = @ptrCast(@alignCast(ctx.?));
        a.seen[a.calls] = attempt;
        a.calls += 1;
        if (attempt == a.fail_at) return error.NoToken;
        var c = cfgFor(a.pipe);
        c.application_name = names[attempt];
        return c;
    }
};

test "config_for_attempt: a fresh config at every attempt, the number counts failed attempts, an error is a failed attempt" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok}, .fail = &.{ false, true } };
    defer p.deinit();
    // `Listener.init`'s config is never used when a source is set: this one has no dialer and would fail differently
    const unused: pg.Config = .{ .hosts = &.{.{ .hostaddr = "127.0.0.1" }}, .user = "never", .tls = .{ .mode = .disable } };
    var at: Attempts = .{ .pipe = &p, .fail_at = 1 };
    var rec: Rec = .{ .io = testing.io, .stop_at = 4 };
    var o = opts(&.{"c"});
    o.config_for_attempt = .{ .ctx = &at, .call = Attempts.call };
    var l: Listener = .init(testing.allocator, testing.io, &unused, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    // attempt 0 connects (script ends: disconnected), attempt 1 is the source's error, attempt 2 dial fails, attempt 3 connects
    try rec.tags(&.{ .connected, .disconnected, .disconnected, .disconnected, .connected, .disconnected });
    try testing.expectEqual(error.NoToken, rec.items[2].err.?);
    try testing.expectEqual(@as(usize, 0), rec.items[2].len); // no server words
    try testing.expectEqual(error.ConnectionFailed, rec.items[3].err.?);
    try testing.expectEqualSlices(usize, &.{ 0, 1, 2, 3 }, at.seen[0..4]);
    // the startup message of attempt 0 and of attempt 3 carry their own application_name; attempt 1 and 2 reached no server
    try testing.expectEqual(@as(usize, 1), p.count("attempt-zero"));
    try testing.expectEqual(@as(usize, 0), p.count("attempt-one"));
    try testing.expectEqual(@as(usize, 1), p.count("attempt-three"));
    try testing.expectEqual(@as(usize, 2), l.sessions.load(.acquire));
    // the config given to `init` was not used
    try testing.expectEqual(@as(usize, 0), p.count("never"));
}

test "on_handler_error = .continue never swallows a cancellation: run ends, no handler_error event" {
    var p: Pipe = .{ .gpa = testing.allocator, .scripts = &.{trust_ok ++ listen_ok ++ note("c", "x") ++ note("c", "y")} };
    defer p.deinit();
    const cfg = cfgFor(&p);
    var rec: Rec = .{ .io = testing.io, .stop_at = 1, .fail_on = .notification, .fail_n = 1, .fail_with = error.Canceled };
    var o = opts(&.{"c"});
    o.on_handler_error = .@"continue";
    var l: Listener = .init(testing.allocator, testing.io, &cfg, o, .{ .ctx = &rec, .call = Rec.call });
    rec.l = &l;
    l.run();
    try rec.tags(&.{ .connected, .notification });
}
