// SPDX-License-Identifier: MIT

//! Fuzz harness of `ServerConnection`, run by testkit's driver under `HTTP3_FUZZ` as `http3-server`,
//! over both transports. A seed draws the bounds, up to eight requests with what their handlers do,
//! and the order of everything: the client, the network, the owner's turns, the steps of the handlers
//! (`Baton`: one runs at a time), cancels, refusals, long silences, a drain or a close.
//!
//! The owner sleeps as a real one would: it is driven only after input, a wake, its deadline, or when
//! it asked to be. What is checked:
//! - a request starts no handler twice, and none at all when it was rejected;
//! - what arrives on either side is a part of what was sent, and all of it when it says so;
//! - every request ends once, with what its handler left if nothing cut it short;
//! - the bounds hold and the sums are right at every step;
//! - a detached response is told open and gone once each;
//! - nothing is held after `deinit`.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const testkit = @import("testkit");
const server = @import("server.zig");
const code = @import("error_code.zig");
const bound = @import("session_bound_test.zig");
const harness = @import("server_harness.zig");
const Baton = @import("baton.zig").Baton;
const Rig = harness.Rig;
const StreamsTransport = harness.both[0];
const SocketModel = harness.both[1];
const StreamId = harness.StreamId;
const field = harness.field;
const second = harness.second;
const driver = testkit.fuzz.driver;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

const Label = enum {
    whole,
    echoed,
    with_trailers,
    waited_for_room,
    waited_for_body,
    owner_woken,
    answer_ends_connection,
    turned_away,
    cancelled,
    response_stopped,
    wait_cancelled,
    handler_failed,
    body_over_cap,
    unread_held_back,
    detached,
    pushed,
    push_too_much,
    long_silence,
    clock_ended_it,
    window_shut,
    drained,
    closed_under,
    no_memory,
    tunnel,
    tunnel_not_taken,
};
var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    driver.hit(@tagName(l));
}

/// 0 to `most`, from one whole word.
fn upTo(src: anytype, most: u32) u32 {
    return @intCast(src.value(u64) % (@as(u64, most) + 1));
}

fn chance(src: anytype, one_in: u32) bool {
    return upTo(src, one_in - 1) == 0;
}

const longest = 6000;

/// Octet `i` of the body of request `n`; the responses have another one.
fn octet(n: usize, response: bool, i: usize) u8 {
    return @truncate(i *% 7 +% (i >> 8) *% 13 +% n *% 31 +% @intFromBool(response));
}

/// One request, and what happens to it.
const Plan = struct {
    n: usize = 0,
    // drawn
    body: u32 = 0,
    streams: bool = false,
    reads: enum { nothing, all, some } = .nothing,
    piece: u32 = 1,
    echo: bool = false,
    answer: u32 = 0,
    flushes: bool = false,
    pauses: bool = false,
    fails_at: ?u32 = null,
    detaches: bool = false,
    trailers: bool = false,
    /// Its answer ends the connection.
    closes: bool = false,
    /// A WebSocket (RFC 9220): the client opens a tunnel, and the handler takes it or answers as to a GET.
    tunnel: enum { no, taken, answered } = .no,

    // the client
    id: ?StreamId = null,
    sent: u32 = 0,
    sent_all: bool = false,
    cancelled: bool = false,
    stopped: bool = false,

    // the handler
    starts: u32 = 0,
    got: u32 = 0,
    got_end: bool = false,
    wrote: u32 = 0,
    failed: bool = false,
    /// A wait of it was cut short by the test.
    waits_cut: bool = false,
    returned: bool = false,

    // the detached response
    open: u32 = 0,
    gone: u32 = 0,
    closed: bool = false,

    fn draw(src: anytype, n: usize) Plan {
        var p: Plan = .{ .n = n };
        if (!chance(src, 3)) p.body = switch (upTo(src, 2)) {
            0 => upTo(src, 20),
            else => upTo(src, longest),
        };
        p.streams = chance(src, 2);
        p.reads = switch (upTo(src, 4)) {
            0 => .nothing,
            1 => .some,
            else => .all,
        };
        p.piece = 1 + upTo(src, 1499);
        p.echo = chance(src, 3);
        p.answer = switch (upTo(src, 3)) {
            0 => 0,
            1 => upTo(src, 20),
            else => upTo(src, longest),
        };
        p.flushes = chance(src, 3);
        p.pauses = chance(src, 2);
        if (chance(src, 8)) p.fails_at = upTo(src, longest);
        p.detaches = chance(src, 5);
        p.trailers = chance(src, 4);
        p.closes = chance(src, 12);
        if (chance(src, 4)) {
            p.tunnel = if (chance(src, 4)) .answered else .taken;
            p.streams = true;
            p.detaches = false;
            p.trailers = false;
        }
        return p;
    }

    /// What the response is, if all of it comes.
    fn whole(p: *const Plan) u32 {
        return if (p.echo) p.got else p.answer;
    }
};

const World = struct {
    baton: *Baton,
    plans: []Plan,
    wrong: ?anyerror = null,
    streams: ?http.mux.Detached = null,
    /// A handler asked for the end of the connection.
    closes: bool = false,

    fn onDetached(ctx: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
        const w: *World = @ptrCast(@alignCast(ctx));
        w.streams = d;
        const p = w.byId(switch (e) {
            .open, .gone, .room => |id| id,
        }) orelse return w.fail(error.UnknownDetached);
        switch (e) {
            .open => p.open += 1,
            .gone => p.gone += 1,
            // Never behind the end.
            .room => if (p.gone != 0) w.fail(error.DetachedToldTwice),
        }
        if (p.open != 1 or p.gone > 1) w.fail(error.DetachedToldTwice);
    }

    fn byId(w: *World, id: u62) ?*Plan {
        for (w.plans) |*p| if (p.id) |own| if (@backingInt(own) == id) return p;
        return null;
    }

    fn fail(w: *World, err: anyerror) void {
        if (w.wrong == null) w.wrong = err;
    }

    fn streaming(ctx: ?*anyopaque, r: http.mux.RequestPreview) bool {
        const w: *World = @ptrCast(@alignCast(ctx));
        return w.plans[number(r.path())].streams;
    }

    fn number(path: []const u8) usize {
        return path[1] - '0';
    }
};

fn site(req: *Request, rw: *ResponseWriter) anyerror!void {
    const w: *World = @ptrCast(@alignCast(req.context.?));
    const p = &w.plans[World.number(req.path)];
    p.starts += 1;
    defer p.returned = true;
    errdefer p.failed = true;
    if (p.pauses) w.baton.pause();
    if (p.trailers) try rw.declareTrailers(&.{"x-end"});
    if (p.closes) {
        w.closes = true;
        try rw.setHeader("connection", "close");
    }
    if (p.tunnel == .taken) try rw.upgrade("websocket");
    const reader = if (req.upgraded(rw)) |up| up.reader else req.reader();
    const writer = if (req.upgraded(rw)) |up| up.writer else rw.writer();
    var buf: [1500]u8 = undefined;
    const enough: u32 = switch (p.reads) {
        .nothing => 0,
        .some => p.body / 2,
        .all => std.math.maxInt(u32),
    };
    while (p.got < enough) {
        const n = try reader.readSliceShort(buf[0..@min(p.piece, enough - p.got)]);
        for (buf[0..n], p.got..) |x, i| if (x != octet(p.n, false, i)) {
            w.fail(error.RequestMixed);
            return error.Mixed;
        };
        p.got += @intCast(n);
        if (n < @min(p.piece, enough - p.got + n)) {
            p.got_end = true;
            break;
        }
        if (p.pauses) w.baton.pause();
    }
    const size = p.whole();
    while (p.wrote < size) {
        if (p.fails_at) |at| if (p.wrote >= at) return error.Planned;
        const n = @min(p.piece, size - p.wrote);
        for (buf[0..n], p.wrote..) |*x, i| x.* = octet(p.n, true, i);
        try writer.writeAll(buf[0..n]);
        p.wrote += n;
        if (p.flushes) try if (p.tunnel == .taken) writer.flush() else rw.flush();
        if (p.pauses) w.baton.pause();
    }
    if (p.fails_at != null) return error.Planned;
    if (p.detaches) return rw.detach();
    if (p.trailers) try rw.setTrailer("x-end", "7");
}

fn Run(comptime T: type, comptime Src: type) type {
    return struct {
        const Self = @This();

        r: Rig(T),
        src: *Src,
        baton: Baton,
        w: World,
        plans: [8]Plan,
        failing: std.testing.FailingAllocator,
        /// The owner has a reason to run.
        awake: bool = true,
        done: bool = false,
        // What was done to the connection as a whole.
        crowded: bool = false,
        silent: bool = false,
        drained: bool = false,
        closed: bool = false,
        memory: bool = false,

        fn wake(ctx: ?*anyopaque) void {
            const s: *Self = @ptrCast(@alignCast(ctx));
            s.awake = true;
            mark(.owner_woken);
        }

        fn all(s: *Self) []Plan {
            return s.w.plans;
        }

        /// Nothing cut a request short that was not its own affair.
        fn calm(s: *const Self) bool {
            return !s.crowded and !s.silent and !s.drained and !s.closed and !s.memory and !s.w.closes;
        }

        fn owner(s: *Self, for_no_reason: bool) void {
            if (s.done) {
                s.awake = false;
                return;
            }
            if (s.r.conn.nextDeadline()) |at| if (s.r.h.now >= at) {
                s.awake = true;
            };
            if (s.r.conn.wanted()) s.awake = true;
            if (!s.awake and !for_no_reason) return;
            s.awake = false;
            switch (s.r.drive()) {
                .again => s.awake = true,
                .wait => {},
                .done => s.done = true,
            }
        }

        fn network(s: *Self) bool {
            const any = s.r.h.pair.step();
            if (any) s.awake = true;
            return any;
        }

        fn ask(s: *Self, p: *Plan) void {
            var path = [2]u8{ '/', '0' + @as(u8, @intCast(p.n)) };
            const tunnel = p.tunnel != .no;
            const all_fields = [_]harness.Field{
                field(":protocol", "websocket"),
                field(":method", if (tunnel) "CONNECT" else if (p.body == 0) "GET" else "POST"),
                field(":scheme", "https"),
                field(":authority", "a.example"),
                field(":path", &path),
                field("priority", ([_][]const u8{ "u=3", "u=0", "u=3, i", "u=6, i" })[p.n % 4]),
                field("te", "trailers"),
            };
            const fields = all_fields[if (tunnel) 0 else 1..];
            const ends = p.body == 0 and !tunnel;
            // A tunnel has to wait for the server's word that it takes one.
            const id = s.r.h.ses(.client).request(s.r.h.t(.client), fields, ends, s.r.h.now) catch return;
            _ = s.r.seen(id);
            p.id = id;
            p.sent_all = ends;
        }

        fn sendSome(s: *Self, p: *Plan, most: u32) bool {
            const id = p.id orelse return false;
            if (p.sent_all or p.cancelled) return false;
            var buf: [longest]u8 = undefined;
            const n = @min(most, p.body - p.sent);
            for (buf[0..n], p.sent..) |*x, i| x.* = octet(p.n, false, i);
            const last = p.sent + n == p.body;
            const took = s.r.h.ses(.client).sendData(s.r.h.t(.client), id, buf[0..n], last, s.r.h.now) catch {
                p.sent_all = true; // nobody wants it
                return true;
            };
            p.sent += @intCast(took);
            if (last and took == n) p.sent_all = true;
            return took != 0 or p.sent_all;
        }

        /// Whether the client heard the end of it.
        fn over(s: *Self, p: *Plan) bool {
            const id = p.id orelse return true;
            const x = s.r.seen(id);
            return p.cancelled or p.stopped or x.ended or x.reset != null or x.failed != null;
        }

        fn sound(s: *Self) !void {
            if (s.w.wrong) |err| return err;
            const c = &s.r.conn;
            try s.r.sound();
            const o = &c.opts;
            if (c.staged_total > o.max_staged + c.outs.items.len * server.min_share) return error.StagedAboveBound;
            if (c.unread_total > o.max_unread + c.jobs.count() * server.min_share) return error.UnreadAboveBound;
            // A head, trailers and an answer of the server's own are above it.
            for (c.outs.items) |x| if (x.held > o.max_staged_stream + 600) return error.StreamAboveBound;
            for (c.jobs.values()) |*j| if (j.owed > o.max_unread_stream) return error.UnreadStreamAboveBound;
            for (s.all()) |*p| {
                if (p.starts > 1) return error.StartedTwice;
                const x = s.r.seen(p.id orelse continue);
                const cut: u32 = @as(u32, @intFromBool(x.ended)) + @intFromBool(x.reset != null) + @intFromBool(x.failed != null);
                if (cut > 1) return error.EndedTwice;
                if ((x.reset orelse x.failed) == @as(?u62, code.request_rejected)) {
                    mark(.turned_away);
                    if (p.starts != 0) return error.RejectedAndStarted;
                }
            }
        }

        fn step(s: *Self) !void {
            const src = s.src;
            const r = &s.r;
            const plans = s.all();
            const p = &plans[upTo(src, @intCast(plans.len - 1))];
            r.h.now += upTo(src, 2) * std.time.ns_per_ms;
            const what = upTo(src, 39);
            defer if (T == SocketModel) switch (what) {
                7...10, 28...36 => s.awake = true, // the client's; it is there at once
                else => {},
            };
            switch (what) {
                0...6 => _ = s.network(),
                7...10 => _ = try r.h.serve(.client),
                11...17 => s.owner(false),
                18 => s.owner(true),
                19...27 => {
                    const n = s.baton.runners.items.len;
                    if (n == 0) return;
                    const runner = s.baton.runners.items[upTo(src, @intCast(n - 1))];
                    if (runner.runnable()) s.baton.step(runner);
                    if (runner.task != null and runner.waits_on != null) for (r.conn.outs.items) |o| {
                        if (o.room_wanted) mark(.waited_for_room);
                    } else mark(.waited_for_body);
                },
                28, 29 => if (p.id == null) s.ask(p),
                30...33 => _ = s.sendSome(p, 1 + upTo(src, 3000)),
                34 => if (p.id) |id| if (chance(src, 6) and !s.over(p)) {
                    mark(.cancelled);
                    p.cancelled = true;
                    s.crowded = true;
                    r.h.ses(.client).abort(r.h.t(.client), id, code.request_cancelled);
                },
                35 => if (p.id) |id| if (chance(src, 8) and !s.over(p)) {
                    mark(.response_stopped);
                    p.stopped = true;
                    p.sent_all = true;
                    s.crowded = true;
                    r.h.ses(.client).stopBody(r.h.t(.client), id, code.request_cancelled);
                },
                36 => {
                    const e = r.h.end(.client);
                    e.read = !e.read;
                },
                37 => if (s.w.streams) |d| if (p.open == 1 and p.gone == 0 and !p.closed) {
                    var buf: [2000]u8 = undefined;
                    const n = 1 + upTo(src, buf.len - 1);
                    for (buf[0..n], p.wrote..) |*x, i| x.* = octet(p.n, true, i);
                    const id = @backingInt(p.id.?);
                    const room = d.writable(id);
                    if (d.push(id, buf[0..n])) |_| {
                        if (n > room) return error.PushedAboveRoom;
                        mark(.pushed);
                        p.wrote += n;
                        if (chance(src, 2)) d.flush() catch {};
                    } else |err| switch (err) {
                        error.WouldBlock, error.Overloaded => {
                            if (n <= room) if (!s.memory) return error.PushRefused;
                            mark(.push_too_much);
                            if (n > r.conn.opts.max_staged_stream) return;
                            if (n <= room) p.waits_cut = true;
                        },
                        error.StreamGone => p.closed = true,
                    }
                    if (chance(src, 3)) {
                        p.closed = true;
                        d.close(id);
                    }
                },
                38 => {
                    const n = s.baton.runners.items.len;
                    if (n == 0 or !chance(src, 12)) return;
                    if (Baton.cancel(s.baton.runners.items[upTo(src, @intCast(n - 1))])) {
                        mark(.wait_cancelled);
                        s.crowded = true;
                        for (plans) |*x| x.waits_cut = true;
                    }
                },
                else => if (chance(src, 8)) switch (upTo(src, 4)) {
                    0 => {
                        mark(.long_silence);
                        s.silent = true;
                        r.h.now += ([_]u64{ 1, 59, 61, 301 })[upTo(src, 3)] * second;
                    },
                    1 => {
                        mark(.drained);
                        s.drained = true;
                        r.conn.drain();
                    },
                    2 => s.baton.full += 1 + upTo(src, 1),
                    3 => if (chance(src, 3)) {
                        mark(.closed_under);
                        s.closed = true;
                        switch (upTo(src, 2)) {
                            0 => {
                                r.h.ses(.client).close(r.h.t(.client), code.no_error);
                                s.awake = true;
                            },
                            1 => {
                                r.conn.close(r.h.t(.server), code.internal_error);
                                s.awake = true;
                            },
                            else => {
                                r.conn.abandon();
                                s.done = true;
                            },
                        }
                    },
                    else => if (chance(src, 3)) {
                        mark(.no_memory);
                        s.memory = true;
                        s.failing.fail_index = s.failing.alloc_index + upTo(src, 6);
                    },
                },
            }
            if (s.baton.full != 0) s.crowded = true;
        }

        fn inKernel(s: *Self) u64 {
            return if (T == SocketModel) s.r.h.pair.client.in_kernel else 0;
        }

        /// Everybody goes on until nothing moves.
        fn finish(s: *Self) !void {
            const r = &s.r;
            r.h.end(.client).read = true;
            r.h.end(.client).slow = 1 << 20;
            for (s.all()) |*p| if (p.id == null) s.ask(p);
            s.awake = true;
            var quiet: u32 = 0;
            var kernel = s.inKernel();
            for (0..100_000) |_| {
                r.h.now += std.time.ns_per_ms / 10;
                var any = try r.h.serve(.client);
                any = s.network() or any;
                // Over the other transport what one end did is there for the other at once.
                if (any and T == SocketModel) s.awake = true;
                any = any or s.awake;
                s.owner(false);
                any = s.baton.round() or any;
                for (s.all()) |*p| {
                    if (p.id == null) {
                        s.ask(p);
                        if (p.id != null) any = true;
                    }
                    if (s.sendSome(p, 700)) {
                        any = true;
                        if (T == SocketModel) s.awake = true;
                    }
                    if (p.open == 1 and p.gone == 0 and !p.closed) {
                        p.closed = true;
                        s.w.streams.?.close(@backingInt(p.id.?));
                        any = true;
                    }
                }
                // What waited in the client's session may go though it reported nothing.
                if (s.inKernel() != kernel) {
                    kernel = s.inKernel();
                    s.awake = true;
                    any = true;
                }
                try s.sound();
                quiet = if (any) 0 else quiet + 1;
                if (quiet < 3) continue;
                const open = for (s.all()) |*p| {
                    if (!s.over(p)) break true;
                } else r.conn.outs.items.len != 0;
                if (!open or s.done) return;
                // Without a transport that keeps the streams apart, one may hold up the others until a
                // clock ends it. With one that is so only once the window of the connection is used up.
                if (T == StreamsTransport) {
                    const sending = &r.h.t(.client).streams;
                    if (sending.send_sent >= sending.send_max) {
                        mark(.window_shut);
                    } else if (s.calm()) return error.OnlyTimeHelps;
                }
                s.silent = true;
                r.h.now = @max(r.h.now, r.conn.nextDeadline() orelse return);
                quiet = 0;
            }
            return error.NeverEnds;
        }

        fn check(s: *Self) !void {
            const r = &s.r;
            const lost = r.h.end(.client).closed != null or s.done;
            if (s.calm() and lost) return error.ClosedForNothing;
            // The cap of collected bodies is the connection's: all of them count.
            var bodies: usize = 0;
            for (s.all()) |*p| bodies += p.body;
            const crammed = bodies > r.conn.opts.max_body_bytes.?;
            for (s.all()) |*p| {
                const id = p.id orelse {
                    if (s.calm()) return error.NotAccepted;
                    continue;
                };
                const x = r.seen(id);
                // Nobody waits for an answer that never comes.
                if (!lost and !s.over(p)) return error.NeverAnswered;
                if (!lost and p.starts != 0 and !p.returned) return error.HandlerNeverReturns;
                if (p.open != p.gone and !lost) return error.NeverGone;
                const ours = std.mem.startsWith(u8, x.fields.items, ":status: 200\n");
                if (ours) for (x.body.items, 0..) |b, i| {
                    if (b != octet(p.n, true, i)) return error.ResponseMixed;
                };
                // Of a write that failed a part may have gone.
                const more = if (p.failed) p.piece else 0;
                if (ours and x.body.items.len > p.wrote + more) return error.ResponseTooLong;
                if (p.got > p.sent) return error.BodyFromNowhere;
                if (p.tunnel == .answered) {
                    // What comes in a tunnel nobody took is no body.
                    if (p.got != 0) return error.TunnelReadAsBody;
                } else if (p.got_end and (p.got != p.body or p.sent != p.body)) return error.BodyCutUnseen;
                if (!x.ended or p.stopped or p.cancelled) {
                    if (s.calm() and p.fails_at == null and !crammed) return error.CutForNothing;
                    if (s.silent and x.reset == @as(?u62, code.request_cancelled)) mark(.clock_ended_it);
                    continue;
                }
                // Also for want of memory: that a body has no place is all there is to say.
                if ((crammed or s.memory) and std.mem.startsWith(u8, x.fields.items, ":status: 413\n")) {
                    mark(.body_over_cap);
                    continue;
                }
                if (p.starts == 0) return error.AnsweredByNobody;
                if (p.failed) {
                    mark(.handler_failed);
                    if (ours) return error.CutAnswerLooksWhole;
                    continue;
                }
                if (p.tunnel == .answered) {
                    // Its 200 would have opened the tunnel.
                    if (!std.mem.startsWith(u8, x.fields.items, ":status: 501\n")) return error.WrongStatus;
                    mark(.tunnel_not_taken);
                    continue;
                }
                if (!ours) return error.WrongStatus;
                if (p.tunnel == .taken) mark(.tunnel);
                if (x.body.items.len != p.wrote) return error.ResponseShort;
                if (p.wrote < p.whole()) return error.ResponseShort;
                if (p.reads == .all and p.got != p.body) return error.BodyShort;
                mark(.whole);
                if (p.echo and p.got > 0) mark(.echoed);
                if (p.closes) mark(.answer_ends_connection);
                if (p.open == 1) mark(.detached);
                if (p.trailers and !p.detaches) {
                    if (!std.mem.endsWith(u8, x.fields.items, "x-end: 7\n")) return error.TrailersLost;
                    mark(.with_trailers);
                }
            }
            if (!lost) try r.empty();
            try r.h.blameless();
        }

        fn go(s: *Self, src: *Src, gpa: std.mem.Allocator) !void {
            const count = 1 + upTo(src, 7);
            s.* = .{ .r = undefined, .src = src, .baton = .{ .gpa = testing.allocator }, .w = undefined, .plans = @splat(.{}), .failing = .init(gpa, .{}) };
            for (s.plans[0..count], 0..) |*p, i| p.* = .draw(src, i);
            s.w = .{ .baton = &s.baton, .plans = s.plans[0..count] };
            defer s.baton.deinit();
            var d = s.baton.dispatcher();
            // One handler, and a window two streams fill.
            const narrow = chance(src, 5);
            if (narrow) for (s.plans[0..count]) |*p| {
                p.streams = true;
            };
            d.max_concurrent_handlers = if (narrow) 1 else 1 + upTo(src, 3);
            const buffer = 64 + upTo(src, 3000);
            const rate = if (chance(src, 2)) 1 + upTo(src, 1000) else 0;
            try s.r.init(.{
                .options = .{
                    .handler = site,
                    .context = &s.w,
                    .websocket = true,
                    .stream_request = World.streaming,
                    .on_detached = World.onDetached,
                    .on_detached_ctx = &s.w,
                    .wake = wake,
                    .wake_ctx = s,
                    .limits = .{ .max_field_section_size = 16 * 1024, .body_rate = rate },
                    .write_rate = rate,
                    .max_staged_stream = 1 + upTo(src, 5000),
                    .max_staged = upTo(src, 10_000),
                    .max_unread_stream = 1 + upTo(src, 5000),
                    .max_unread = upTo(src, 10_000),
                    .max_body_bytes = if (chance(src, 4)) upTo(src, longest) else 1 << 20,
                    .response_buffer_size = 1 + upTo(src, 2000),
                    .now = null,
                },
                .client = .{ .stuck_reader = 0, .body_timeout = 0 },
                .config = blk: {
                    var config: T.Config = .{ .stream_buffer = buffer, .connection_buffer = if (narrow) 2 * buffer else buffer * (2 + upTo(src, 8)) };
                    // Both kinds of writer: one that meets a shut window, one whose octets wait behind it.
                    if (T == StreamsTransport and buffer % 2 != 0) config.send_share = 16 << 10;
                    break :blk config;
                },
                .seed = src.value(u64),
                .gpa = s.failing.allocator(),
                .max_handlers = d.max_concurrent_handlers,
                .dispatcher = d,
            });
            {
                defer s.r.deinit();
                errdefer {
                    for (s.all()) |*p| {
                        std.debug.print("  {any}\n", .{p.*});
                        if (p.id) |id| {
                            const x = s.r.seen(id);
                            std.debug.print("    seen {d}: {d} octets, ended {}, reset {?d}, failed {?d}, stopped {?d}\n", .{ @backingInt(id), x.body.items.len, x.ended, x.reset, x.failed, x.stopped });
                        }
                    }
                    s.r.dump();
                }
                for (0..50 + upTo(src, 400)) |_| {
                    try s.step();
                    try s.sound();
                    for (s.r.conn.outs.items) |o| if (o.held_back) mark(.unread_held_back);
                }
                try s.finish();
                try s.check();
            }
            if (s.w.wrong) |err| return err;
            for (s.all()) |*p| {
                if (p.open != p.gone) return error.NeverGone;
                if (p.starts != 0 and !p.returned) return error.HandlerNeverReturns;
            }
        }
    };
}

fn on(comptime T: type, src: anytype, gpa: std.mem.Allocator) !void {
    var counting: bound.Counting = .{ .inner = gpa };
    const Src = @typeInfo(@TypeOf(src)).pointer.child;
    const run = try testing.allocator.create(Run(T, Src));
    defer testing.allocator.destroy(run);
    run.go(src, counting.allocator()) catch |err| {
        std.debug.print("http3-server over {s}: {t}\n", .{ @typeName(T), err });
        return err;
    };
    if (counting.held != 0) return error.HeldAfterDeinit;
}

pub fn fuzzServer(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    if (chance(src, 2)) return on(SocketModel, src, gpa);
    return on(StreamsTransport, src, gpa);
}

fn smithServer(_: void, smith: *testing.Smith) !void {
    try fuzzServer(testing.Smith, smith, testing.allocator);
}

// ── options of HTTP datagrams, of a ceiling and of an idle connection ───────

const Extra = enum {
    datagrams_answered,
    datagram_received,
    datagram_sent,
    datagram_refused,
    tunnel_protocol,
    request_rejected,
    info_read,
    soon_taken,
    idle_drained,
    out_of_memory,
};
var extra_counts: [@typeInfo(Extra).@"enum".field_names.len]usize = @splat(0);

fn markExtra(comptime l: Extra) void {
    extra_counts[@backingInt(l)] += 1;
    driver.hit(@tagName(l));
}

/// Zero, one, the largest, anything, or something ordinary.
fn extreme(src: anytype, comptime T: type, ordinary: u32) T {
    return switch (upTo(src, 7)) {
        0 => 0,
        1 => 1,
        2 => std.math.maxInt(T),
        3 => @truncate(src.value(u64)),
        else => std.math.cast(T, upTo(src, ordinary)) orelse std.math.maxInt(T),
    };
}

/// A server connection whose new options are anything, with a client that sends what it likes. The
/// handlers never wait: they run on the thread of the test. Only that nothing panics, overflows or
/// goes on for ever is looked at, and that all memory comes back.
fn Hostile(comptime Src: type) type {
    return struct {
        const Self = @This();
        const Conn = Rig(StreamsTransport).Conn;

        r: Rig(StreamsTransport),
        src: *Src,
        shared: @import("quic").endpoint.Ceiling.Shared,
        own: std.atomic.Value(usize),
        soon_all: std.atomic.Value(usize),
        soon: server.Soon,
        rejected: std.atomic.Value(u64),
        failing: std.testing.FailingAllocator,
        ids: [32]StreamId,
        count: usize,
        noise: [2100]u8,
        list: [2][8][]const u8,

        fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
            const s: *Self = @ptrCast(@alignCast(req.context.?));
            const src = s.src;
            const name = req.connect_protocol orelse {
                try rw.writer().writeAll(s.noise[0..upTo(src, 64)]);
                return;
            };
            markExtra(.tunnel_protocol);
            try rw.upgrade(name);
            if (Conn.datagramsOf(req)) |d| {
                markExtra(.datagrams_answered);
                var buf: [2100]u8 = undefined;
                for (0..upTo(src, 8)) |_| switch (upTo(src, 2)) {
                    0 => _ = d.maxSize(),
                    1 => if (d.send(s.noise[0..upTo(src, s.noise.len)])) |_| markExtra(.datagram_sent) else |_| markExtra(.datagram_refused),
                    else => if (d.tryReceive(buf[0..upTo(src, buf.len)])) |got| {
                        if (got != null) markExtra(.datagram_received);
                    } else |_| {},
                };
            }
            try req.upgraded(rw).?.writer.writeAll(s.noise[0..upTo(src, 64)]);
        }

        /// Datagrams as they might arrive: a quarter stream ID that fits a request or not, or noise.
        fn arriving(s: *Self, side: usize, to: *StreamsTransport) void {
            const src = s.src;
            const n = upTo(src, 8);
            for (s.list[side][0..n]) |*x| {
                const at = upTo(src, s.noise.len - 1);
                x.* = s.noise[at..][0..upTo(src, @intCast(@min(s.noise.len - at, 300)))];
            }
            to.datagrams_in = s.list[side][0..n];
        }

        fn some(s: *Self) ?StreamId {
            return if (s.count == 0) null else s.ids[upTo(s.src, @intCast(s.count - 1))];
        }

        fn ask(s: *Self) !void {
            if (s.count == s.ids.len) return;
            const protocol = ([_][]const u8{ "chat", "CHAT", "websocket", "other", "" })[upTo(s.src, 4)];
            const fields = [_]harness.Field{
                field(":protocol", protocol),
                field(":method", "CONNECT"),
                field(":scheme", "https"),
                field(":authority", "a.example"),
                field(":path", "/c"),
            };
            const get = [_]harness.Field{ field(":method", "GET"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/") };
            const tunnel = !chance(s.src, 4);
            const end = !tunnel and chance(s.src, 2);
            const h = &s.r.h;
            const id = h.ses(.client).request(h.t(.client), if (tunnel) &fields else &get, end, h.now) catch return;
            _ = s.r.seen(id);
            s.ids[s.count] = id;
            s.count += 1;
        }

        fn shake(s: *Self) void {
            const src = s.src;
            switch (upTo(src, 5)) {
                0 => s.shared.allowance.store(switch (upTo(src, 3)) {
                    0 => 4095 + upTo(src, 2),
                    1 => upTo(src, 200_000),
                    else => extreme(src, u64, 100_000),
                }, .monotonic),
                1 => s.shared.pressed.store(chance(src, 2), .monotonic),
                2 => s.shared.over.store(chance(src, 2), .monotonic),
                // A count of allocated octets: not one that no allocator can reach.
                3 => s.own.store(extreme(src, u48, 100_000), .monotonic),
                4 => {
                    s.soon.take(extreme(src, usize, 100_000));
                    markExtra(.soon_taken);
                },
                else => s.rejected.store(extreme(src, u64, 10), .monotonic),
            }
        }

        fn step(s: *Self) !void {
            const src = s.src;
            const r = &s.r;
            const h = &r.h;
            h.now +|= switch (upTo(src, 30)) {
                0 => second,
                1 => 600 * second,
                2 => 1 << 40,
                else => upTo(src, 2) * std.time.ns_per_ms,
            };
            switch (upTo(src, 23)) {
                0...4 => _ = try r.turn(),
                5 => _ = r.drive(),
                6, 7 => _ = r.tasks.one(),
                8, 9 => try s.ask(),
                10 => if (s.some()) |id| {
                    _ = h.ses(.client).sendData(h.t(.client), id, s.noise[0..upTo(src, 500)], chance(src, 6), h.now) catch {};
                },
                11 => if (s.some()) |id| {
                    _ = h.ses(.client).maxDatagramSize(h.t(.client), id);
                    h.ses(.client).sendDatagram(h.t(.client), id, s.noise[0..upTo(src, s.noise.len)]) catch {};
                },
                12 => s.arriving(0, h.t(.server)),
                13 => s.arriving(1, h.t(.client)),
                14 => h.t(.server).datagram_max = if (chance(src, 6)) null else extreme(src, usize, 1500),
                15 => h.t(.client).datagram_max = if (chance(src, 6)) null else extreme(src, usize, 1500),
                16, 17 => s.shake(),
                18 => if (s.some()) |id| if (chance(src, 3)) h.ses(.client).abort(h.t(.client), id, code.request_cancelled),
                19 => {
                    const q = r.conn.queued();
                    _ = q;
                    _ = r.conn.wanted();
                    _ = r.conn.nextDeadline();
                    if (r.conn.askInfo()) |asked| {
                        for (0..2) |_| {
                            if (r.conn.takeInfo(asked) == .info) markExtra(.info_read);
                            _ = r.drive();
                        }
                    }
                },
                20 => if (chance(src, 6)) r.conn.drain(),
                21 => if (chance(src, 12)) r.conn.close(h.t(.server), code.internal_error),
                22 => if (chance(src, 10)) {
                    markExtra(.out_of_memory);
                    s.failing.fail_index = s.failing.alloc_index + upTo(src, 6);
                },
                else => {},
            }
        }

        fn go(s: *Self, src: *Src, gpa: std.mem.Allocator) !void {
            s.src = src;
            s.shared = .{};
            s.own = .init(1000);
            s.soon_all = .init(extreme(src, usize, 100_000));
            s.soon = .{ .all = &s.soon_all };
            s.rejected = .init(0);
            s.failing = .init(gpa, .{});
            s.count = 0;
            var prng: std.Random.DefaultPrng = .init(src.value(u64));
            prng.random().bytes(&s.noise);
            // Most quarter stream IDs are of requests that are there.
            for (&s.noise) |*x| if (prng.random().uintLessThan(u8, 4) != 0) {
                x.* %= 4;
            };
            _ = server.handlerOwn(extreme(src, usize, 1 << 20));

            const protocols: []const []const u8 = ([_][]const []const u8{
                &.{"chat"},
                &.{ "chat", "chat", "" },
                &.{ "websocket", "chat", "other" },
                &.{},
            })[upTo(src, 3)];
            const ceiling = !chance(src, 3);
            try s.r.init(.{
                .options = .{
                    .handler = handler,
                    .context = s,
                    .websocket = chance(src, 2),
                    .connect_protocols = protocols,
                    .datagrams = if (chance(src, 8)) null else .{
                        .queue = extreme(src, u16, 40),
                        .octets = extreme(src, u32, 70_000),
                        .connection_octets = extreme(src, u32, 1 << 20),
                    },
                    .ceiling = if (ceiling) &s.shared else null,
                    .own = if (chance(src, 2)) &s.own else null,
                    .soon = if (chance(src, 2)) &s.soon else null,
                    .rejected = if (chance(src, 2)) &s.rejected else null,
                    .write_rate = if (chance(src, 2)) extreme(src, u32, 1000) else 0,
                    .write_timeout = if (chance(src, 2)) extreme(src, u64, 1000) *| second else 60 * second,
                    .delivery_timeout = if (chance(src, 3)) extreme(src, u64, 1000) *| second else 300 * second,
                    .unread_timeout = if (chance(src, 3)) extreme(src, u64, 1000) *| second else 60 * second,
                    .request_idle_timeout = if (chance(src, 2)) extreme(src, u64, 1000) *| second else 0,
                    .goaway_grace = if (chance(src, 4)) extreme(src, u64, 10) *| second else second,
                    .max_requests = if (chance(src, 4)) extreme(src, u32, 20) else 10_000,
                    .response_buffer_size = 1 + upTo(src, 2000),
                },
                .client = .{ .datagrams = !chance(src, 6), .stuck_reader = 0, .body_timeout = 0 },
                .seed = src.value(u64),
                .gpa = s.failing.allocator(),
                .max_handlers = 1 + upTo(src, 7),
            });
            r: {
                defer s.r.deinit();
                s.r.auto = false;
                // As long as this is null nothing of datagrams is heard of.
                s.r.h.t(.server).datagram_max = 1200;
                s.r.h.t(.client).datagram_max = 1200;
                s.r.run() catch |err| if (err == error.NeverEnds) return err else break :r;
                for (0..100 + upTo(src, 300)) |_| try s.step();
                if (s.r.conn.phase != .serving and s.r.conn.opts.request_idle_timeout != 0) markExtra(.idle_drained);
                if (s.rejected.load(.monotonic) != 0) markExtra(.request_rejected);
                // What is under way comes to rest, with the time standing still.
                s.failing.fail_index = std.math.maxInt(usize);
                s.r.auto = true;
                for (0..100_000) |_| {
                    if (!try s.r.turn()) break;
                } else return error.NeverEnds;
            }
        }
    };
}

pub fn fuzzOptions(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var counting: bound.Counting = .{ .inner = gpa };
    const run = try testing.allocator.create(Hostile(S));
    defer testing.allocator.destroy(run);
    try run.go(src, counting.allocator());
    if (counting.held != 0) return error.HeldAfterDeinit;
}

test "fuzz driver: HTTP3_FUZZ (server options)" {
    try driver.run(fuzzOptions, .{ .prefix = "HTTP3_FUZZ", .name = "http3-server-options" });
}

test "fuzz harness: 600 seeds of server options and datagrams, nothing panics" {
    extra_counts = @splat(0);
    for (0..600) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        errdefer std.debug.print("http3-server-options seed {d}\n", .{seed});
        try fuzzOptions(driver.Rng, &rng, testing.allocator);
    }
    for (extra_counts, 0..) |c, i| if (c == 0) {
        std.debug.print("never reached: {t}\n", .{@as(Extra, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

test "fuzz: a server connection over both transports" {
    try testing.fuzz({}, smithServer, .{});
}

test "fuzz driver: HTTP3_FUZZ (server)" {
    try driver.run(fuzzServer, .{ .prefix = "HTTP3_FUZZ", .name = "http3-server" });
}

test "fuzz harness: 600 seeds of the server, reaches every outcome" {
    counts = @splat(0);
    for (0..600) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        fuzzServer(driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("http3-server seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("never reached: {t}\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
