// SPDX-License-Identifier: MIT

//! Fuzz harness of the session, run by testkit's driver under `HTTP3_FUZZ` as `http3-session`, over
//! both transports. One half of the seeds puts a session on each side and draws the messages, the
//! cancels, the slow readers, a shutdown or a close: what arrives must be what was sent. The other
//! half puts a session against bare octets, cut anywhere and in part damaged: an undamaged message
//! must arrive whole, and a damaged one must end in something the session may say. A third of the
//! runs gives a server a dynamic table and requests that wait for it, sometimes heard only after the
//! peer closed, with a small bound on the acknowledgments: every head that arrived is told, nothing
//! is told behind a close of the session's own, and nothing is held after `deinit`.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("session_harness.zig");
const bound = @import("session_bound_test.zig");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const SocketModel = @import("socket_model.zig").SocketModel;
const Side = harness.Side;
const Field = harness.Field;
const StreamId = harness.StreamId;
const field = harness.field;
const driver = testkit.fuzz.driver;
const Bytes = std.ArrayList(u8);

const Label = enum {
    complete,
    with_trailers,
    with_interim,
    empty_body,
    large_body,
    client_cancelled,
    server_aborted,
    shutdown_rejected,
    going_away,
    closed,
    slow,
    stream_limit,
    dynamic_table,
    small_window,
    late_limits,
    raw_server,
    raw_client,
    raw_whole,
    raw_tunnel,
    damaged_connection_error,
    damaged_stream_error,
    damaged_harmless,
    table_heads,
    table_after_close,
    table_own_close,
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

fn pattern(out: []u8, seed: u8) []u8 {
    for (out, 0..) |*b, i| b.* = @truncate(i *% 7 +% (i >> 8) *% 13 +% seed);
    return out;
}

const names = [_][]const u8{ "x-a", "x-long-repeated-name", "cookie", "accept" };
const values = [_][]const u8{ "", "1", "a value that is worth an entry", "zzzzzzzzzzzzzzzzzzzzzzzz" };

const max_body = 3000;

/// One direction of one exchange.
const Message = struct {
    extra: [3]Field = undefined,
    extras: u32 = 0,
    body: u32 = 0,
    trailers: bool = false,

    fn draw(src: anytype) Message {
        var m: Message = .{};
        m.extras = upTo(src, 3);
        for (m.extra[0..m.extras]) |*f| f.* = field(names[upTo(src, names.len - 1)], values[upTo(src, values.len - 1)]);
        m.body = switch (upTo(src, 3)) {
            0 => 0,
            1 => upTo(src, 20),
            else => upTo(src, max_body),
        };
        m.trailers = chance(src, 4);
        return m;
    }

    fn fields(m: *const Message, comptime base: []const Field, out: *[8]Field) []const Field {
        @memcpy(out[0..base.len], base);
        @memcpy(out[base.len..][0..m.extras], m.extra[0..m.extras]);
        return out[0 .. base.len + m.extras];
    }
};

const trailer = [_]Field{field("x-checksum", "0123456789")};
const interim_fields = [_]Field{ field(":status", "103"), field("link", "</a>") };
const websocket = [_]Field{ field(":method", "CONNECT"), field(":protocol", "websocket"), field(":scheme", "https"), field(":path", "/"), field(":authority", "a.example") };

fn write(out: *Bytes, gpa: std.mem.Allocator, fields: []const Field) !void {
    for (fields) |f| {
        try out.appendSlice(gpa, f.name);
        try out.appendSlice(gpa, ": ");
        try out.appendSlice(gpa, f.value);
        try out.append(gpa, '\n');
    }
}

/// What a side still has to send of a message.
const Sending = struct {
    at: usize = 0,
    done: bool = false,

    /// True: something went.
    fn step(s: *Sending, h: anytype, side: Side, id: StreamId, m: Message, body: []const u8, piece: u32) bool {
        if (s.done) return false;
        const own = h.ses(side);
        const q = h.t(side);
        if (s.at < m.body or (!m.trailers and m.body == 0)) {
            const end = @min(m.body, s.at + piece);
            const last = end == m.body and !m.trailers;
            const n = own.sendData(q, id, body[s.at..end], last, h.now) catch {
                s.done = true;
                return false;
            };
            s.at += n;
            if (last and s.at == m.body) s.done = true;
            return n != 0 or s.done;
        }
        if (m.trailers) own.sendTrailers(q, id, &trailer, h.now) catch |err| switch (err) {
            error.FrameOwed => {
                // The rest of a frame that was announced.
                const n = own.sendData(q, id, "", false, h.now) catch 0;
                return n != 0;
            },
            else => {},
        };
        s.done = true;
        return true;
    }
};

const Exchange = struct {
    request: Message = .{},
    response: Message = .{},
    interim: u32 = 0,
    post: bool = false,
    /// The client gives it up after this turn.
    cancel_at: ?u32 = null,
    /// The server answers it with a reset instead.
    abort: bool = false,

    id: ?StreamId = null,
    cancelled: bool = false,
    refused: bool = false,
    answered: bool = false,
    up: Sending = .{},
    down: Sending = .{},
};

fn sessions(comptime T: type, src: anytype, gpa: std.mem.Allocator, trace: bool) !void {
    var exchanges: [6]Exchange = undefined;
    const n = 1 + upTo(src, exchanges.len - 1);
    for (exchanges[0..n]) |*x| {
        x.* = .{ .request = .draw(src), .response = .draw(src), .post = chance(src, 2) };
        if (!x.post) x.request = .{ .extra = x.request.extra, .extras = x.request.extras };
        x.interim = if (chance(src, 4)) 1 + upTo(src, 1) else 0;
        if (chance(src, 8)) x.cancel_at = upTo(src, 40);
        x.abort = chance(src, 8);
    }
    var limits: session.Limits = .{};
    const dynamic = chance(src, 3);
    if (dynamic) limits = .{ .qpack_max_table_capacity = 256 + upTo(src, 3840), .qpack_max_blocked_streams = 8, .encoder_table_capacity = 4096 };
    var config: T.Config = .{};
    config.stream_buffer = 64 + upTo(src, 4000);
    config.connection_buffer = config.stream_buffer * (4 + upTo(src, 4));
    config.max_streams_bidi = @intCast(1 + upTo(src, 7));
    config.limits_at_handshake = chance(src, 5);
    var complete_at: u32 = if (config.limits_at_handshake) upTo(src, 20) else 0;
    const piece = 1 + upTo(src, 900);
    const slow: u32 = if (chance(src, 3)) 1 + upTo(src, 400) else 0;
    const slow_side: Side = if (chance(src, 2)) .client else .server;
    const shutdown_at: ?u32 = if (chance(src, 8)) upTo(src, 30) else null;
    const phase: session.Phase = if (chance(src, 2)) .announce else .final;
    const close_at: ?u32 = if (chance(src, 10)) upTo(src, 40) else null;
    const closer: Side = if (chance(src, 2)) .client else .server;
    const seed = src.value(u64);

    var h: harness.Harness(T) = undefined;
    try h.init(gpa, .{ .client = limits, .server = limits, .seed = seed, .config = config });
    defer h.deinit();
    h.end(slow_side).slow = slow;

    var bodies: [2][max_body]u8 = undefined;
    _ = pattern(&bodies[0], 1);
    _ = pattern(&bodies[1], 2);

    var turn: u32 = 0;
    var idle: u32 = 0;
    var shut = false;
    var closed = false;
    while (idle < 8) : (turn += 1) {
        if (turn > 60_000) return error.NeverEnds;
        var progress = false;
        if (config.limits_at_handshake and turn == complete_at) {
            h.pair.completeHandshake();
            complete_at = 0;
            progress = true;
            mark(.late_limits);
        }
        if (turn == shutdown_at) {
            h.ses(.server).shutdown(h.t(.server), phase);
            shut = true;
        }
        if (turn == close_at) {
            h.ses(closer).close(h.t(closer), code.no_error);
            closed = true;
            mark(.closed);
        }
        for (exchanges[0..n]) |*x| {
            if (x.id == null and !x.refused) {
                var buf: [8]Field = undefined;
                const fields = if (x.post) x.request.fields(&harness.post, &buf) else x.request.fields(&harness.get, &buf);
                const end = !x.post;
                if (h.ses(.client).request(h.t(.client), fields, end, h.now)) |id| {
                    x.id = id;
                    x.up.done = end;
                    progress = true;
                } else |err| switch (err) {
                    error.StreamLimit => mark(.stream_limit),
                    error.GoingAway => {
                        x.refused = true;
                        mark(.going_away);
                    },
                    error.Closed => x.refused = true,
                    else => return err,
                }
                continue;
            }
            const id = x.id orelse continue;
            if (x.cancel_at) |at| if (turn >= at and !x.cancelled) {
                h.ses(.client).abort(h.t(.client), id, code.request_cancelled);
                x.cancelled = true;
                x.up.done = true;
                progress = true;
                mark(.client_cancelled);
            };
            if (x.post and x.up.step(&h, .client, id, x.request, &bodies[0], piece)) progress = true;
            const at_server = h.end(.server).streams.getPtr(id) orelse continue;
            if (at_server.heads == 0 or x.down.done) continue;
            const s = h.ses(.server);
            const q = h.t(.server);
            if (!x.answered) {
                x.answered = true;
                progress = true;
                if (x.abort) {
                    s.abort(q, id, code.internal_error);
                    x.down.done = true;
                    mark(.server_aborted);
                    continue;
                }
                var buf: [8]Field = undefined;
                for (0..x.interim) |_| s.sendHead(q, id, &interim_fields, false, h.now) catch {
                    x.down.done = true;
                };
                const end = x.response.body == 0 and !x.response.trailers;
                s.sendHead(q, id, x.response.fields(&harness.ok, &buf), end, h.now) catch {
                    x.down.done = true;
                };
                if (end) x.down.done = true;
                continue;
            }
            if (x.down.step(&h, .server, id, x.response, &bodies[1], piece)) progress = true;
        }
        if (try h.turn()) progress = true;
        idle = if (progress or (complete_at != 0 and turn < complete_at)) 0 else idle + 1;
    }
    try h.blameless();
    if (slow != 0) mark(.slow);
    if (dynamic) if (h.ses(.server).decoder) |d| if (d.insertCount() != 0) mark(.dynamic_table);
    if (config.stream_buffer < 200) mark(.small_window);
    for ([_]Side{ .client, .server }) |side| {
        const e = h.end(side);
        if (!closed and e.closed != null) {
            if (trace) std.debug.print("{t}: closed {?d}\n", .{ side, e.code });
            return error.ConnectionError;
        }
    }

    var expected: Bytes = .empty;
    defer expected.deinit(gpa);
    for (exchanges[0..n], 0..) |x, i| {
        const id = x.id orelse {
            if (!x.refused and !closed) return error.NeverOpened;
            continue;
        };
        errdefer if (trace) std.debug.print("exchange {d}: {any}\nclient {s}\nserver {s}\n", .{ i, x, h.end(.client).log.items, h.end(.server).log.items });
        const at_server = h.seen(.server, id);
        const at_client = h.seen(.client, id);
        // Whatever arrived of a body is what was sent.
        if (!std.mem.startsWith(u8, bodies[0][0..x.request.body], at_server.body.items)) return error.WrongRequestBody;
        if (!std.mem.startsWith(u8, bodies[1][0..x.response.body], at_client.body.items)) return error.WrongResponseBody;
        const rejected = at_client.failed == code.request_rejected or (shut and at_client.reset == code.request_rejected);
        if (rejected) {
            if (!shut or at_server.heads != 0) return error.WronglyRejected;
            mark(.shutdown_rejected);
            continue;
        }
        if (closed or x.cancelled) continue;
        // The request.
        var buf: [8]Field = undefined;
        expected.clearRetainingCapacity();
        try write(&expected, gpa, if (x.post) x.request.fields(&harness.post, &buf) else x.request.fields(&harness.get, &buf));
        if (at_server.heads == 0) return error.RequestLost;
        if (!x.abort) {
            if (x.request.trailers) try write(&expected, gpa, &trailer);
            if (!std.mem.eql(u8, expected.items, at_server.fields.items)) return error.WrongRequest;
            if (!at_server.ended or at_server.body.items.len != x.request.body) return error.RequestCut;
        }
        if (x.abort) {
            if (at_client.reset != code.internal_error) return error.AbortLost;
            continue;
        }
        // The answer.
        expected.clearRetainingCapacity();
        for (0..x.interim) |_| try write(&expected, gpa, &interim_fields);
        try write(&expected, gpa, x.response.fields(&harness.ok, &buf));
        if (x.response.trailers) try write(&expected, gpa, &trailer);
        if (!std.mem.eql(u8, expected.items, at_client.fields.items)) return error.WrongResponse;
        if (!at_client.ended or at_client.body.items.len != x.response.body) return error.ResponseCut;
        mark(.complete);
        if (x.response.trailers) mark(.with_trailers);
        if (x.interim != 0) mark(.with_interim);
        if (x.response.body == 0) mark(.empty_body);
        if (x.response.body > 1000) mark(.large_body);
    }
    if (!closed) for ([_]Side{ .client, .server }) |side| {
        if (h.ses(side).heldOctets() != 0) return error.OctetsKept;
        if (h.ses(side).live() != 0) {
            if (trace) std.debug.print("{t} keeps {d}: client {s}\nserver {s}\n", .{ side, h.ses(side).live(), h.end(.client).log.items, h.end(.server).log.items });
            return error.StreamsKept;
        }
    };
}

// ── against bare octets ─────────────────────────────────────────────────────

/// Frames of one message on a request stream.
fn stream(out: *Bytes, gpa: std.mem.Allocator, src: anytype, m: Message, head: []const Field, interim: u32, body: []const u8) !void {
    const grease = struct {
        fn put(o: *Bytes, a: std.mem.Allocator, s: anytype) !void {
            while (chance(s, 4)) try harness.frameOf(o, a, 0x21 + 0x1f * @as(u62, upTo(s, 1000)), "greasegrease"[0..upTo(s, 12)]);
        }
    };
    try grease.put(out, gpa, src);
    for (0..interim) |_| try harness.headersFrame(out, gpa, &interim_fields);
    try harness.headersFrame(out, gpa, head);
    var at: usize = 0;
    while (at < m.body) {
        const end = @min(m.body, at + 1 + upTo(src, 1200));
        if (chance(src, 8)) try harness.frameOf(out, gpa, 0x00, "");
        try harness.frameOf(out, gpa, 0x00, body[at..end]);
        at = end;
        try grease.put(out, gpa, src);
    }
    if (m.trailers) try harness.headersFrame(out, gpa, &trailer);
    try grease.put(out, gpa, src);
}

fn damage(bytes: *Bytes, gpa: std.mem.Allocator, src: anytype) !void {
    for (0..1 + upTo(src, 2)) |_| {
        const len: u32 = @intCast(bytes.items.len);
        const at = upTo(src, len);
        switch (upTo(src, 5)) {
            0 => if (len != 0) {
                bytes.items[at % len] ^= @as(u8, 1) << @intCast(upTo(src, 7));
            },
            1 => if (len != 0) {
                bytes.items[at % len] = @truncate(src.value(u64));
            },
            2 => bytes.shrinkRetainingCapacity(at),
            3 => {
                // A part twice.
                const end = at + upTo(src, len - at);
                const copy = try gpa.dupe(u8, bytes.items[at..end]);
                defer gpa.free(copy);
                try bytes.insertSlice(gpa, at, copy);
            },
            4 => {
                var frame: Bytes = .empty;
                defer frame.deinit(gpa);
                const types = [_]u62{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0d, 0x21, 0xf0700, 0xf0701 };
                try harness.frameOf(&frame, gpa, types[upTo(src, types.len - 1)], "\x00\x01\x02\x03\x04\x05"[0..upTo(src, 6)]);
                try bytes.insertSlice(gpa, at, frame.items);
            },
            else => {
                var noise: [16]u8 = undefined;
                for (&noise) |*b| b.* = @truncate(src.value(u64));
                try bytes.insertSlice(gpa, at, noise[0 .. 1 + upTo(src, 15)]);
            },
        }
    }
}

fn octets(comptime T: type, src: anytype, gpa: std.mem.Allocator, trace: bool) !void {
    const tested: Side = if (chance(src, 2)) .client else .server;
    const raw: Side = if (tested == .client) .server else .client;
    var m: Message = .draw(src);
    const tunnel = tested == .server and chance(src, 3);
    if (tunnel) m.trailers = false; // its octets end it
    const interim: u32 = if (tested == .client and chance(src, 3)) 1 + upTo(src, 2) else 0;
    var config: T.Config = .{};
    config.stream_buffer = 64 + upTo(src, 4000);
    config.connection_buffer = config.stream_buffer * (4 + upTo(src, 4));
    const seed = src.value(u64);
    var body: [max_body]u8 = undefined;
    _ = pattern(&body, 5);

    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    var buf: [8]Field = undefined;
    const head = if (tested == .client) m.fields(&harness.ok, &buf) else if (tunnel) m.fields(&websocket, &buf) else m.fields(&harness.post, &buf);
    try stream(&bytes, gpa, src, m, head, interim, &body);

    var control: Bytes = .empty;
    defer control.deinit(gpa);
    try control.appendSlice(gpa, if (chance(src, 2)) "\x00\x04\x02\x08\x01" else "\x00\x04\x00");
    if (chance(src, 3)) try harness.frameOf(&control, gpa, 0x21, "grease");
    var others: Bytes = .empty;
    defer others.deinit(gpa);

    const damaged = chance(src, 2);
    if (damaged) switch (upTo(src, 5)) {
        0 => try damage(&control, gpa, src),
        1 => {
            // Another unidirectional stream: a second control or encoder stream, or noise.
            try others.append(gpa, @intCast(upTo(src, 4)));
            try damage(&others, gpa, src);
        },
        else => try damage(&bytes, gpa, src),
    };
    const finish = !damaged or chance(src, 2);

    var h: harness.Harness(T) = undefined;
    try h.init(gpa, .{
        .client = if (tested == .client) .{} else null,
        .server = if (tested == .server) .{ .connect_protocol = tunnel } else null,
        .seed = seed,
        .config = config,
    });
    defer h.deinit();
    h.end(tested).slow = if (chance(src, 4)) 1 + upTo(src, 500) else 0;

    const control_id = try h.uni(raw, "");
    var id: StreamId = undefined;
    if (tested == .client) {
        id = try h.ses(.client).request(h.t(.client), &harness.get, true, h.now);
        try h.run();
    } else {
        id = try h.open(raw, .bidi);
    }
    // The streams side by side, cut anywhere.
    const other_id = if (others.items.len != 0) try h.uni(raw, "") else null;
    var at: [3]usize = .{ 0, 0, 0 };
    const all: [3][]const u8 = .{ control.items, bytes.items, others.items };
    var stalled: u32 = 0;
    while (at[0] < all[0].len or at[1] < all[1].len or at[2] < all[2].len) {
        const k = upTo(src, 2);
        if (at[k] == all[k].len) continue;
        const to = switch (k) {
            0 => control_id,
            1 => id,
            else => other_id.?,
        };
        const piece = all[k][at[k]..][0..@min(all[k].len - at[k], 1 + upTo(src, if (chance(src, 2)) 8 else 600))];
        const sent = h.t(raw).write(to, piece) catch {
            at[k] = all[k].len;
            continue;
        };
        at[k] += sent;
        if (sent != 0) stalled = 0 else stalled += 1;
        if (stalled > 2000) break;
        if (sent < piece.len or chance(src, 3)) _ = try h.turn();
    }
    if (finish) h.finish(raw, id);
    try h.run();
    try h.blameless();

    const e = h.end(tested);
    const seen = h.seen(tested, id);
    if (tested == .client) mark(.raw_server) else mark(.raw_client);
    errdefer if (trace) std.debug.print("{t} damaged={} log {s} code {?d}\n", .{ tested, damaged, e.log.items, e.code });
    if (!damaged) {
        var expected: Bytes = .empty;
        defer expected.deinit(gpa);
        for (0..interim) |_| try write(&expected, gpa, &interim_fields);
        try write(&expected, gpa, head);
        if (m.trailers) try write(&expected, gpa, &trailer);
        if (e.closed != null) return error.ConnectionError;
        if (!std.mem.eql(u8, expected.items, seen.fields.items)) return error.WrongHead;
        if (!seen.ended or !std.mem.eql(u8, body[0..m.body], seen.body.items)) {
            return error.WrongBody;
        }
        mark(.raw_whole);
        if (tunnel) mark(.raw_tunnel);
        return;
    }
    if (seen.body.items.len > bytes.items.len) return error.BodyFromNothing;
    if (e.closed != null) mark(.damaged_connection_error) else if (seen.failed != null or seen.too_large or h.raw(raw, id).reset != null or h.raw(raw, id).stopped != null) mark(.damaged_stream_error) else mark(.damaged_harmless);
    // Whatever it was, the clocks end it.
    try h.wait(120 * std.time.ns_per_s);
    if (tested == .server and e.closed == null and finish == false and seen.heads != 0 and !seen.ended and seen.failed == null and seen.reset == null and seen.abandoned == null) return error.WaitsForever;
}

// ── against bare octets, with a dynamic table ───────────────────────────────

fn Table(comptime T: type) type {
    return struct {
        h: harness.Harness(T),
        heads: u32 = 0,

        /// What one turn of the application does; false when an event came behind our own close.
        fn serve(t: *@This(), gpa: std.mem.Allocator) !void {
            const s = t.h.ses(.server);
            const q = t.h.t(.server);
            while (q.event()) |e| s.handle(q, e, t.h.now);
            for (0..1000) |_| {
                var event = s.next(q, t.h.now) orelse return;
                const dead = s.sent_code != null;
                switch (event) {
                    .head => |*x| {
                        x.fields.deinit(gpa);
                        t.heads += 1;
                        mark(.table_heads);
                    },
                    .trailers => |*x| x.fields.deinit(gpa),
                    .body => |id| {
                        var out: [64]u8 = undefined;
                        while (true) {
                            const n = s.readBody(q, id, &out, t.h.now) catch break;
                            if (n == 0) break;
                        }
                    },
                    else => {},
                }
                if (dead and event != .closed) return error.ToldAfterOwnClose;
            }
            return error.EventsNeverEnd;
        }
    };
}

fn tables(comptime T: type, src: anytype, gpa: std.mem.Allocator) !void {
    var counting: bound.Counting = .{ .inner = gpa };
    try table(T, src, gpa, &counting);
    if (counting.held != 0) return error.HeldAfterDeinit;
}

fn table(comptime T: type, src: anytype, gpa: std.mem.Allocator, counting: *bound.Counting) !void {
    var limits = bound.table_limits;
    limits.max_decoder_backlog = ([_]u32{ 0, 1, 2, 4, 16, 64, 4096 })[upTo(src, 6)];
    var config: T.Config = .{};
    config.stream_buffer = 64 + upTo(src, 2000);
    config.connection_buffer = config.stream_buffer * (4 + upTo(src, 4));

    var t: Table(T) = .{ .h = undefined };
    try t.h.init(gpa, .{ .client = null, .server = limits, .session_gpa = counting.allocator(), .seed = src.value(u64), .config = config });
    defer t.h.deinit();
    const h = &t.h;
    const s = h.ses(.server);
    const q = h.t(.server);
    const session_gpa = counting.allocator();

    // The control stream, the encoder stream, and the requests.
    var bytes: [8]Bytes = @splat(.empty);
    defer for (&bytes) |*b| b.deinit(gpa);
    const requests = 1 + upTo(src, 5);
    const n = 2 + requests;
    try bytes[0].appendSlice(gpa, "\x00\x04\x00");
    try bytes[1].appendSlice(gpa, "\x02" ++ bound.instructions);
    for (bytes[2..n]) |*b| {
        try b.appendSlice(gpa, bound.blocked_head);
        if (chance(src, 3)) try harness.frameOf(b, gpa, 0x00, "body");
        // Trailers that refer to the table.
        if (chance(src, 3)) try b.appendSlice(gpa, "\x01\x03\x02\x00\x80");
    }
    const damaged = chance(src, 4);
    if (damaged) try damage(&bytes[1 + upTo(src, requests)], gpa, src);

    var ids: [8]StreamId = undefined;
    for (ids[0..n], 0..) |*id, i| id.* = try h.open(.client, if (i < 2) .uni else .bidi);
    // Sometimes all is there before the server looks, sometimes it serves as the octets come.
    const eager = chance(src, 2);
    var at: [8]usize = @splat(0);
    var left: usize = n;
    var turns: u32 = 0;
    while (left != 0 and turns < 4000) : (turns += 1) {
        const k = upTo(src, n - 1);
        if (at[k] < bytes[k].items.len) {
            const piece = bytes[k].items[at[k]..][0..@min(bytes[k].items.len - at[k], 1 + upTo(src, 40))];
            at[k] += h.t(.client).write(ids[k], piece) catch piece.len;
            if (at[k] == bytes[k].items.len) {
                left -= 1;
                if (k >= 2) h.finish(.client, ids[k]);
            }
        }
        _ = h.pair.step();
        if (eager and chance(src, 4)) try t.serve(session_gpa);
    }
    for (0..400) |_| _ = h.pair.step();

    const closes = chance(src, 2);
    if (closes) {
        // All that arrived is heard, and the close, before the session looks.
        while (q.event()) |e| s.handle(q, e, h.now);
        s.handle(q, .{ .closed = .{ .application = code.no_error } }, h.now);
    }
    // The model delivers further octets only when earlier ones were taken: many short rounds.
    for (0..60) |_| {
        try t.serve(session_gpa);
        for (0..10) |_| _ = h.pair.step();
    }
    if (s.sent_code != null) {
        mark(.table_own_close);
    } else {
        if (closes) mark(.table_after_close);
        // After a close only what had arrived counts, and the model holds back what nobody took.
        const whole = !closes or T == StreamsTransport;
        if (!damaged and left == 0 and whole and t.heads != requests) return error.HeadLost;
    }
}

pub fn fuzzSession(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const two = chance(src, 2);
    const model = chance(src, 2);
    if (chance(src, 3)) {
        if (model) return tables(SocketModel, src, gpa);
        return tables(StreamsTransport, src, gpa);
    }
    if (model) return one(SocketModel, src, gpa, two);
    return one(StreamsTransport, src, gpa, two);
}

fn one(comptime T: type, src: anytype, gpa: std.mem.Allocator, two: bool) !void {
    const result = if (two) sessions(T, src, gpa, false) else octets(T, src, gpa, false);
    result catch |err| {
        std.debug.print("http3-session over {s}: {t} ({s})\n", .{ @typeName(T), err, if (two) "sessions" else "octets" });
        return err;
    };
}

fn smithSession(_: void, smith: *testing.Smith) !void {
    try fuzzSession(testing.Smith, smith, testing.allocator);
}

test "fuzz: sessions over both transports" {
    try testing.fuzz({}, smithSession, .{});
}

test "fuzz driver: HTTP3_FUZZ (session)" {
    try driver.run(fuzzSession, .{ .prefix = "HTTP3_FUZZ", .name = "http3-session" });
}

test "fuzz harness: 600 seeds of the session, reaches every outcome" {
    counts = @splat(0);
    for (0..600) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        fuzzSession(driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("http3-session seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("never reached: {t}\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
