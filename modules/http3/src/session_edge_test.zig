// SPDX-License-Identifier: MIT
//! Edges of the session: what a peer can provoke, what a close or a lack of memory leaves.
const std = @import("std");
const testing = std.testing;
const transport = @import("transport.zig");
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("session_harness.zig");
const bound = @import("session_bound_test.zig");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const Harness = harness.Harness;
const StreamId = harness.StreamId;
const Field = harness.Field;
const field = harness.field;
const both = harness.both;
const get = harness.get;
const post = harness.post;
const ok = harness.ok;
const serverAlone = bound.serverAlone;
const rawRequest = bound.rawRequest;
const table_limits = bound.table_limits;
const Limits = session.Limits;
const Bytes = std.ArrayList(u8);
const gpa = testing.allocator;
const second = std.time.ns_per_s;

fn quiet(comptime T: type) T.Config {
    var c: T.Config = .{};
    if (@hasField(T.Config, "luck")) c.luck = false;
    return c;
}

fn message(out: *Bytes, fields: []const Field, body: ?[]const u8) ![]const u8 {
    out.clearRetainingCapacity();
    try harness.headersFrame(out, gpa, fields);
    if (body) |b| try harness.frameOf(out, gpa, 0x00, b);
    return out.items;
}

// ── requests the server gives up because of what the peer sent ──────────────

const Bad = enum { short, long, head, incomplete, trailers, big_trailers };

test "a request the server gives up counts as a cancellation, once" {
    inline for (both) |T| {
        const limits: Limits = .{ .resets = .{ .burst = 2, .per_second = 0 }, .max_field_section_size = 512 };
        for (std.enums.values(Bad)) |bad| {
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            const length = field("content-length", if (bad == .short) "5" else "1");
            switch (bad) {
                .short => _ = try message(&bytes, &(post ++ [_]Field{length}), null),
                .long => _ = try message(&bytes, &(post ++ [_]Field{length}), "ab"),
                .head => _ = try message(&bytes, &.{field(":method", "GET")}, null),
                .incomplete => {},
                .trailers => {
                    _ = try message(&bytes, &post, null);
                    try harness.headersFrame(&bytes, gpa, &.{field("connection", "close")});
                },
                .big_trailers => {
                    _ = try message(&bytes, &post, null);
                    const long: [600]u8 = @splat('v');
                    try harness.headersFrame(&bytes, gpa, &.{field("x-t", &long)});
                },
            }
            // The peer's own reset and stop of a stream given up are not a second cancellation.
            for ([_]usize{ 2, 3 }) |requests| {
                var h: Harness(T) = undefined;
                try serverAlone(T, &h, limits, quiet(T));
                defer h.deinit();
                for (0..requests) |_| {
                    const id = try rawRequest(T, &h, bytes.items, bad == .short or bad == .incomplete);
                    if (requests == 2) {
                        h.t(.client).reset(id, code.request_cancelled);
                        h.t(.client).stopSending(id, code.request_cancelled);
                        try h.run();
                    }
                    if (h.end(.server).code != null) break;
                }
                testing.expectEqual(if (requests == 2) null else @as(?u62, code.excessive_load), h.end(.server).code) catch |err| {
                    std.debug.print("{s} {t} {d}\n", .{ @typeName(T), bad, requests });
                    return err;
                };
            }
        }
    }
}

test "sections over the blocked octets count as cancellations" {
    inline for (both) |T| {
        var limits = table_limits;
        limits.resets = .{ .burst = 2, .per_second = 0 };
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, limits, .{ .stream_buffer = 64 * 1024, .connection_buffer = 1024 * 1024, .max_streams_bidi = 100 });
        defer h.deinit();
        var section: Bytes = .empty;
        defer section.deinit(gpa);
        // Required Insert Count 1, then a literal of 40000 octets.
        try section.appendSlice(gpa, "\x02\x00\x21x\x7f\xc1\xb7\x02");
        try section.appendNTimes(gpa, 'v', 40000);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.frameOf(&bytes, gpa, 0x01, section.items);
        _ = try rawRequest(T, &h, bytes.items, false);
        for (0..3) |i| {
            _ = try rawRequest(T, &h, bytes.items, false);
            try testing.expectEqual(if (i < 2) null else @as(?u62, code.excessive_load), h.end(.server).code);
        }
    }
}

test "a CONNECT that was refused has an answer with trailers" {
    var bad: usize = 0;
    inline for (both) |T| {
        const connect = [_]Field{ field(":method", "CONNECT"), field(":authority", "a.example:443") };
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = quiet(T) });
        defer h.deinit();
        const id = try h.ses(.client).request(h.t(.client), &connect, true, h.now);
        try h.run();
        const s = h.ses(.server);
        try s.sendHead(h.t(.server), id, &.{field(":status", "502")}, false, h.now);
        _ = try s.sendData(h.t(.server), id, "no", false, h.now);
        try s.sendTrailers(h.t(.server), id, &.{field("x-t", "1")}, h.now);
        try h.run();
        if (h.end(.client).code != null or !h.seen(.client, id).ended) bad += 1;
    }
    try testing.expectEqual(0, bad);
}

test "heads decoded after the peer closed are told, whatever its acknowledgments wait" {
    inline for (both) |T| {
        var limits = table_limits;
        limits.max_decoder_backlog = 64;
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, limits, .{ .stream_buffer = 64, .connection_buffer = if (T.caps.per_stream_backpressure) 8192 else 400, .max_streams_bidi = 1000 });
        defer h.deinit();
        _ = try h.uni(.client, "\x02" ++ bound.instructions);
        try h.run();
        h.end(.client).deaf = true;
        const s = h.ses(.server);
        const q = h.t(.server);
        for (0..400) |_| {
            if (s.own[2].buf.items.len - s.own[2].at >= 62) break;
            _ = try rawRequest(T, &h, bound.blocked_head, true);
        }
        try testing.expectEqual(null, h.end(.server).code);
        // Several requests, then the peer's close, all heard in one turn.
        for (0..4) |_| {
            const id = try h.open(.client, .bidi);
            _ = try h.t(.client).write(id, bound.blocked_head);
            h.finish(.client, id);
        }
        for (0..50) |_| _ = h.pair.step();
        while (q.event()) |e| s.handle(q, e, h.now);
        s.handle(q, .{ .closed = .{ .application = 0x100 } }, h.now);
        var heads: usize = 0;
        while (s.next(q, h.now)) |ev| switch (ev) {
            .head => |v| {
                var f = v.fields;
                f.deinit(gpa);
                heads += 1;
            },
            else => {},
        };
        // The model holds 400 octets of the peer at once: not all four arrive there.
        if (T == StreamsTransport) try testing.expectEqual(4, heads) else try testing.expect(heads != 0);
    }
}

test "after the session's own close nothing but closed is told" {
    inline for (both) |T| {
        var limits = table_limits;
        limits.max_decoder_backlog = 0;
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, limits, quiet(T));
        defer h.deinit();
        const encoder = try h.uni(.client, "\x02");
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const s = h.ses(.server);
        // Inserted without a turn between: the increment would be over the backlog on its own.
        s.limits.max_decoder_backlog = 4096;
        try h.write(.client, encoder, bound.instructions);
        try h.run();
        s.limits.max_decoder_backlog = 0;
        h.end(.server).log.clearRetainingCapacity();
        _ = try rawRequest(T, &h, bound.blocked_head, true);
        try testing.expectEqualStrings("closed ", h.end(.server).log.items);
    }
}

test "an answer already finished is not taken back by the reset of the request body" {
    inline for (both) |T| {
        var config = quiet(T);
        config.stream_buffer = 8192;
        config.connection_buffer = 32 * 1024;
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, config);
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &post, "part"), false);
        h.end(.client).deaf = true;
        const s = h.ses(.server);
        try s.sendHead(h.t(.server), id, &ok, false, h.now);
        const body: [3000]u8 = @splat('r');
        try testing.expectEqual(body.len, try s.sendData(h.t(.server), id, &body, true, h.now));
        for (0..5) |_| _ = h.pair.step();
        // The client saw the final status and stops its upload; it still wants the answer.
        h.t(.client).reset(id, code.no_error);
        try h.only(.server);
        h.end(.client).deaf = false;
        try h.run();
        const r = h.raw(.client, id);
        try testing.expectEqual(null, r.reset);
        try testing.expect(r.fin and r.octets.items.len > body.len);
        try testing.expectEqual(@as(?u62, code.no_error), h.seen(.server, id).reset);
        try testing.expectEqual(@as(usize, 0), s.live());
    }
}

test "an answer handed over in pieces is the same on the wire as one in a piece" {
    var body: [50_000]u8 = undefined;
    for (&body, 0..) |*b, i| b.* = @truncate(i % 251);
    const ends = [_]usize{ 1, 2012, 18_364, 34_716, 34_717, body.len };
    inline for (both) |T| {
        var config = quiet(T);
        config.stream_buffer = 9000;
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, config);
        defer h.deinit();
        const s = h.ses(.server);
        const q = h.t(.server);
        var ids: [2]StreamId = undefined;
        for (&ids, [_]bool{ false, true }) |*id, in_pieces| {
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            id.* = try rawRequest(T, &h, try message(&bytes, &get, null), true);
            try s.sendHead(q, id.*, &ok, false, h.now);
            var at: usize = 0;
            var piece: usize = 0;
            var calls: usize = 0;
            while (at < body.len) : (calls += 1) {
                if (calls == 1000) return error.PeerTakesNothing;
                const to = if (in_pieces) ends[piece] else body.len;
                at += try s.sendPart(q, id.*, body[at..to], body.len - to, to == body.len, h.now);
                if (at == to) piece += 1 else try h.run();
            }
            try h.run();
        }
        const whole = h.raw(.client, ids[0]);
        const pieces = h.raw(.client, ids[1]);
        try testing.expect(whole.fin and pieces.fin and whole.octets.items.len > body.len);
        try testing.expectEqualSlices(u8, whole.octets.items, pieces.octets.items);
    }
}

test "one readBody takes the DATA frames that are there" {
    inline for (both) |T| {
        var config = quiet(T);
        config.stream_buffer = 4096;
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, config);
        defer h.deinit();
        h.end(.server).read = false;
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        _ = try message(&bytes, &post, null);
        for (0..100) |i| try harness.frameOf(&bytes, gpa, 0x00, &.{@intCast(i)});
        try harness.headersFrame(&bytes, gpa, &.{field("x-t", "1")});
        const id = try rawRequest(T, &h, bytes.items, true);
        var out: [200]u8 = undefined;
        try testing.expectEqual(100, try h.ses(.server).readBody(h.t(.server), id, &out, h.now));
        for (out[0..100], 0..) |o, i| try testing.expectEqual(@as(u8, @intCast(i)), o);
        try h.run();
        try testing.expect(h.seen(.server, id).trailers and h.seen(.server, id).ended);
    }
}

const Write = enum { head, data, finish };

test "a write that says the stream is stopped ends the writing and tells it once" {
    inline for (both) |T| {
        for (std.enums.values(Write)) |how| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{ .resets = .{ .burst = 2, .per_second = 0 } }, quiet(T));
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            _ = try message(&bytes, &get, null);
            const s = h.ses(.server);
            const q = h.t(.server);
            for (0..3) |i| {
                const id = try rawRequest(T, &h, bytes.items, true);
                if (how != .head) try s.sendHead(q, id, &ok, false, h.now);
                try h.run();
                h.t(.client).stopSending(id, code.request_cancelled);
                // The octets arrive; the event is not taken before the application writes.
                for (0..20) |_| _ = h.pair.step();
                const before = h.end(.server).log.items.len;
                switch (how) {
                    .head => s.sendHead(q, id, &ok, false, h.now) catch |err| try testing.expectEqual(error.Stopped, err),
                    .data => try testing.expectError(error.Stopped, s.sendData(q, id, "x", false, h.now)),
                    .finish => try testing.expectError(error.Stopped, s.sendData(q, id, "", true, h.now)),
                }
                // Two of them are allowed, the third is one too many.
                if (i == 2) {
                    try h.run();
                    try testing.expectEqual(@as(?u62, code.excessive_load), h.end(.server).code);
                    break;
                }
                try testing.expectError(if (how == .finish) error.Finished else error.Stopped, s.sendData(q, id, "x", false, h.now));
                try h.run();
                try testing.expectEqual(1, std.mem.count(u8, h.end(.server).log.items[before..], "stopped "));
                try testing.expect(h.seen(.server, id).stopped != null);
                try testing.expectEqual(@as(usize, 0), s.live());
            }
        }
    }
}

test "a request stopped before it could be accepted leaves the session" {
    var failing: testing.FailingAllocator = .init(gpa, .{});
    var h: Harness(StreamsTransport) = undefined;
    try h.init(failing.allocator(), .{ .client = null, .session_gpa = gpa });
    defer h.deinit();
    _ = try h.control(.client);
    try h.run();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const first = try h.open(.client, .bidi);
    const id = try h.open(.client, .bidi);
    try h.write(.client, id, try message(&bytes, &get, null));
    h.finish(.client, id);
    h.t(.client).stopSending(id, code.request_cancelled);
    for (0..50) |_| _ = h.pair.step();
    const s = h.ses(.server);
    const q = h.t(.server);
    failing.fail_index = failing.alloc_index;
    while (q.event()) |e| s.handle(q, e, h.now);
    failing.fail_index = std.math.maxInt(usize);
    try testing.expect(failing.has_induced_failure);
    try h.run();
    try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
    s.sendHead(q, id, &ok, false, h.now) catch {};
    try testing.expectError(error.Stopped, s.sendData(q, id, "hello", true, h.now));
    try h.run();
    try h.wait(3600 * second);
    _ = first;
    try testing.expect(h.seen(.server, id).stopped != null);
    try testing.expectEqual(@as(usize, 0), s.live());
}

test "what was sent of our decoder stream is not kept" {
    const T = StreamsTransport;
    var h: Harness(T) = undefined;
    try serverAlone(T, &h, table_limits, .{ .stream_buffer = 64, .connection_buffer = 8192, .max_streams_bidi = 100_000 });
    defer h.deinit();
    _ = try h.uni(.client, "\x02" ++ bound.instructions);
    try h.run();
    h.end(.client).deaf = true;
    const s = h.ses(.server);
    // The client takes the decoder stream so that some octets always wait.
    var most: usize = 0;
    var waiting: usize = 0;
    for (0..3000) |_| {
        const id = try h.open(.client, .bidi);
        _ = try h.t(.client).write(id, bound.blocked_head);
        h.finish(.client, id);
        for (0..2) |_| _ = try h.turn();
        h.t(.server).reset(id, 0x100);
        s.abort(h.t(.server), id, 0x100);
        const o = &s.own[2];
        if (o.buf.items.len - o.at > 100) {
            var it = h.end(.client).raw.iterator();
            while (it.next()) |e| if (e.key_ptr.dir() == .uni and e.key_ptr.initiator() == .server) {
                const got = h.t(.client).peek(e.key_ptr.*) catch continue;
                h.t(.client).consume(e.key_ptr.*, @min(got.bytes.len, 60));
            };
        }
        if (s.sent_code != null) {
            break;
        }
        most = @max(most, o.buf.items.len);
        waiting = @max(waiting, o.buf.items.len - o.at);
    }
    try testing.expect(most <= 2 * waiting + 64);
}

test "a PRIORITY_UPDATE of a request that never had a head is forgotten" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null, .server = .{ .max_priority_updates = 3 }, .config = quiet(T) });
        defer h.deinit();
        const control = try h.control(.client);
        try h.run();
        var frame: Bytes = .empty;
        defer frame.deinit(gpa);
        for (0..3) |i| {
            frame.clearRetainingCapacity();
            try harness.frameOf(&frame, gpa, 0xf0700, &.{ @intCast(i * 4), 'u', '=', '1' });
            try h.write(.client, control, frame.items);
            try h.run();
            const id = try h.open(.client, .bidi);
            h.t(.client).reset(id, code.request_cancelled);
            try h.run();
        }
        try testing.expectEqual(@as(usize, 0), h.ses(.server).updates.items.len);
    }
}

test "one readBody stops where the content-length does" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, quiet(T));
        defer h.deinit();
        h.end(.server).read = false;
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        _ = try message(&bytes, &(post ++ [_]Field{field("content-length", "3")}), null);
        for ("abcd") |o| try harness.frameOf(&bytes, gpa, 0x00, &.{o});
        const id = try rawRequest(T, &h, bytes.items, false);
        var out: [8]u8 = undefined;
        try testing.expectEqual(3, try h.ses(.server).readBody(h.t(.server), id, &out, h.now));
        try h.run();
        try testing.expectEqual(@as(?u62, code.message_error), h.seen(.server, id).failed);
    }
}

test "a stop met by the payload of a frame whose header is out is told without its event" {
    inline for (both) |T| {
        var config = quiet(T);
        config.stream_buffer = 2048;
        config.connection_buffer = 4096;
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, config);
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &get, null), true);
        h.end(.client).deaf = true;
        const s = h.ses(.server);
        const q = h.t(.server);
        try s.sendHead(q, id, &ok, false, h.now);
        const body: [9000]u8 = @splat('r');
        const took = try s.sendData(q, id, &body, false, h.now);
        try testing.expect(took != 0 and took < body.len);
        try h.run();
        h.t(.client).stopSending(id, code.request_cancelled);
        for (0..20) |_| _ = h.pair.step();
        try testing.expectError(error.Stopped, s.sendData(q, id, body[took..], false, h.now));
        var told = false;
        while (s.next(q, h.now)) |event| {
            if (event == .stopped) told = true;
        }
        try testing.expect(told);
    }
}

test "a PRIORITY_UPDATE of a request that was rejected is forgotten" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null, .config = quiet(T) });
        defer h.deinit();
        const control = try h.control(.client);
        try h.run();
        h.ses(.server).shutdown(h.t(.server), .final);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.frameOf(&bytes, gpa, 0xf0700, "\x00u=1");
        try h.write(.client, control, bytes.items);
        try h.run();
        try testing.expectEqual(@as(usize, 1), h.ses(.server).updates.items.len);
        const id = try h.open(.client, .bidi);
        try h.write(.client, id, "\x01");
        try h.run();
        try testing.expectEqual(@as(?u62, code.request_rejected), h.raw(.client, id).reset);
        try testing.expectEqual(@as(usize, 0), h.ses(.server).updates.items.len);
    }
}

// ── HTTP datagrams (RFC 9297) ───────────────────────────────────────────────

const chat_fields = [_]Field{ field(":method", "CONNECT"), field(":protocol", "chat"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/c") };
const datagram_limits: Limits = .{ .datagrams = true, .connect_protocol = true };

/// A server with datagrams and a bare client whose SETTINGS are `settings`.
fn datagramServer(h: *Harness(StreamsTransport), settings: []const u8) !void {
    try h.init(gpa, .{ .client = null, .server = datagram_limits, .config = .{} });
    errdefer h.deinit();
    _ = try h.uni(.client, settings);
    h.t(.server).datagram_max = 60;
    try h.run();
}

/// SETTINGS_H3_DATAGRAM = 1, and none.
const takes_datagrams = "\x00\x04\x02\x33\x01";
const takes_none = "\x00\x04\x00";

test "a datagram is bound to its request, and goes out behind the head of the response" {
    var h: Harness(StreamsTransport) = undefined;
    try datagramServer(&h, takes_datagrams);
    defer h.deinit();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try rawRequest(StreamsTransport, &h, try message(&bytes, &chat_fields, null), false);
    const s = h.ses(.server);
    const q = h.t(.server);
    // Quarter stream id 0: this request. 5: a stream that may yet be opened; it waits for that, and here in vain.
    q.datagrams_in = &.{ "\x00one", "\x05lost", "\x00", "\x00two" };
    try h.run();
    try testing.expectEqualStrings("one||two|", h.seen(.server, id).datagrams.items);
    try testing.expectEqual(null, h.end(.server).closed);

    try testing.expectError(error.InvalidMessage, s.sendDatagram(q, id, "early"));
    try s.sendHead(q, id, &ok, false, h.now);
    try testing.expectEqual(59, s.maxDatagramSize(q, id).?);
    try s.sendDatagram(q, id, "pong");
    try testing.expectEqualStrings("\x00pong", q.datagram_out[0..q.datagram_out_len]);
    const long: [60]u8 = @splat('x');
    try testing.expectError(error.TooLarge, s.sendDatagram(q, id, &long));
    try testing.expectError(error.UnknownStream, s.sendDatagram(q, @fromBackingInt(16), "no"));
}

test "no datagram is sent to a peer that did not say it takes them" {
    var h: Harness(StreamsTransport) = undefined;
    try datagramServer(&h, takes_none);
    defer h.deinit();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try rawRequest(StreamsTransport, &h, try message(&bytes, &chat_fields, null), false);
    try h.ses(.server).sendHead(h.t(.server), id, &ok, false, h.now);
    try testing.expectError(error.Unsupported, h.ses(.server).sendDatagram(h.t(.server), id, "no"));
    try testing.expectEqual(0, h.t(.server).datagrams_sent);
}

test "datagrams that break the rules: the connection or the request ends" {
    for ([_]struct { datagram: []const u8, closes: u62 }{
        // No room for the quarter stream id.
        .{ .datagram = "", .closes = code.datagram_error },
        // A quarter stream id of 100: more streams than the peer may open.
        .{ .datagram = "\x40\x64", .closes = code.id_error },
        // The largest quarter stream id there is, and the first number above it.
        .{ .datagram = "\xcf\xff\xff\xff\xff\xff\xff\xff", .closes = code.id_error },
        .{ .datagram = "\xd0\x00\x00\x00\x00\x00\x00\x00", .closes = code.datagram_error },
        // The largest a varint holds is above the largest quarter stream id.
        .{ .datagram = "\xff\xff\xff\xff\xff\xff\xff\xff", .closes = code.datagram_error },
    }) |case| {
        var h: Harness(StreamsTransport) = undefined;
        try datagramServer(&h, takes_datagrams);
        defer h.deinit();
        const list: []const []const u8 = &.{case.datagram};
        h.t(.server).datagrams_in = list;
        try h.run();
        try testing.expectEqual(case.closes, h.end(.server).code.?);
    }
    // A request with a method that gives a datagram no meaning.
    var h: Harness(StreamsTransport) = undefined;
    try datagramServer(&h, takes_datagrams);
    defer h.deinit();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try rawRequest(StreamsTransport, &h, try message(&bytes, &post, null), false);
    h.t(.server).datagrams_in = &.{"\x00stray"};
    try h.run();
    try testing.expectEqual(code.datagram_error, h.seen(.server, id).failed.?);
    try testing.expectEqualStrings("", h.seen(.server, id).datagrams.items);
    try testing.expectEqual(null, h.end(.server).closed);
}

test "a write that finds the peer's stop before its event tells it, also at the end of a stream" {
    var h: Harness(StreamsTransport) = undefined;
    try h.init(gpa, .{ .client = null, .server = .{}, .config = .{ .stream_buffer = 2048 } });
    defer h.deinit();
    _ = try h.uni(.client, takes_none);
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try rawRequest(StreamsTransport, &h, try message(&bytes, &get, null), true);
    h.end(.client).deaf = true;
    const s = h.ses(.server);
    const q = h.t(.server);
    // More than there is credit for and the transport keeps: the rest waits in the session.
    const long: [8000]u8 = @splat('x');
    try s.sendHead(q, id, &(ok ++ .{field("x", &long)}), true, h.now);
    try h.run();
    h.t(.client).stopSending(id, code.request_cancelled);
    for (0..20) |_| _ = h.pair.step();
    // The stream is asked again, and what the transport says of the stop stays with it for now.
    s.handle(q, .{ .writable = id }, h.now);
    const event = s.next(q, h.now) orelse return error.NotTold;
    try testing.expectEqual(id, event.stopped.id);
    try testing.expectEqual(null, s.next(q, h.now));
    // It comes to nothing then.
    try h.run();
    try testing.expectEqual(null, h.seen(.server, id).stopped);
}

test "no datagram goes out for a request that has none, is finished, was stopped or was refused" {
    const refused = [_]Field{field(":status", "403")};
    for ([_]enum { finished, stopped, no_connect, refused }{ .finished, .stopped, .no_connect, .refused }) |how| {
        var h: Harness(StreamsTransport) = undefined;
        try datagramServer(&h, takes_datagrams);
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(StreamsTransport, &h, try message(&bytes, if (how == .no_connect) &post else &chat_fields, null), false);
        const s = h.ses(.server);
        const q = h.t(.server);
        try s.sendHead(q, id, if (how == .refused) &refused else &ok, false, h.now);
        switch (how) {
            .finished => _ = try s.sendData(q, id, "", true, h.now),
            .stopped => {
                h.t(.client).stopSending(id, code.request_cancelled);
                try h.run();
            },
            .no_connect, .refused => {},
        }
        const want: session.DatagramError = switch (how) {
            .finished => error.Finished,
            .stopped => error.Stopped,
            .no_connect, .refused => error.InvalidMessage,
        };
        try testing.expectError(want, s.sendDatagram(q, id, "no"));
        try testing.expectEqual(0, q.datagrams_sent);
    }
}

test "a client sends no datagram for a CONNECT that was refused" {
    for ([_][]const u8{ "200", "403" }) |status| {
        var h: Harness(StreamsTransport) = undefined;
        try h.init(gpa, .{ .client = datagram_limits, .server = datagram_limits, .config = .{} });
        defer h.deinit();
        h.t(.client).datagram_max = 60;
        try h.run();
        const s = h.ses(.client);
        const id = try s.request(h.t(.client), &chat_fields, false, h.now);
        try h.run();
        try h.ses(.server).sendHead(h.t(.server), id, &.{field(":status", status)}, false, h.now);
        try h.run();
        if (status[0] == '2') try s.sendDatagram(h.t(.client), id, "yes") else try testing.expectError(error.InvalidMessage, s.sendDatagram(h.t(.client), id, "no"));
    }
}

test "a datagram that is there before the head of its request is read is given to it, one after the request's end is not" {
    var h: Harness(StreamsTransport) = undefined;
    try datagramServer(&h, takes_datagrams);
    defer h.deinit();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try h.open(.client, .bidi);
    try h.write(.client, id, try message(&bytes, &chat_fields, null));
    // The octets are at the server, and its session has not been asked yet.
    for (0..20) |_| _ = h.pair.step();
    h.t(.server).datagrams_in = &.{"\x00early"};
    try h.run();
    try testing.expectEqualStrings("early|", h.seen(.server, id).datagrams.items);
    h.finish(.client, id);
    try h.run();
    try testing.expect(h.seen(.server, id).ended);
    h.t(.server).datagrams_in = &.{"\x00late"};
    try h.run();
    try testing.expectEqualStrings("early|", h.seen(.server, id).datagrams.items);
}

/// `datagramServer` with its own bounds for what comes ahead of a head.
fn aheadServer(h: *Harness(StreamsTransport), ahead: session.Ahead) !void {
    var limits = datagram_limits;
    limits.datagrams_ahead = ahead;
    try h.init(gpa, .{ .client = null, .server = limits, .config = .{} });
    errdefer h.deinit();
    _ = try h.uni(.client, takes_datagrams);
    h.t(.server).datagram_max = 60;
    try h.run();
}

test "a datagram that came before the stream of its request waits for the head, and is told before what came behind it" {
    var h: Harness(StreamsTransport) = undefined;
    try datagramServer(&h, takes_datagrams);
    defer h.deinit();
    const s = h.ses(.server);
    // Quarter stream ids 0 and 1: the first two requests, of which neither is there.
    h.t(.server).datagrams_in = &.{ "\x00a", "\x01other", "\x00b" };
    try h.run();
    try testing.expectEqual(3, s.ahead.items.len);
    try testing.expectEqual(7, s.ahead_octets);
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try h.open(.client, .bidi);
    try h.write(.client, id, try message(&bytes, &chat_fields, null));
    // The head and a datagram behind it are there in the same turn.
    for (0..20) |_| _ = h.pair.step();
    h.t(.server).datagrams_in = &.{"\x00c"};
    try h.run();
    try testing.expectEqualStrings("a|b|c|", h.seen(.server, id).datagrams.items);
    // The other request's waits on, and not for ever.
    try testing.expectEqual(1, s.ahead.items.len);
    try testing.expectEqual(5, s.ahead_octets);
    try h.wait(second);
    try testing.expectEqual(0, s.ahead.items.len);
    try testing.expectEqual(0, s.ahead_octets);
    const later = try rawRequest(StreamsTransport, &h, try message(&bytes, &chat_fields, null), false);
    try testing.expectEqualStrings("", h.seen(.server, later).datagrams.items);
    try testing.expectEqual(null, h.end(.server).closed);
}

test "datagrams ahead of two requests go to each its own, in the order they came" {
    var h: Harness(StreamsTransport) = undefined;
    try datagramServer(&h, takes_datagrams);
    defer h.deinit();
    const s = h.ses(.server);
    // Quarter stream id 1 is the second request: stream 4.
    h.t(.server).datagrams_in = &.{ "\x01y", "\x00x", "\x01z" };
    try h.run();
    try testing.expectEqual(3, s.ahead.items.len);
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const first = try rawRequest(StreamsTransport, &h, try message(&bytes, &chat_fields, null), false);
    try testing.expectEqualStrings("x|", h.seen(.server, first).datagrams.items);
    try testing.expectEqual(2, s.ahead.items.len);
    try testing.expectEqual(2, s.ahead_octets);
    const next = try rawRequest(StreamsTransport, &h, try message(&bytes, &chat_fields, null), false);
    try testing.expectEqual(@as(u62, 4), @backingInt(next));
    try testing.expectEqualStrings("y|z|", h.seen(.server, next).datagrams.items);
    try testing.expectEqualStrings("x|", h.seen(.server, first).datagrams.items);
    try testing.expectEqual(0, s.ahead.items.len);
    try testing.expectEqual(0, s.ahead_octets);
    try testing.expectEqual(null, h.end(.server).closed);
}

test "a datagram ahead of its head is kept for as long as the bound says, and no longer" {
    const wait = 100 * std.time.ns_per_ms;
    for ([_]struct { after: u64, given: []const u8 }{
        .{ .after = wait, .given = "x|" },
        .{ .after = wait + 1, .given = "" },
    }) |case| {
        var h: Harness(StreamsTransport) = undefined;
        try aheadServer(&h, .{ .wait = wait });
        defer h.deinit();
        h.t(.server).datagrams_in = &.{"\x00x"};
        // The clock stands while the server alone is served.
        try h.only(.server);
        try testing.expectEqual(1, h.ses(.server).ahead.items.len);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try h.open(.client, .bidi);
        try h.write(.client, id, try message(&bytes, &chat_fields, null));
        h.now += case.after;
        try h.only(.server);
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
        try testing.expectEqualStrings(case.given, h.seen(.server, id).datagrams.items);
        try testing.expectEqual(0, h.ses(.server).ahead.items.len);
    }
}

test "datagrams ahead of their heads are bounded in number and in octets: the oldest go, and one that is too long itself" {
    var h: Harness(StreamsTransport) = undefined;
    try aheadServer(&h, .{ .count = 2, .octets = 10 });
    defer h.deinit();
    const s = h.ses(.server);
    const q = h.t(.server);
    // The third is one too many: the first goes.
    q.datagrams_in = &.{ "\x00one", "\x00two", "\x00three" };
    try h.run();
    try testing.expectEqual(2, s.ahead.items.len);
    try testing.expectEqual(8, s.ahead_octets);
    // Six octets beside the eight are too many: both go, and with them the count is no matter.
    q.datagrams_in = &.{"\x00123456"};
    try h.run();
    try testing.expectEqual(1, s.ahead.items.len);
    try testing.expectEqual(6, s.ahead_octets);
    // Eleven never fit, and nothing goes for them; ten fit beside nothing, so the one kept goes.
    q.datagrams_in = &.{"\x0012345678901"};
    try h.run();
    try testing.expectEqual(1, s.ahead.items.len);
    try testing.expectEqual(6, s.ahead_octets);
    q.datagrams_in = &.{"\x000123456789"};
    try h.run();
    try testing.expectEqual(1, s.ahead.items.len);
    try testing.expectEqual(10, s.ahead_octets);
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try rawRequest(StreamsTransport, &h, try message(&bytes, &chat_fields, null), false);
    try testing.expectEqualStrings("0123456789|", h.seen(.server, id).datagrams.items);

    // With a count of none they are dropped, as before there was a wait.
    var none: Harness(StreamsTransport) = undefined;
    try aheadServer(&none, .{ .count = 0 });
    defer none.deinit();
    none.t(.server).datagrams_in = &.{"\x00x"};
    try none.run();
    try testing.expectEqual(0, none.ses(.server).ahead.items.len);
    const lone = try rawRequest(StreamsTransport, &none, try message(&bytes, &chat_fields, null), false);
    try testing.expectEqualStrings("", none.seen(.server, lone).datagrams.items);
}

test "a datagram ahead of a request that takes none ends it; one ahead of a request that was given up goes; a client keeps none" {
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    {
        var h: Harness(StreamsTransport) = undefined;
        try datagramServer(&h, takes_datagrams);
        defer h.deinit();
        h.t(.server).datagrams_in = &.{"\x00stray"};
        try h.run();
        const id = try rawRequest(StreamsTransport, &h, try message(&bytes, &post, null), false);
        try testing.expectEqual(code.datagram_error, h.seen(.server, id).failed.?);
        try testing.expectEqualStrings("", h.seen(.server, id).datagrams.items);
        try testing.expectEqual(0, h.ses(.server).ahead.items.len);
        try testing.expectEqual(null, h.end(.server).closed);
    }
    {
        var h: Harness(StreamsTransport) = undefined;
        try datagramServer(&h, takes_datagrams);
        defer h.deinit();
        h.t(.server).datagrams_in = &.{"\x00x"};
        try h.run();
        // Two octets of a head, and then the client gives the request up.
        const id = try h.open(.client, .bidi);
        const whole = try message(&bytes, &chat_fields, null);
        try h.write(.client, id, whole[0..2]);
        try h.run();
        try testing.expectEqual(1, h.ses(.server).ahead.items.len);
        h.t(.client).reset(id, code.request_cancelled);
        try h.run();
        try testing.expectEqual(0, h.ses(.server).ahead.items.len);
        try testing.expectEqual(0, h.ses(.server).ahead_octets);
    }
    {
        // A client opens its requests itself: a datagram for one it has not sent is for nothing.
        var h: Harness(StreamsTransport) = undefined;
        try h.init(gpa, .{ .client = datagram_limits, .server = datagram_limits, .config = .{} });
        defer h.deinit();
        try h.run();
        h.t(.client).datagrams_in = &.{"\x00x"};
        try h.run();
        try testing.expectEqual(0, h.ses(.client).ahead.items.len);
        const id = try h.ses(.client).request(h.t(.client), &chat_fields, false, h.now);
        try h.run();
        try testing.expectEqualStrings("", h.seen(.client, id).datagrams.items);
    }
}

test "a field section at the size decoded from the stack, one octet below and above it, whole and in two pieces" {
    // 1,024 octets of a section that comes in one piece are copied to the stack and decoded there.
    const value: [1400]u8 = @splat('x');
    inline for (both) |T| {
        for ([_]usize{ 1023, 1024, 1025 }) |want| for ([_]bool{ false, true }) |cut| {
            var config = quiet(T);
            config.stream_buffer = 4096;
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{}, config);
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            // The value is coded with 7 bits an octet, so one of these lengths gives the section wanted.
            // Three octets are the head of the frame.
            const len = for (want - 200..value.len) |n| {
                const m = try message(&bytes, &(get ++ [_]Field{field("x-long", value[0..n])}), null);
                if (m.len - 3 == want) break n;
            } else return error.NoSuchSection;
            try testing.expectEqual(@as(u8, 0x01), bytes.items[0]);
            try testing.expectEqual(want, std.mem.readInt(u16, bytes.items[1..3], .big) & 0x3fff);

            const id = try h.open(.client, .bidi);
            if (cut) {
                try h.write(.client, id, bytes.items[0..600]);
                try h.run();
                try testing.expectEqual(@as(u32, 0), h.seen(.server, id).heads);
                try h.write(.client, id, bytes.items[600..]);
            } else {
                try h.write(.client, id, bytes.items);
            }
            h.finish(.client, id);
            try h.run();
            const seen = h.seen(.server, id);
            try testing.expectEqual(@as(u32, 1), seen.heads);
            try testing.expect(seen.ended);
            const tail = "x-long: ";
            try testing.expect(std.mem.endsWith(u8, seen.fields.items[0 .. seen.fields.items.len - len - 1], tail));
            try testing.expectEqualStrings(value[0..len], seen.fields.items[seen.fields.items.len - len - 1 ..][0..len]);
            try testing.expectEqual(@as(u8, '\n'), seen.fields.items[seen.fields.items.len - 1]);
        };
    }
}
