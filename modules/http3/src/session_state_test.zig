// SPDX-License-Identifier: MIT

//! Test only: what the session keeps, what it drops and when. Refused early data, a stream or a
//! connection that ends, the clocks, and what a call leaves for `next`.

const std = @import("std");
const testing = std.testing;
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("session_harness.zig");
const bound = @import("session_bound_test.zig");
const SocketModel = @import("socket_model.zig").SocketModel;
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const Harness = harness.Harness;
const Field = harness.Field;
const StreamId = harness.StreamId;
const field = harness.field;
const both = harness.both;
const get = harness.get;
const post = harness.post;
const ok = harness.ok;
const Limits = session.Limits;
const Bytes = std.ArrayList(u8);
const gpa = testing.allocator;
const second = std.time.ns_per_s;

const serverAlone = bound.serverAlone;
const rawRequest = bound.rawRequest;
const table_limits = bound.table_limits;
const blocked_head = bound.blocked_head;
const instructions = bound.instructions;
const Counting = bound.Counting;

/// A HEADERS frame and, when `body` is not null, a DATA frame behind it.
fn message(out: *Bytes, fields: []const Field, body: ?[]const u8) ![]const u8 {
    out.clearRetainingCapacity();
    try harness.headersFrame(out, gpa, fields);
    if (body) |b| try harness.frameOf(out, gpa, 0x00, b);
    return out.items;
}

/// Sends until the transport takes no more. Says how much it took.
fn fill(comptime T: type, h: *Harness(T), side: harness.Side, id: StreamId) !usize {
    const chunk: [4096]u8 = @splat('z');
    var total: usize = 0;
    for (0..1000) |_| {
        const n = try h.ses(side).sendData(h.t(side), id, &chunk, false, h.now);
        total += n;
        if (n < chunk.len) return total;
    }
    return error.NeverBlocks;
}

const small: struct { stream: u32 = 2048, connection: u32 = 16 * 1024 } = .{};

fn narrow(comptime T: type) T.Config {
    var c: T.Config = .{ .stream_buffer = small.stream, .connection_buffer = small.connection };
    if (@hasField(T.Config, "luck")) c.luck = false;
    return c;
}

/// Nothing refused by chance: for the tests that count octets or turns.
fn quiet(comptime T: type) T.Config {
    var c: T.Config = .{};
    if (@hasField(T.Config, "luck")) c.luck = false;
    return c;
}

/// Sends until the peer's windows and our own buffer are full and stay so.
fn clog(comptime T: type, h: *Harness(T), side: harness.Side, id: StreamId) !void {
    for (0..1000) |_| {
        const n = try fill(T, h, side, id);
        try h.run();
        if (n == 0) return;
    }
    return error.NeverClogs;
}

/// A server whose answer to a bare client is stuck: the client reads nothing.
fn stuckAnswer(comptime T: type, h: *Harness(T), limits: Limits, session_gpa: ?std.mem.Allocator, bytes: *Bytes) !StreamId {
    try h.init(gpa, .{ .client = null, .server = limits, .session_gpa = session_gpa, .config = narrow(T) });
    _ = try h.control(.client);
    try h.run();
    h.end(.server).read = false;
    h.end(.client).deaf = true;
    const id = try rawRequest(T, h, try message(bytes, &post, null), false);
    try h.ses(.server).sendHead(h.t(.server), id, &ok, false, h.now);
    try clog(T, h, .server, id);
    return id;
}

// ── refused early data ──────────────────────────────────────────────────────

/// SETTINGS with a table of 4096 and 16 blocked streams.
const table_settings = "\x00\x04\x05\x01\x50\x00\x07\x10";

test "refused early data: nothing of the first connection is left" {
    inline for (both) |T| {
        // What is half read when the rejection comes: a frame header, or a frame's payload.
        for ([_][]const u8{ "\x07", "\x07\x03\x01\x00" }) |half| {
            var first: Harness(T) = undefined;
            var config = quiet(T);
            config.max_streams_uni = 8;
            try first.init(gpa, .{ .client = table_limits, .server = null, .config = config });
            defer first.deinit();
            const c = first.ses(.client);
            const q = first.t(.client);
            const one = try c.request(q, &(get ++ [_]Field{field("x-a", "one value")}), false, first.now);
            try first.run();
            // Of a type that is not complete yet; its stream has the number our peer's control
            // stream will have on the next connection.
            _ = try first.uni(.server, "\x40");
            const control = try first.uni(.server, table_settings);
            _ = try first.uni(.server, "\x02" ++ instructions);
            _ = try first.uni(.server, "\x03");
            try first.run();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            var answer: [6000]u8 = @splat('r');
            try first.write(.server, one, try message(&bytes, &ok, &answer));
            // The client takes its events, so the second request uses the table the peer offered,
            // and reads nothing while it has something to send.
            first.end(.client).read = false;
            try first.run();
            _ = try c.request(q, &(get ++ [_]Field{field("x-a", "one value")}), false, first.now);
            _ = try fill(T, &first, .client, one);
            try first.run();
            // A GOAWAY that leaves both requests standing, then the half.
            try first.write(.server, control, "\x07\x01\x08");
            try first.write(.server, control, half);
            try first.run();
            try testing.expect(c.live() == 2);
            try testing.expectEqual(@as(?u62, null), first.end(.client).code);
            c.shutdown(q, .final);

            c.handle(q, .early_data_rejected, first.now);
            try testing.expectEqual(@as(usize, 0), c.live());
            try testing.expectEqual(@as(usize, 0), c.heldOctets());

            // The same session over a connection of which nothing is known.
            var again: Harness(T) = undefined;
            try again.init(gpa, .{ .client = null, .server = table_limits });
            defer again.deinit();
            again.ends[0].session = first.ends[0].session;
            first.ends[0].session = null;
            const n = again.ses(.client);
            try again.run();
            try testing.expect(again.end(.client).rejected);
            try testing.expect(again.end(.client).settings != null);
            try testing.expectEqual(@as(?u62, null), again.end(.client).goaway);
            const fields = get ++ [_]Field{field("x-a", "one value")};
            for (0..2) |_| {
                const id = try n.request(again.t(.client), &fields, true, again.now);
                try again.run();
                try testing.expectEqualStrings(":method: GET\n:scheme: https\n:authority: a.example\n:path: /\nx-a: one value\n", again.seen(.server, id).fields.items);
                try again.ses(.server).sendHead(again.t(.server), id, &(ok ++ [_]Field{field("x-b", "from the server")}), true, again.now);
                try again.run();
                try testing.expectEqualStrings(":status: 200\nx-b: from the server\n", again.seen(.client, id).fields.items);
            }
            try testing.expectEqual(null, again.end(.client).code);
            try testing.expectEqual(null, again.end(.server).code);
            // The GOAWAY of the first connection went with it, and a new one is sent.
            try testing.expectEqual(@as(?u62, null), again.end(.server).goaway);
            n.shutdown(again.t(.client), .final);
            try again.run();
            try testing.expectEqual(@as(?u62, 0), again.end(.server).goaway);
        }
    }
}

test "refused early data: what was not told yet is not told, what was not sent is not sent" {
    inline for (both) |T| {
        var first: Harness(T) = undefined;
        try first.init(gpa, .{ .server = null });
        defer first.deinit();
        const c = first.ses(.client);
        const q = first.t(.client);
        try first.run();
        _ = try first.uni(.server, "\x00\x04\x00\x07\x01\x00");
        for (0..50) |_| _ = first.pair.step();
        while (q.event()) |e| c.handle(q, e, first.now);
        c.handle(q, .{ .streams_available = .bidi }, first.now);
        // SETTINGS first; GOAWAY and `can_request` wait their turn.
        try testing.expectEqualStrings("settings", @tagName(c.next(q, first.now).?));
        c.handle(q, .early_data_rejected, first.now);
        try testing.expectEqualStrings("early_data_rejected", @tagName(c.next(q, first.now).?));
        try testing.expectEqual(null, c.next(q, first.now));

        // A GOAWAY that found no stream to leave on goes with the connection too.
        var late: Harness(T) = undefined;
        try late.init(gpa, .{ .client = .{}, .server = null, .config = .{ .limits_at_handshake = true } });
        defer late.deinit();
        late.ses(.client).shutdown(late.t(.client), .final);
        late.ses(.client).handle(late.t(.client), .early_data_rejected, late.now);
        late.pair.completeHandshake();
        try late.run();
        for (late.end(.server).raw.values()) |r| {
            if (r.octets.items.len != 0 and r.octets.items[0] == 0x00)
                try testing.expectEqual(null, std.mem.find(u8, r.octets.items, "\x07\x01\x00"));
        }
    }
}

test "a session let go in the middle of its work frees what it holds" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        var limits = table_limits;
        limits.max_field_section_size = 4000;
        try serverAlone(T, &h, limits, narrow(T));
        defer h.deinit();
        const s = h.ses(.server);
        const q = h.t(.server);
        // An answer that the peer does not take, and a body that waits for it.
        h.end(.client).deaf = true;
        h.end(.server).read = false;
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const open = try rawRequest(T, &h, try message(&bytes, &post, null), false);
        try s.sendHead(q, open, &ok, false, h.now);
        try clog(T, &h, .server, open);
        try h.write(.client, open, "\x00\x05waits");
        try h.run();
        // Two sections that one instruction unblocks; only the first is told.
        const encoder = try h.uni(.client, "\x02");
        _ = try rawRequest(T, &h, blocked_head, false);
        _ = try rawRequest(T, &h, blocked_head, false);
        _ = try h.t(.client).write(encoder, instructions);
        for (0..50) |_| _ = h.pair.step();
        while (q.event()) |e| s.handle(q, e, h.now);
        var first = s.next(q, h.now).?;
        while (first != .head) first = s.next(q, h.now).?;
        first.head.fields.deinit(gpa);
        try testing.expect(s.heldOctets() > 0);
        try testing.expect(s.live() == 3);
    }
}

// ── the end of the connection ───────────────────────────────────────────────

test "our close is the close that is told" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        try h.run();
        const s = h.ses(.server);
        const q = h.t(.server);
        s.close(q, 0x1234);
        s.close(q, code.no_error);
        s.handle(q, .{ .closed = .{ .transport = 1 } }, h.now);
        const told = s.next(q, h.now).?.closed;
        try testing.expectEqual(.local, std.meta.activeTag(told.cause));
        try testing.expectEqual(@as(?u62, 0x1234), told.code);
        try testing.expectEqual(null, s.next(q, h.now));
        try testing.expectEqual(null, s.nextDeadline(h.now));
    }
}

test "after a close of ours, nothing else is told" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null });
        defer h.deinit();
        // Two SETTINGS at once: the first is never reported, the second is the end.
        _ = try h.uni(.client, "\x00\x04\x00\x04\x00");
        try h.run();
        try testing.expectEqual(@as(?u62, code.frame_unexpected), h.end(.server).code);
        try testing.expectEqualStrings("closed ", h.end(.server).log.items);
    }
}

test "a close tells what became of each request" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = narrow(T) });
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        // One with its request still open, one whose answer the client leaves unread.
        const open = try c.request(h.t(.client), &post, false, h.now);
        const unread = try c.request(h.t(.client), &get, true, h.now);
        try h.run();
        h.end(.client).read = false;
        try s.sendHead(h.t(.server), unread, &ok, false, h.now);
        _ = try s.sendData(h.t(.server), unread, "unread", true, h.now);
        try h.run();
        const bodies = std.mem.count(u8, h.end(.client).log.items, "body ");
        try testing.expectEqual(@as(usize, 1), bodies);
        // The GOAWAY travels with the close.
        s.shutdown(h.t(.server), .final);
        for (0..50) |_| _ = h.pair.step();
        h.t(.server).close(code.no_error, "");
        try h.run();
        try testing.expect(h.end(.client).goaway != null);
        // No clock runs on a connection that is gone.
        try testing.expectEqual(null, c.nextDeadline(h.now));
        // Without an answer and with no more to come.
        try testing.expect(h.seen(.client, open).failed != null);
        // What is unread is announced once more.
        try testing.expectEqual(@as(usize, 2), std.mem.count(u8, h.end(.client).log.items, "body "));
        var buf: [32]u8 = undefined;
        const n = try c.readBody(h.t(.client), unread, &buf, h.now);
        try testing.expectEqualStrings("unread", buf[0..n]);
        try h.run();
        try testing.expect(h.seen(.client, unread).ended);
        try testing.expectEqual(@as(usize, 0), c.live());
        try testing.expectError(error.Closed, c.request(h.t(.client), &get, true, h.now));
    }
}

test "a close cuts a section that still waits for its table" {
    inline for (both) |T| {
        // Nothing, or more than a stream may hold, arriving with the close.
        for ([_]usize{ 0, 500 }) |behind| {
            var h: Harness(T) = undefined;
            var limits = table_limits;
            limits.max_held_stream = 64;
            try serverAlone(T, &h, limits, .{});
            defer h.deinit();
            // Trailers that wait; the stream is one the application knows.
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            _ = try message(&bytes, &post, null);
            try harness.frameOf(&bytes, gpa, 0x01, "\x02\x00\x80");
            const id = try rawRequest(T, &h, bytes.items, false);
            const more: [500]u8 = @splat('m');
            _ = try h.t(.client).write(id, more[0..behind]);
            for (0..50) |_| _ = h.pair.step();
            h.t(.client).close(code.no_error, "");
            try h.run();
            try testing.expectEqual(@as(?u62, code.request_cancelled), h.seen(.server, id).failed);
            try testing.expectEqual(null, h.seen(.server, id).abandoned);
            try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
        }
    }
}

// ── what waits outside the transport ────────────────────────────────────────

test "a reader with nothing to send leaves the body in the transport" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = narrow(T) });
        defer h.deinit();
        h.end(.server).read = false;
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        _ = try fill(T, &h, .client, id);
        try h.run();
        try testing.expectEqual(@as(usize, 0), h.ses(.server).heldOctets());
        try testing.expectEqual(null, h.seen(.server, id).abandoned);
    }
}

test "while an answer is stuck, a body up to the bound is held, one octet more is not" {
    // A transport that cannot slow one stream alone: the bound is where reading is given up.
    for ([_]u32{ 1003, 1002 }) |limit| {
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        var h: Harness(SocketModel) = undefined;
        const id = try stuckAnswer(SocketModel, &h, .{ .max_held_stream = limit }, null, &bytes);
        defer h.deinit();
        // One DATA frame of 1000 octets is 1003 on the stream.
        bytes.clearRetainingCapacity();
        try harness.frameOf(&bytes, gpa, 0x00, &@as([1000]u8, @splat('b')));
        try h.write(.client, id, bytes.items);
        try h.run();
        if (limit == 1003) {
            try testing.expectEqual(null, h.seen(.server, id).abandoned);
            // The header of the frame is read, its payload held.
            try testing.expectEqual(@as(usize, 1000), h.ses(.server).heldOctets());
        } else {
            try testing.expectEqual(@as(?u62, code.excessive_load), h.seen(.server, id).abandoned);
            try testing.expectEqual(@as(usize, 0), h.ses(.server).heldOctets());
        }
    }
}

test "a body taken aside is read after the peer's close, and our own close gives it back" {
    inline for (both) |T| for ([_]harness.Side{ .client, .server }) |who| {
        var counting: Counting = .{ .inner = gpa };
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        var h: Harness(T) = undefined;
        const id = try stuckAnswer(T, &h, .{ .max_held_stream = 8 * 1024 }, counting.allocator(), &bytes);
        defer h.deinit();
        const s = h.ses(.server);
        const q = h.t(.server);
        bytes.clearRetainingCapacity();
        try harness.frameOf(&bytes, gpa, 0x00, &@as([1000]u8, @splat('b')));
        try h.write(.client, id, bytes.items);
        try h.run();
        try testing.expectEqual(@as(usize, 1000), s.heldOctets());
        const before = counting.held;
        if (who == .client) h.t(.client).close(code.no_error, "") else s.close(q, code.no_error);
        try h.run();
        var out: [2000]u8 = undefined;
        if (who == .client) {
            try testing.expectEqual(@as(usize, 1000), try s.readBody(q, id, &out, h.now));
        } else {
            // Nobody reads any more, and the connection may be kept long.
            try testing.expectEqual(@as(usize, 0), s.heldOctets());
            try testing.expect(counting.held + 1000 <= before);
        }
    };
}

test "a transport keeps the code of its first close, and one after the peer's only drops what was not read" {
    for ([_]bool{ false, true }) |peer_first| {
        var h: Harness(StreamsTransport) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        h.end(.server).read = false;
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        _ = try h.ses(.client).sendData(h.t(.client), id, "unread", false, h.now);
        try h.run();
        const t = h.t(.server);
        if (peer_first) {
            h.t(.client).close(code.no_error, "");
            try h.run();
            try testing.expect((try t.peek(id)).bytes.len != 0);
            t.close(code.internal_error, "");
            try testing.expectEqual(null, t.close_code);
            try testing.expectError(error.UnknownStream, t.peek(id));
        } else {
            t.close(code.internal_error, "");
            t.close(code.no_error, "");
            try testing.expectEqual(@as(?u62, code.internal_error), t.close_code);
        }
    }
}

test "a body read in small steps while the answer is stuck costs no more than it holds" {
    inline for (both) |T| {
        var counting: Counting = .{ .inner = gpa };
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        var h: Harness(T) = undefined;
        const id = try stuckAnswer(T, &h, .{ .max_held_stream = 8 * 1024 }, counting.allocator(), &bytes);
        defer h.deinit();
        const s = h.ses(.server);
        const q = h.t(.server);
        try h.run();
        const idle = counting.held;
        // 200 times 1000 octets in, 1000 out: what is held stays between the two.
        var part: [1000]u8 = @splat('c');
        var out: [999]u8 = undefined;
        var read: usize = 0;
        for (0..200) |_| {
            bytes.clearRetainingCapacity();
            try harness.frameOf(&bytes, gpa, 0x00, &part);
            try h.write(.client, id, bytes.items);
            try h.run();
            // All but 4 octets of what a frame takes, so that what is held never runs out.
            var got: usize = 0;
            for (0..3) |_| {
                got += try s.readBody(q, id, out[0 .. out.len - got], h.now);
                if (got == out.len) break;
                try h.run();
            }
            read += got;
        }
        try testing.expect(read > 100_000);
        try testing.expectEqual(null, h.seen(.server, id).abandoned);
        try testing.expect(counting.held < idle + 32 * 1024);
        // Drained, the buffer goes back.
        for (0..100) |_| {
            try h.run();
            while (try s.readBody(q, id, &out, h.now) != 0) {}
        }
        try testing.expectEqual(@as(usize, 0), s.heldOctets());
        try testing.expect(counting.held < idle + 2048);
        // And what waited unread, once it is read.
        var frames: [6000]u8 = @splat('c');
        bytes.clearRetainingCapacity();
        try harness.frameOf(&bytes, gpa, 0x00, &frames);
        try h.write(.client, id, bytes.items);
        try h.run();
        try testing.expect(counting.held > idle + 4000);
        while (try s.readBody(q, id, &out, h.now) != 0) {}
        try testing.expect(counting.held < idle + 2048);
    }
}

test "giving a stream up gives back what it held" {
    inline for (both) |T| {
        var counting: Counting = .{ .inner = gpa };
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        var h: Harness(T) = undefined;
        const id = try stuckAnswer(T, &h, .{ .max_held_stream = 8 * 1024 }, counting.allocator(), &bytes);
        defer h.deinit();
        const s = h.ses(.server);
        const q = h.t(.server);
        var body: [1500]u8 = @splat('c');
        bytes.clearRetainingCapacity();
        try harness.frameOf(&bytes, gpa, 0x00, &body);
        try h.write(.client, id, bytes.items);
        try h.run();
        var out: [100]u8 = undefined;
        try testing.expectEqual(out.len, try s.readBody(q, id, &out, h.now));
        try testing.expect(s.heldOctets() > 0);
        const before = counting.held;
        s.stopBody(q, id, code.no_error);
        try testing.expectEqual(@as(usize, 0), s.heldOctets());
        try testing.expect(counting.held + body.len <= before);
        try testing.expectEqual(@as(usize, 0), try s.readBody(q, id, &out, h.now));
    }
}

test "a partial section is given back with the reading side" {
    inline for (both) |T| {
        var counting: Counting = .{ .inner = gpa };
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null, .session_gpa = counting.allocator() });
        defer h.deinit();
        _ = try h.control(.client);
        try h.run();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        _ = try message(&bytes, &post, null);
        // Trailers of 40000 octets of which 20000 come.
        try bytes.appendSlice(gpa, "\x01\x80\x00\x9c\x40");
        try bytes.appendSlice(gpa, &@as([20_000]u8, @splat(0)));
        const id = try rawRequest(T, &h, bytes.items, false);
        const before = counting.held;
        h.ses(.server).stopBody(h.t(.server), id, code.no_error);
        try testing.expect(counting.held + 20_000 <= before);
        try testing.expectEqual(@as(usize, 1), h.ses(.server).live());
    }
}

test "a stopped answer holds nothing of what the request goes on to send" {
    inline for (both) |T| {
        // With the head stuck and the end behind it, and with a body stuck.
        for ([_]bool{ true, false }) |end| {
            // Only a window of the peer's holds a head back.
            if (end and !T.caps.per_stream_backpressure) continue;
            var h: Harness(T) = undefined;
            var config = narrow(T);
            config.stream_buffer = if (end) 16 else 2048;
            try h.init(gpa, .{ .config = config });
            defer h.deinit();
            h.end(.client).read = false;
            h.end(.server).read = false;
            const c = h.ses(.client);
            const s = h.ses(.server);
            const id = try c.request(h.t(.client), &post, false, h.now);
            try h.run();
            try s.sendHead(h.t(.server), id, &(ok ++ [_]Field{field("x-long", "0123456789012345678901234567890123456789")}), end, h.now);
            if (!end) _ = try fill(T, &h, .server, id);
            c.stopBody(h.t(.client), id, code.request_cancelled);
            try h.run();
            try testing.expectEqual(@as(?u62, code.request_cancelled), h.seen(.server, id).stopped);
            _ = c.sendData(h.t(.client), id, &@as([1000]u8, @splat('d')), false, h.now) catch 0;
            try h.run();
            try testing.expectEqual(@as(usize, 0), s.heldOctets());
            const refusal = if (end) error.Finished else error.Stopped;
            try testing.expectError(refusal, s.sendData(h.t(.server), id, "x", false, h.now));
            try testing.expectError(refusal, s.sendTrailers(h.t(.server), id, &.{}, h.now));
        }
    }
}

test "an answer refused by the peer refuses the calls that would write it" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        const id = try c.request(h.t(.client), &post, false, h.now);
        try h.run();
        try testing.expectError(error.InvalidMessage, s.sendTrailers(h.t(.server), id, &.{}, h.now));
        c.stopBody(h.t(.client), id, code.request_cancelled);
        try h.run();
        try testing.expectError(error.Stopped, s.sendHead(h.t(.server), id, &ok, false, h.now));
    }
}

test "a blocked head with more behind it than a stream may hold is refused unseen" {
    var h: Harness(SocketModel) = undefined;
    var limits = table_limits;
    limits.max_held_stream = 100;
    try serverAlone(SocketModel, &h, limits, narrow(SocketModel));
    defer h.deinit();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    try bytes.appendSlice(gpa, blocked_head);
    try harness.frameOf(&bytes, gpa, 0x00, &@as([500]u8, @splat('e')));
    const id = try rawRequest(SocketModel, &h, bytes.items, false);
    try testing.expectEqual(@as(?u62, code.excessive_load), h.raw(.client, id).reset);
    // Nothing of a request without a head reaches the application.
    try testing.expectEqualStrings("settings ", h.end(.server).log.items);
}

test "a section found to wait takes the rest of its stream aside at once" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, narrow(T));
        defer h.deinit();
        const s = h.ses(.server);
        const q = h.t(.server);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try bytes.appendSlice(gpa, blocked_head);
        try harness.frameOf(&bytes, gpa, 0x00, &@as([500]u8, @splat('f')));
        const id = try h.open(.client, .bidi);
        try testing.expectEqual(bytes.items.len, try h.t(.client).write(id, bytes.items));
        for (0..50) |_| _ = h.pair.step();
        while (q.event()) |e| s.handle(q, e, h.now);
        while (s.next(q, h.now)) |_| {}
        // The instruction it waits for needs the room these octets take in the transport.
        try testing.expect(s.heldOctets() >= 500);
    }
}

test "an unread body is taken aside as soon as the answer is stuck" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = narrow(T) });
        defer h.deinit();
        h.end(.client).read = false;
        h.end(.server).read = false;
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        _ = try h.ses(.client).sendData(h.t(.client), id, "waiting to be read", false, h.now);
        try h.run();
        const s = h.ses(.server);
        const q = h.t(.server);
        try testing.expectEqual(@as(usize, 0), s.heldOctets());
        try s.sendHead(q, id, &ok, false, h.now);
        _ = try fill(T, &h, .server, id);
        while (s.next(q, h.now)) |_| {}
        try testing.expect(s.heldOctets() > 0);
    }
}

// ── writing ─────────────────────────────────────────────────────────────────

test "what a call writes leaves with the call" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = table_limits, .server = table_limits, .config = quiet(T) });
        defer h.deinit();
        const c = h.ses(.client);
        // Before the first `next`: the streams of our own open with the request.
        const id = try c.request(h.t(.client), &post, false, h.now);
        try h.only(.server);
        try testing.expect(h.end(.server).settings != null);
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
        try h.run();
        const s = h.ses(.server);
        const extra = [_]Field{field("x-new", "goes into the table")};
        const more = [_]Field{field("x-more", "goes into the table too")};
        try s.sendHead(h.t(.server), id, &(ok ++ extra), false, h.now);
        try h.only(.client);
        try testing.expectEqual(@as(u32, 1), h.seen(.client, id).heads);
        try s.sendTrailers(h.t(.server), id, &more, h.now);
        try h.only(.client);
        try testing.expect(h.seen(.client, id).trailers and h.seen(.client, id).ended);
        try testing.expectEqual(@as(usize, 0), try c.sendData(h.t(.client), id, "", true, h.now));
        try h.only(.server);
        try testing.expect(h.seen(.server, id).ended);
        s.shutdown(h.t(.server), .final);
        try h.only(.client);
        try testing.expect(h.end(.client).goaway != null);
    }
}

test "a GOAWAY before anything else opens its stream and leaves" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = quiet(T) });
        defer h.deinit();
        h.ses(.client).shutdown(h.t(.client), .final);
        try h.only(.server);
        try testing.expectEqual(@as(?u62, 0), h.end(.server).goaway);
        // Said again, it is not sent again.
        h.ses(.client).shutdown(h.t(.client), .final);
        try h.run();
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, h.end(.server).log.items, "goaway "));
    }
}

test "a priority said again leaves with the call" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = null, .config = quiet(T) });
        defer h.deinit();
        const c = h.ses(.client);
        const id = try c.request(h.t(.client), &get, true, h.now);
        try h.run();
        c.reprioritize(h.t(.client), id, .{ .urgency = 1 });
        try h.only(.server);
        var found = false;
        for (h.end(.server).raw.values()) |r| {
            // PRIORITY_UPDATE of a request (0xf0700) for stream 0: "u=1".
            if (std.mem.find(u8, r.octets.items, "\x80\x0f\x07\x00\x04\x00u=1") != null) found = true;
        }
        try testing.expect(found);
    }
}

test "after a short send, writable comes; a send right after the event goes through" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = narrow(T) });
        defer h.deinit();
        const c = h.ses(.client);
        const q = h.t(.client);
        h.end(.server).read = false;
        const id = try c.request(q, &post, false, h.now);
        try h.run();
        const sent = try fill(T, &h, .client, id);
        try testing.expect(sent > 0);
        const s = h.ses(.server);
        var out: [4096]u8 = undefined;
        h.end(.client).deaf = false;
        var drained: usize = 0;
        for (0..100) |_| {
            while (true) {
                const n = try s.readBody(h.t(.server), id, &out, h.now);
                if (n == 0) break;
                drained += n;
            }
            try h.run();
        }
        try testing.expect(h.seen(.client, id).writable > 0);
        try testing.expect(drained > 0);
        // Again, this time sending on the transport's word, before `next`.
        _ = try fill(T, &h, .client, id);
        for (0..100) |_| {
            _ = h.pair.step();
            while (h.t(.server).event()) |e| s.handle(h.t(.server), e, h.now);
            while (s.next(h.t(.server), h.now)) |ev| if (ev == .body) {
                while (try s.readBody(h.t(.server), id, &out, h.now) != 0) {}
            };
        }
        while (q.event()) |e| c.handle(q, e, h.now);
        try testing.expect(try c.sendData(q, id, "more", false, h.now) > 0);
    }
}

test "writable goes round the incremental streams" {
    var h: Harness(StreamsTransport) = undefined;
    try h.init(gpa, .{ .config = narrow(StreamsTransport) });
    defer h.deinit();
    const c = h.ses(.client);
    const q = h.t(.client);
    h.end(.server).read = false;
    const fields = post ++ [_]Field{field("priority", "u=3, i")};
    const one = try c.request(q, &fields, false, h.now);
    const two = try c.request(q, &fields, false, h.now);
    try h.run();
    _ = try fill(StreamsTransport, &h, .client, one);
    _ = try fill(StreamsTransport, &h, .client, two);
    while (c.next(q, h.now)) |_| {}
    // The first alone gets room, then both do: the one that waited longer goes first.
    c.handle(q, .{ .writable = one }, h.now);
    try testing.expectEqual(one, c.next(q, h.now).?.writable);
    _ = try fill(StreamsTransport, &h, .client, one);
    c.handle(q, .{ .writable = one }, h.now);
    c.handle(q, .{ .writable = two }, h.now);
    try testing.expectEqual(two, c.next(q, h.now).?.writable);
    try testing.expectEqual(one, c.next(q, h.now).?.writable);
}

test "a client's own requests are told in the order of their priorities" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = quiet(T) });
        defer h.deinit();
        const c = h.ses(.client);
        const q = h.t(.client);
        const s = h.ses(.server);
        const last = try c.request(q, &(get ++ [_]Field{field("priority", "u=6")}), true, h.now);
        const then = try c.request(q, &get, true, h.now);
        try h.run();
        // Asked for first place afterwards.
        c.reprioritize(q, last, .{ .urgency = 0 });
        try h.run();
        for ([_]StreamId{ last, then }) |id| try s.sendHead(h.t(.server), id, &ok, true, h.now);
        for (0..50) |_| _ = h.pair.step();
        while (q.event()) |e| c.handle(q, e, h.now);
        var order: [2]StreamId = undefined;
        var n: usize = 0;
        while (c.next(q, h.now)) |ev| if (ev == .head) {
            var fields = ev.head.fields;
            fields.deinit(gpa);
            order[n] = ev.head.id;
            n += 1;
        };
        try testing.expectEqualSlices(StreamId, &.{ last, then }, &order);
        // A server's change of mind is not sent: the client would close the connection for it.
        const id = try c.request(q, &get, true, h.now);
        try h.run();
        s.reprioritize(h.t(.server), id, .{ .urgency = 7 });
        try h.run();
        try testing.expectEqual(null, h.end(.client).code);
        try testing.expectEqual(null, h.end(.server).code);
    }
}

// ── giving a request up ─────────────────────────────────────────────────────

test "after abort nothing of the request is told, whatever was waiting" {
    inline for (both) |T| {
        const What = enum { reset, stopped, delivered };
        for ([_]What{ .reset, .stopped, .delivered }) |what| {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{});
            defer h.deinit();
            const c = h.ses(.client);
            const s = h.ses(.server);
            const q = h.t(.server);
            const id = try c.request(h.t(.client), &post, false, h.now);
            try h.run();
            if (what == .delivered) try s.sendHead(q, id, &ok, true, h.now);
            switch (what) {
                .reset => s.handle(q, .{ .stream_reset = .{ .id = id, .code = 1 } }, h.now),
                .stopped => s.handle(q, .{ .stop_sending = .{ .id = id, .code = 1 } }, h.now),
                .delivered => s.handle(q, .{ .stream_done = id }, h.now),
            }
            s.abort(q, id, code.request_cancelled);
            try testing.expectEqual(null, s.next(q, h.now));
        }
    }
}

test "abort of one of two requests that ran out of time" {
    inline for (both) |T| {
        // Waiting for a body, and with a body nobody read.
        for ([_]bool{ false, true }) |unread| {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .config = quiet(T) });
            defer h.deinit();
            h.end(.server).read = false;
            const c = h.ses(.client);
            const s = h.ses(.server);
            const q = h.t(.server);
            var ids: [2]StreamId = undefined;
            for (&ids) |*id| {
                id.* = try c.request(h.t(.client), &post, false, h.now);
                if (unread) _ = try c.sendData(h.t(.client), id.*, "x", false, h.now);
            }
            try h.run();
            h.now += 61 * second;
            const first = s.next(q, h.now).?;
            const told = if (unread) first.read_abandoned.id else first.failed.id;
            s.abort(q, if (told == ids[0]) ids[1] else ids[0], code.request_cancelled);
            try testing.expectEqual(null, s.next(q, h.now));
        }
    }
}

test "after stopBody no more of the body is told, and a finished stream is let go" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        const q = h.t(.server);
        h.end(.server).read = false;
        const id = try c.request(h.t(.client), &post, false, h.now);
        _ = try c.sendData(h.t(.client), id, "first", false, h.now);
        try h.run();
        try s.sendHead(q, id, &ok, true, h.now);
        try h.run();
        try testing.expectEqual(@as(usize, 1), s.live());
        s.stopBody(q, id, code.no_error);
        var out: [16]u8 = undefined;
        try testing.expectEqual(@as(usize, 0), try s.readBody(q, id, &out, h.now));
        try h.run();
        try testing.expectEqual(@as(usize, 0), s.live());
        try testing.expect(!h.seen(.server, id).ended);

        // A request read to its end has nothing to stop.
        const done = try c.request(h.t(.client), &get, true, h.now);
        try h.run();
        s.stopBody(q, done, code.no_error);
        try h.run();
        try testing.expectEqual(null, h.seen(.client, done).stopped);
    }
}

test "a reset after the whole request was read cancels nothing" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        const q = h.t(.server);
        const id = try c.request(h.t(.client), &get, true, h.now);
        try h.run();
        s.handle(q, .{ .stream_reset = .{ .id = id, .code = code.request_cancelled } }, h.now);
        try s.sendHead(q, id, &ok, true, h.now);
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.client, id).heads);
        try testing.expectEqual(null, h.seen(.server, id).reset);
        // Nor does a STOP_SENDING for an answer the peer already has.
        try testing.expect(h.seen(.server, id).delivered);
        const other = try c.request(h.t(.client), &post, false, h.now);
        try h.run();
        try s.sendHead(q, other, &ok, true, h.now);
        try h.run();
        s.handle(q, .{ .stop_sending = .{ .id = other, .code = 1 } }, h.now);
        try h.run();
        try testing.expectEqual(null, h.seen(.server, other).stopped);
    }
}

test "a request reset by the client takes the answer with it" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, .{});
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &post, null), false);
        h.t(.client).reset(id, code.request_cancelled);
        try h.run();
        try testing.expectEqual(@as(?u62, code.request_cancelled), h.seen(.server, id).reset);
        try testing.expectEqual(@as(?u62, code.request_cancelled), h.raw(.client, id).reset);
        try testing.expectError(error.UnknownStream, h.ses(.server).sendHead(h.t(.server), id, &ok, true, h.now));
        try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
    }
}

// The peer's own reset and stop here; what it makes the server reset is in session_edge_test.zig.
test "what counts as a request cancelled too often" {
    inline for (both) |T| {
        const limits: Limits = .{ .resets = .{ .burst = 2, .per_second = 0 } };
        // Both directions of one request are one cancellation; the second is allowed, the third not.
        for ([_]bool{ true, false }) |reset_too| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, limits, .{ .max_streams_bidi = 100 });
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            _ = try message(&bytes, &post, null);
            for (0..3) |i| {
                const id = try rawRequest(T, &h, bytes.items, false);
                h.t(.client).stopSending(id, code.request_cancelled);
                if (reset_too) h.t(.client).reset(id, code.request_cancelled);
                try h.run();
                try testing.expectEqual(if (i < 2) null else @as(?u62, code.excessive_load), h.end(.server).code);
            }
        }
        // A server that resets requests is not the client's peer cancelling; and a request answered
        // before it is reset is not a cancellation.
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = limits, .server = limits });
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        for (0..4) |_| {
            const id = try c.request(h.t(.client), &post, false, h.now);
            try h.run();
            s.abort(h.t(.server), id, code.request_cancelled);
            try h.run();
        }
        for (0..4) |_| {
            const id = try c.request(h.t(.client), &post, false, h.now);
            try h.run();
            try s.sendHead(h.t(.server), id, &ok, true, h.now);
            try h.run();
            c.abort(h.t(.client), id, code.request_cancelled);
            try h.run();
        }
        try testing.expectEqual(null, h.end(.client).code);
        try testing.expectEqual(null, h.end(.server).code);
    }
}

// ── the clocks ──────────────────────────────────────────────────────────────

test "a client gives up an answer nobody reads, by the same clock" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = .{ .stuck_reader = 5 * second }, .config = quiet(T) });
        defer h.deinit();
        h.end(.client).read = false;
        const c = h.ses(.client);
        const q = h.t(.client);
        const id = try c.request(q, &get, true, h.now);
        try h.run();
        try h.ses(.server).sendHead(h.t(.server), id, &ok, false, h.now);
        _ = try h.ses(.server).sendData(h.t(.server), id, "unread", true, h.now);
        try h.run();
        const due = c.nextDeadline(h.now).?;
        try testing.expect(due <= h.now + 5 * second and due > h.now + 4 * second);
        try testing.expectEqual(null, c.next(q, due - 1));
        try testing.expectEqual(@as(u62, code.request_cancelled), c.next(q, due).?.read_abandoned.code);
        var out: [16]u8 = undefined;
        try testing.expectEqual(@as(usize, 0), try c.readBody(q, id, &out, due));
    }
}

test "a client waits for an answer longer than a server waits for a request" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const id = try c.request(h.t(.client), &get, true, h.now);
        try h.run();
        try testing.expectEqual(null, c.nextDeadline(h.now));
        try h.wait(120 * second);
        try h.ses(.server).sendHead(h.t(.server), id, &ok, true, h.now);
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.client, id).heads);
    }
}

test "the clocks of two requests run apart, to the nanosecond" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        const q = h.t(.server);
        _ = try c.request(h.t(.client), &post, false, h.now);
        try h.run();
        h.now += 30 * second;
        _ = try c.request(h.t(.client), &post, false, h.now);
        try h.run();
        for (0..2) |i| {
            const due = s.nextDeadline(h.now).?;
            try testing.expectEqual(null, s.next(q, due - 1));
            const event = s.next(q, due).?;
            try testing.expectEqual(@as(u62, code.request_cancelled), event.failed.code);
            h.now = due;
            while (s.next(q, h.now)) |_| {}
            try testing.expectEqual(@as(usize, 1 - i), s.live());
        }
    }
}

test "a head timeout longer than the body's, and a body that does not come" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = .{ .head_timeout = 0, .body_timeout = second } });
        defer h.deinit();
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        try h.wait(2 * second);
        try testing.expectEqual(@as(?u62, code.request_cancelled), h.seen(.server, id).failed);
    }
}

test "octets that trickle in keep a request alive, and so does reading them late" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{ .stuck_reader = 0 }, .{});
        defer h.deinit();
        const s = h.ses(.server);
        const q = h.t(.server);
        h.end(.server).read = false;
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &post, null), false);
        // A frame of an unknown type, an octet every 40 seconds.
        try h.write(.client, id, "\x21\x04");
        for (0..4) |_| {
            try h.run();
            h.now += 40 * second;
            try h.write(.client, id, "x");
            try h.run();
        }
        try testing.expectEqual(null, h.seen(.server, id).failed);
        // A body read long after it came: the clock starts again with the reading.
        try h.write(.client, id, "\x00\x02ab");
        try h.run();
        try h.wait(120 * second);
        var out: [8]u8 = undefined;
        try testing.expectEqual(@as(usize, 2), try s.readBody(q, id, &out, h.now));
        try h.wait(59 * second);
        try testing.expectEqual(null, h.seen(.server, id).failed);
        try h.wait(2 * second);
        try testing.expectEqual(@as(?u62, code.request_cancelled), h.seen(.server, id).failed);
    }
}

test "a request left answered but unread does not run out of time" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const s = h.ses(.server);
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        s.stopBody(h.t(.server), id, code.no_error);
        try h.wait(120 * second);
        try s.sendHead(h.t(.server), id, &ok, true, h.now);
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.client, id).heads);
    }
}

test "a stream opened after a long silence starts its clock then" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        try h.run();
        h.now += 120 * second;
        const id = try h.ses(.client).request(h.t(.client), &get, true, h.now);
        // The server hears of it from the transport before its next `next`.
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
        try testing.expectEqual(null, h.seen(.server, id).failed);
    }
}

// ── no memory at the accept ─────────────────────────────────────────────────

test "a stream that could not be accepted is accepted in a later turn, and heard" {
    var failing: testing.FailingAllocator = .init(gpa, .{});
    var h: Harness(StreamsTransport) = undefined;
    try h.init(failing.allocator(), .{ .client = null, .session_gpa = gpa });
    defer h.deinit();
    _ = try h.control(.client);
    try h.run();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    // The second stream only: the first one comes into being with it, at the accept.
    _ = try h.open(.client, .bidi);
    const id = try h.open(.client, .bidi);
    try h.write(.client, id, try message(&bytes, &get, null));
    h.finish(.client, id);
    for (0..50) |_| _ = h.pair.step();
    const s = h.ses(.server);
    const q = h.t(.server);
    failing.fail_index = failing.alloc_index;
    while (q.event()) |e| s.handle(q, e, h.now);
    failing.fail_index = std.math.maxInt(usize);
    try testing.expect(failing.has_induced_failure);
    try h.run();
    try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
}

// ── streams of the peer's own ───────────────────────────────────────────────

test "a control or QPACK stream that ends or is reset closes the connection" {
    inline for (both) |T| {
        for ([_][]const u8{ "\x00\x04\x00", "\x02", "\x03" }) |opening| {
            for ([_]bool{ true, false }) |reset| {
                var h: Harness(T) = undefined;
                try h.init(gpa, .{ .client = null });
                defer h.deinit();
                const id = try h.uni(.client, opening);
                try h.run();
                try testing.expectEqual(null, h.end(.server).code);
                if (reset) h.t(.client).reset(id, code.no_error) else h.finish(.client, id);
                try h.run();
                try testing.expectEqual(@as(?u62, code.closed_critical_stream), h.end(.server).code);
            }
        }
    }
}

test "streams of no known type leave nothing behind" {
    inline for (both) |T| {
        // Ended whole, reset before the type, ended within the type.
        for ([_]u2{ 0, 1, 2 }) |how| {
            var counting: Counting = .{ .inner = gpa };
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .client = null, .session_gpa = counting.allocator() });
            defer h.deinit();
            try h.run();
            const before = counting.held;
            _ = try h.control(.client);
            try h.run();
            for (0..200) |_| {
                // Ended within the type: the end arrives with what there is of it.
                const id = try h.uni(.client, if (how == 0) "\x21zz" else if (how == 1) "" else "\x40");
                if (how != 2) try h.run();
                if (how == 1) h.t(.client).reset(id, code.no_error) else h.finish(.client, id);
                try h.run();
            }
            try testing.expectEqual(null, h.end(.server).code);
            try testing.expectEqual(before, counting.held);
        }
    }
}

test "a client takes no bidirectional stream of the server's" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = null, .config = .{ .max_streams_bidi = 4 } });
        defer h.deinit();
        try h.run();
        const id = try h.open(.server, .bidi);
        try h.write(.server, id, "x");
        try h.run();
        try testing.expectEqual(@as(?u62, code.stream_creation_error), h.end(.client).code);
    }
}

// ── the control stream's frames ─────────────────────────────────────────────

fn expectCode(comptime T: type, limits: Limits, side: harness.Side, octets: []const u8, expected: ?u62) !void {
    var h: Harness(T) = undefined;
    if (side == .server)
        try h.init(gpa, .{ .client = null, .server = limits })
    else
        try h.init(gpa, .{ .client = limits, .server = null });
    defer h.deinit();
    _ = try h.uni(if (side == .server) .client else .server, octets);
    try h.run();
    try testing.expectEqual(expected, h.end(side).code);
}

test "what the control stream may say, at its bounds" {
    inline for (both) |T| {
        const settings = "\x00\x04\x00";
        // SETTINGS as long as a control frame may be.
        try expectCode(T, .{ .max_control_frame = 2 }, .server, "\x00\x04\x02\x21\x00", null);
        try expectCode(T, .{ .max_control_frame = 1 }, .server, "\x00\x04\x02\x21\x00", code.excessive_load);
        // Frames of no known type are counted.
        try expectCode(T, .{ .glitches = .{ .burst = 3, .per_second = 0 } }, .server, settings ++ "\x21\x00\x21\x00\x21\x00", null);
        try expectCode(T, .{ .glitches = .{ .burst = 3, .per_second = 0 } }, .server, settings ++ "\x21\x00\x21\x00\x21\x00\x21\x00", code.excessive_load);
        // MAX_PUSH_ID may be said again, not lowered.
        try expectCode(T, .{}, .server, settings ++ "\x0d\x01\x05\x0d\x01\x05", null);
        try expectCode(T, .{}, .server, settings ++ "\x0d\x01\x05\x0d\x01\x04", code.id_error);
        // CANCEL_PUSH: of a push there never was; broken.
        try expectCode(T, .{}, .server, settings ++ "\x03\x01\x00", code.id_error);
        try expectCode(T, .{}, .server, settings ++ "\x03\x00", code.frame_error);
        // A server's GOAWAY names a stream of the client's, and may be said again.
        try expectCode(T, .{}, .client, settings ++ "\x07\x01\x04\x07\x01\x04", null);
        try expectCode(T, .{}, .client, settings ++ "\x07\x01\x05", code.id_error);
        // PRIORITY_UPDATE within what the peer may open.
        const few: Limits = .{ .max_streams_bidi = 4 };
        try expectCode(T, few, .server, settings ++ "\x80\x0f\x07\x00\x04\x0cu=1", null);
        try expectCode(T, few, .server, settings ++ "\x80\x0f\x07\x00\x04\x10u=1", code.id_error);
    }
}

test "a priority for a request that is over counts against the peer" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null, .server = .{ .glitches = .{ .burst = 2, .per_second = 0 } } });
        defer h.deinit();
        const control = try h.control(.client);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &get, null), true);
        try h.ses(.server).sendHead(h.t(.server), id, &ok, true, h.now);
        try h.run();
        try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
        for (0..3) |i| {
            try h.write(.client, control, "\x80\x0f\x07\x00\x04\x00u=1");
            try h.run();
            try testing.expectEqual(if (i < 2) null else @as(?u62, code.excessive_load), h.end(.server).code);
        }
    }
}

test "a GOAWAY fails the requests it did not take, and no others" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = null });
        defer h.deinit();
        const c = h.ses(.client);
        const q = h.t(.client);
        const taken = try c.request(q, &post, false, h.now);
        const not = try c.request(q, &post, false, h.now);
        try h.run();
        _ = try h.uni(.server, "\x00\x04\x00\x07\x01\x04");
        try h.run();
        try testing.expectEqual(@as(?u62, code.request_rejected), h.seen(.client, not).failed);
        try testing.expectEqual(null, h.seen(.client, taken).failed);
        try testing.expectEqual(@as(usize, 1), c.live());
        try testing.expectEqual(@as(?u62, code.request_cancelled), h.raw(.server, not).reset);
        try testing.expectEqual(null, h.raw(.server, taken).reset);
    }
}

test "a request ends once: a GOAWAY behind its end only ends what the client still sends" {
    const How = enum { reset, reset_beside_it, failed, complete };
    inline for (both) |T| for (std.enums.values(How)) |how| for (1..9) |seed| {
        var config = narrow(T);
        if (@hasField(T.Config, "send_share")) config.send_share = 16 * 1024;
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = null, .config = config, .seed = seed });
        defer h.deinit();
        errdefer std.debug.print("{t}, seed {d}: {s}\n", .{ how, seed, h.end(.client).log.items });
        const c = h.ses(.client);
        const s = h.t(.server);
        const control = try h.control(.server);
        // The server does not read, and the body is more than a stream's window: the client's side of
        // the request stays open, whole as it is.
        h.end(.server).deaf = true;
        const id = try c.request(h.t(.client), &post, false, h.now);
        const body: [3000]u8 = @splat('b');
        var sent: usize = 0;
        for (0..4) |_| {
            if (sent < body.len) sent += try c.sendData(h.t(.client), id, body[sent..], how != .complete, h.now);
            try h.run();
        }
        try testing.expectEqual(body.len, sent);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        switch (how) {
            .reset, .reset_beside_it => s.reset(id, code.internal_error),
            .failed, .complete => {
                // It ends without the octets it promises, or it is a whole response.
                const promised = ok ++ [_]Field{field("content-length", "5")};
                try h.write(.server, id, try message(&bytes, if (how == .failed) &promised else &ok, null));
                h.finish(.server, id);
            },
        }
        if (how != .reset_beside_it) {
            try h.run();
            const x = h.seen(.client, id);
            try testing.expectEqual(@as(?u62, if (how == .reset) code.internal_error else null), x.reset);
            try testing.expectEqual(@as(?u62, if (how == .failed) code.message_error else null), x.failed);
            try testing.expectEqual(how == .complete, x.ended);
            try testing.expectEqual(@as(usize, @intFromBool(how != .failed)), c.live());
        }
        try h.write(.server, control, "\x07\x01\x00");
        try h.run();
        try testing.expectEqual(@as(?u62, 0), h.end(.client).goaway);
        var ends: usize = 0;
        for ([_][]const u8{ "end ", "reset ", "failed " }) |name| ends += std.mem.count(u8, h.end(.client).log.items, name);
        try testing.expectEqual(@as(usize, 1), ends);
        try testing.expectEqual(@as(usize, 0), c.live());
        // Over one socket the server receives our reset only when it has room again.
        h.end(.server).deaf = false;
        try h.run();
        if (how != .reset_beside_it) try testing.expectEqual(@as(?u62, if (how == .failed) code.message_error else code.request_cancelled), h.raw(.server, id).reset);
    };
}

test "a client's GOAWAY, announced and final" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        h.ses(.client).shutdown(h.t(.client), .announce);
        try h.run();
        try testing.expectEqual(@as(?u62, std.math.maxInt(u62)), h.end(.server).goaway);
        h.ses(.client).shutdown(h.t(.client), .final);
        try h.run();
        try testing.expectEqual(@as(?u62, 0), h.end(.server).goaway);
    }
}

test "GOAWAY said in two phases, in either order" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        try h.run();
        // A request on its way when the announcement leaves is still served.
        const id = try c.request(h.t(.client), &get, true, h.now);
        s.shutdown(h.t(.server), .announce);
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
        s.shutdown(h.t(.server), .final);
        try h.run();
        // An announcement after the final word would name more than it did.
        s.shutdown(h.t(.server), .announce);
        try h.run();
        try testing.expectEqual(null, h.end(.client).code);
        try testing.expectEqual(@as(?u62, 4), h.end(.client).goaway);
        try testing.expectEqual(@as(usize, 2), std.mem.count(u8, h.end(.client).log.items, "goaway "));
    }
}

// ── a message's bounds ──────────────────────────────────────────────────────

test "each DATA frame is announced" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, .{});
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &post, "one"), false);
        try h.write(.client, id, "\x00\x03two");
        try h.run();
        try testing.expectEqualStrings("onetwo", h.seen(.server, id).body.items);
    }
}

test "a CONNECT carries octets, not a message" {
    inline for (both) |T| {
        const connect = [_]Field{ field(":method", "CONNECT"), field(":authority", "a.example:443") };
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = quiet(T) });
        defer h.deinit();
        const c = h.ses(.client);
        const id = try c.request(h.t(.client), &connect, false, h.now);
        try h.run();
        // The answer's content-length says nothing about the tunnel.
        try h.ses(.server).sendHead(h.t(.server), id, &(ok ++ [_]Field{field("content-length", "0")}), false, h.now);
        _ = try h.ses(.server).sendData(h.t(.server), id, "tunnelled", false, h.now);
        try h.run();
        try testing.expectEqualStrings("tunnelled", h.seen(.client, id).body.items);
        try testing.expectEqual(null, h.seen(.client, id).failed);
    }
}

test "no field section where the message has none" {
    inline for (both) |T| {
        const Case = struct { head: []const Field, trailers: u2, expected: ?u62 };
        const connect = [_]Field{ field(":method", "CONNECT"), field(":authority", "a.example:443") };
        for ([_]Case{
            .{ .head = &post, .trailers = 1, .expected = null },
            .{ .head = &post, .trailers = 2, .expected = code.frame_unexpected },
            .{ .head = &connect, .trailers = 1, .expected = code.frame_unexpected },
        }) |case| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{}, .{});
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            _ = try message(&bytes, case.head, null);
            for (0..case.trailers) |_| try harness.headersFrame(&bytes, gpa, &.{field("x-t", "1")});
            _ = try rawRequest(T, &h, bytes.items, false);
            try testing.expectEqual(case.expected, h.end(.server).code);
        }
    }
}

test "a body longer than it said fails before it is read" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, .{});
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const fields = post ++ [_]Field{field("content-length", "1")};
        const id = try rawRequest(T, &h, try message(&bytes, &fields, "12345"), false);
        try testing.expectEqual(@as(?u62, code.message_error), h.seen(.server, id).failed);
        try testing.expectEqualStrings("", h.seen(.server, id).body.items);
    }
}

test "as many fields as allowed pass, one more is too large" {
    inline for (both) |T| {
        for ([_]u16{ 4, 3 }) |most| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{ .max_fields = most }, .{});
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            const id = try rawRequest(T, &h, try message(&bytes, &get, null), true);
            try testing.expectEqual(most == 3, h.seen(.server, id).too_large);
        }
    }
}

test "after a head too large, the answer goes and the connection stays" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{ .max_field_section_size = 100 }, .{});
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const fields = post ++ [_]Field{field("x-long", "0123456789")};
        const id = try rawRequest(T, &h, try message(&bytes, &fields, "body behind it"), false);
        try testing.expect(h.seen(.server, id).too_large);
        try testing.expectEqual(null, h.end(.server).code);
        try h.ses(.server).sendHead(h.t(.server), id, &.{field(":status", "431")}, true, h.now);
        try h.run();
        // The application knows the stream, so it hears that the answer arrived.
        try testing.expect(h.seen(.server, id).delivered);
        try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
        try testing.expectEqual(null, h.end(.server).code);
    }
}

test "frames broken off and frames with nothing in them" {
    inline for (both) |T| {
        const Case = struct { tail: []const u8, expected: u62 };
        for ([_]Case{
            // The stream ends within a frame's header.
            .{ .tail = "\x21", .expected = code.frame_error },
        }) |case| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{}, .{});
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            _ = try message(&bytes, &get, null);
            try bytes.appendSlice(gpa, case.tail);
            _ = try rawRequest(T, &h, bytes.items, true);
            try testing.expectEqual(@as(?u62, case.expected), h.end(.server).code);
        }
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, .{});
        defer h.deinit();
        _ = try rawRequest(T, &h, "\x01\x00", false);
        try testing.expectEqual(@as(?u62, 0x200), h.end(.server).code);
    }
}

test "a section that fails to decode once its table is there" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, .{});
        defer h.deinit();
        const encoder = try h.uni(.client, "\x02");
        // Required Insert Count 1, then the second entry behind the base, which there is not.
        _ = try rawRequest(T, &h, "\x01\x03\x02\x00\x81", false);
        try testing.expectEqual(null, h.end(.server).code);
        try h.write(.client, encoder, instructions);
        try h.run();
        try testing.expectEqual(@as(?u62, 0x200), h.end(.server).code);
    }
}

test "a blocked stream given up is cancelled on the decoder stream, and frees its place" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        var limits = table_limits;
        limits.qpack_max_blocked_streams = 1;
        try serverAlone(T, &h, limits, .{});
        defer h.deinit();
        const one = try rawRequest(T, &h, blocked_head, false);
        h.t(.client).reset(one, code.request_cancelled);
        try h.run();
        var cancelled = false;
        for (h.end(.client).raw.values()) |r| {
            // The decoder stream: Stream Cancellation of stream 0.
            if (r.octets.items.len > 1 and r.octets.items[0] == 0x03 and r.octets.items[1] == 0x40) cancelled = true;
        }
        try testing.expect(cancelled);
        _ = try rawRequest(T, &h, blocked_head, false);
        try testing.expectEqual(null, h.end(.server).code);
    }
}

test "no instruction waiting, none over a backlog of none" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        var limits = table_limits;
        limits.max_decoder_backlog = 0;
        try serverAlone(T, &h, limits, .{});
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &get, null), true);
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
        try testing.expectEqual(null, h.end(.server).code);
    }
}

test "our field section may be as large as the peer's limit, not larger" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        // ":status: 200" is 42; "a: b" is 34.
        try h.init(gpa, .{ .client = .{ .max_field_section_size = 76 } });
        defer h.deinit();
        const c = h.ses(.client);
        const s = h.ses(.server);
        const id = try c.request(h.t(.client), &get, true, h.now);
        try h.run();
        try testing.expectError(error.FieldSectionTooLarge, s.sendHead(h.t(.server), id, &(ok ++ [_]Field{field("a", "bc")}), true, h.now));
        try s.sendHead(h.t(.server), id, &(ok ++ [_]Field{field("a", "b")}), true, h.now);
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.client, id).heads);
    }
}

test "an end that comes while its head waits for the table is still reported" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, .{});
        defer h.deinit();
        const encoder = try h.uni(.client, "\x02");
        const id = try rawRequest(T, &h, blocked_head, false);
        h.finish(.client, id);
        try h.run();
        try h.write(.client, encoder, instructions);
        try h.run();
        try testing.expect(h.seen(.server, id).head_end);
        try testing.expect(h.seen(.server, id).ended);
    }
}

test "a section longer on the wire than what it says, at the limit" {
    inline for (both) |T| {
        // 200 backslashes, 19 bits each in the Huffman code: 475 octets for 200.
        var coded: [475]u8 = @splat(0);
        var bit: usize = 0;
        for (0..200) |_| {
            var i: u5 = 19;
            while (i != 0) : (bit += 1) {
                i -= 1;
                coded[bit / 8] |= @as(u8, @intCast((@as(u32, 0x7fff0) >> i) & 1)) << @intCast(7 - bit % 8);
            }
        }
        while (bit % 8 != 0) : (bit += 1) coded[bit / 8] |= @as(u8, 1) << @intCast(7 - bit % 8);
        // GET https://a/ with the static table, then `x` with the coded value.
        var section: Bytes = .empty;
        defer section.deinit(gpa);
        try section.appendSlice(gpa, "\x00\x00\xd1\xd7\x50\x01a\xc1\x21x\xff\xdc\x02");
        try section.appendSlice(gpa, &coded);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.frameOf(&bytes, gpa, 0x01, section.items);
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{ .max_field_section_size = @intCast(section.items.len) }, .{});
        defer h.deinit();
        const id = try rawRequest(T, &h, bytes.items, true);
        try testing.expect(!h.seen(.server, id).too_large);
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
    }
}

test "stopBody after the whole request was read asks the peer for nothing" {
    var h: Harness(StreamsTransport) = undefined;
    try serverAlone(StreamsTransport, &h, .{}, .{});
    defer h.deinit();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const id = try h.open(.client, .bidi);
    try h.write(.client, id, try message(&bytes, &get, null));
    h.finish(.client, id);
    for (0..50) |_| _ = h.pair.step();
    const s = h.ses(.server);
    const q = h.t(.server);
    while (q.event()) |e| s.handle(q, e, h.now);
    var head = s.next(q, h.now).?.head;
    head.fields.deinit(gpa);
    while (s.next(q, h.now)) |_| {}
    // The client has no acknowledgment of its FIN yet.
    s.stopBody(q, id, code.no_error);
    try h.run();
    try testing.expectEqual(null, h.raw(.client, id).stopped);
}

test "a send finishes the head that was waiting before it takes more" {
    var h: Harness(StreamsTransport) = undefined;
    var config = narrow(StreamsTransport);
    config.stream_buffer = 16;
    try h.init(gpa, .{ .config = config });
    defer h.deinit();
    try h.run();
    const c = h.ses(.client);
    const q = h.t(.client);
    const id = try c.request(q, &(post ++ [_]Field{field("x-long", "0123456789012345678901234567890123456789")}), false, h.now);
    // The server takes what comes; the client hears it may write and sends before its `next`.
    for (0..20) |_| {
        try h.only(.server);
        while (q.event()) |e| c.handle(q, e, h.now);
        if (try c.sendData(q, id, "after the head", false, h.now) != 0) break;
    } else return error.NeverSends;
}

test "a frame cut short is noticed when the application has read what there was" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{}, quiet(T));
        defer h.deinit();
        h.end(.server).read = false;
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        _ = try message(&bytes, &post, null);
        // A DATA frame of 5 octets of which 2 come.
        try bytes.appendSlice(gpa, "\x00\x05ab");
        const id = try rawRequest(T, &h, bytes.items, false);
        const s = h.ses(.server);
        const q = h.t(.server);
        var out: [8]u8 = undefined;
        try testing.expectEqual(@as(usize, 2), try s.readBody(q, id, &out, h.now));
        h.finish(.client, id);
        for (0..50) |_| _ = h.pair.step();
        while (q.event()) |e| s.handle(q, e, h.now);
        // The application reads again before `next`, and finds only the end.
        try testing.expectEqual(@as(usize, 0), try s.readBody(q, id, &out, h.now));
        try h.run();
        try testing.expectEqual(@as(?u62, code.frame_error), h.end(.server).code);
    }
}

/// Fails one allocation, the `left`th from now, and no other; nothing grows in place.
const FailOnce = struct {
    inner: std.mem.Allocator,
    left: ?usize = null,
    failed: bool = false,

    fn allocator(f: *FailOnce) std.mem.Allocator {
        return .{ .ptr = f, .vtable = &.{ .alloc = alloc, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn alloc(p: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const f: *FailOnce = @ptrCast(@alignCast(p));
        if (f.left) |left| {
            if (left == 0) {
                f.left = null;
                f.failed = true;
                return null;
            }
            f.left = left - 1;
        }
        return f.inner.rawAlloc(n, a, ra);
    }
    fn free(p: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const f: *FailOnce = @ptrCast(@alignCast(p));
        f.inner.rawFree(m, a, ra);
    }
};

test "no memory while a section is read" {
    inline for (both) |T| {
        for ([_]Limits{ .{}, table_limits }) |limits| {
            var index: usize = 0;
            while (true) : (index += 1) {
                var failing: FailOnce = .{ .inner = gpa };
                var h: Harness(T) = undefined;
                try h.init(gpa, .{ .client = null, .server = limits, .session_gpa = failing.allocator(), .config = quiet(T) });
                defer h.deinit();
                _ = try h.control(.client);
                const encoder = try h.uni(.client, "\x02");
                try h.run();
                var bytes: Bytes = .empty;
                defer bytes.deinit(gpa);
                const id = try h.open(.client, .bidi);
                // With a table: a section that waits for it.
                const request = if (limits.qpack_max_table_capacity == 0) try message(&bytes, &get, null) else blocked_head;
                try h.write(.client, id, request);
                // The section is looked at before its table has come, and again after.
                failing.left = index;
                try h.run();
                try h.write(.client, encoder, if (limits.qpack_max_table_capacity == 0) "" else instructions);
                try h.run();
                if (!failing.failed) break;
                // The request is there, or was rejected for want of a record of it, or the session
                // said why not.
                const rejected = h.raw(.client, id).reset == code.request_rejected;
                try testing.expect(h.seen(.server, id).heads == 1 or rejected or h.end(.server).code != null);
                try testing.expect(index < 100);
            }
        }
    }
}

test "stopBody after the whole request was read cancels nothing on the decoder stream" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, quiet(T));
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try message(&bytes, &get, null), true);
        h.ses(.server).stopBody(h.t(.server), id, code.no_error);
        try h.run();
        for (h.end(.client).raw.values()) |r| {
            if (r.octets.items.len != 0 and r.octets.items[0] == 0x03) try testing.expectEqual(@as(usize, 1), r.octets.items.len);
        }
    }
}

test "a close heard before the rest was looked at cuts a waiting section" {
    var h: Harness(SocketModel) = undefined;
    var limits = table_limits;
    limits.max_held_stream = 64;
    try serverAlone(SocketModel, &h, limits, quiet(SocketModel));
    defer h.deinit();
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    _ = try message(&bytes, &post, null);
    try harness.frameOf(&bytes, gpa, 0x01, "\x02\x00\x80");
    const id = try rawRequest(SocketModel, &h, bytes.items, false);
    const s = h.ses(.server);
    const q = h.t(.server);
    const more: [500]u8 = @splat('m');
    try testing.expectEqual(more.len, try h.t(.client).write(id, &more));
    for (0..50) |_| _ = h.pair.step();
    while (q.event()) |e| s.handle(q, e, h.now);
    s.handle(q, .{ .closed = .{ .transport = 1 } }, h.now);
    const event = s.next(q, h.now).?;
    try testing.expectEqual(@as(u62, code.request_cancelled), event.failed.code);
}

// ── after a failed allocation, a close, a wait ──────────────────────────────

test "an error of sendData means that nothing was taken" {
    inline for (both) |T| {
        var data: [40_000]u8 = undefined;
        for (&data, 0..) |*o, i| o.* = @truncate(i *% 31 +% i / 251);
        // Every allocation of the call, the session's and the transport's, one at a time.
        var index: usize = 0;
        while (true) : (index += 1) {
            try testing.expect(index < 100);
            var failing: FailOnce = .{ .inner = gpa };
            // Room for more than one DATA frame at a time.
            var config = quiet(T);
            config.stream_buffer = 64 * 1024;
            config.connection_buffer = 256 * 1024;
            var h: Harness(T) = undefined;
            try h.init(failing.allocator(), .{ .config = config });
            defer h.deinit();
            const c = h.ses(.client);
            const q = h.t(.client);
            const id = try c.request(q, &post, false, h.now);
            try h.run();
            failing.left = index;
            const result = c.sendData(q, id, &data, true, h.now);
            failing.left = null;
            const took = result catch |err| took: {
                try testing.expectEqual(error.OutOfMemory, err);
                break :took 0;
            };
            if (!failing.failed) break;
            const before = h.seen(.client, id).writable;
            try h.run();
            // The session gave the connection up.
            if (h.end(.client).code != null) continue;
            if (took != 0 and took < data.len) try testing.expectEqual(before + 1, h.seen(.client, id).writable);
            if (took < data.len) try h.sendAll(.client, id, data[took..], true);
            try h.run();
            try testing.expectEqualSlices(u8, &data, h.seen(.server, id).body.items);
            try testing.expect(h.seen(.server, id).ended);
        }
        try testing.expect(index >= 2);
    }
}

test "sendData says that it found no memory when it took nothing" {
    inline for (both) |T| {
        var failing: FailOnce = .{ .inner = gpa };
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .session_gpa = failing.allocator(), .config = quiet(T) });
        defer h.deinit();
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        // The header of the first frame goes into the block of the head, which is gone after that call.
        try testing.expectEqual(@as(usize, 1), try h.ses(.client).sendData(h.t(.client), id, "b", false, h.now));
        failing.left = 0;
        try testing.expectError(error.OutOfMemory, h.ses(.client).sendData(h.t(.client), id, "ody", true, h.now));
        try testing.expect(failing.failed);
    }
}

test "a head that found no memory can be sent again" {
    inline for (both) |T| {
        const long: [300]u8 = @splat('v');
        const head = ok ++ [_]Field{ field("x-one", &long), field("x-two", &long) };
        var index: usize = 0;
        while (true) : (index += 1) {
            try testing.expect(index < 100);
            var failing: FailOnce = .{ .inner = gpa };
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .session_gpa = failing.allocator(), .config = quiet(T) });
            defer h.deinit();
            const id = try h.ses(.client).request(h.t(.client), &get, true, h.now);
            try h.run();
            const s = h.ses(.server);
            const q = h.t(.server);
            failing.left = index;
            const result = s.sendHead(q, id, &head, true, h.now);
            failing.left = null;
            if (!failing.failed) break;
            var refused = false;
            result catch |err| {
                try testing.expectEqual(error.OutOfMemory, err);
                refused = true;
            };
            try h.run();
            if (h.end(.server).code != null) continue;
            if (refused) try s.sendHead(q, id, &head, true, h.now);
            try h.run();
            try testing.expectEqual(@as(u32, 1), h.seen(.client, id).heads);
            try testing.expect(h.seen(.client, id).ended);
        }
    }
}

/// The server hears of the close with `stream` unread; what it then tells, one word an event.
fn closeUnread(comptime T: type, limits: Limits, stream: []const u8, control: []const u8, push: bool, log: *Bytes) !void {
    var h: Harness(T) = undefined;
    try serverAlone(T, &h, limits, quiet(T));
    defer h.deinit();
    const s = h.ses(.server);
    const q = h.t(.server);
    const id = try h.open(.client, .bidi);
    try testing.expectEqual(stream.len, try h.t(.client).write(id, stream));
    h.finish(.client, id);
    if (control.len != 0) {
        var it = h.end(.client).raw.iterator();
        const first = it.next().?.key_ptr.*;
        try testing.expectEqual(control.len, try h.t(.client).write(first, control));
    }
    // A push stream, which a client may not open.
    if (push) _ = try h.t(.client).write(try h.open(.client, .uni), "\x01");
    for (0..50) |_| _ = h.pair.step();
    while (q.event()) |e| s.handle(q, e, h.now);
    s.handle(q, .{ .closed = .{ .transport = 1 } }, h.now);
    log.clearRetainingCapacity();
    for (0..20) |_| {
        var event = s.next(q, h.now) orelse return;
        if (log.items.len != 0) try log.append(gpa, ' ');
        try log.appendSlice(gpa, @tagName(event));
        switch (event) {
            .head => |*x| x.fields.deinit(gpa),
            .trailers => |*x| x.fields.deinit(gpa),
            .failed => |x| try log.print(gpa, "={x}", .{x.code}),
            else => {},
        }
    }
    return error.EventsNeverEnd;
}

test "a connection error met after the close ends the stream it is in" {
    inline for (both) |T| {
        var post_head: Bytes = .empty;
        defer post_head.deinit(gpa);
        _ = try message(&post_head, &post, null);
        var get_head: Bytes = .empty;
        defer get_head.deinit(gpa);
        _ = try message(&get_head, &get, null);
        var trailers: Bytes = .empty;
        defer trailers.deinit(gpa);
        try harness.headersFrame(&trailers, gpa, &.{field("x-a", "b")});

        const Case = struct { stream: []const []const u8, told: []const u8, glitches: session.Rate = .{ .burst = 1000, .per_second = 0 } };
        const h2 = [_]u8{ 0x02, @intCast(get_head.items.len) };
        const greased = [_]u8{ 0x21, @intCast(get_head.items.len) };
        const cases = [_]Case{
            // A FIN inside a frame, and inside a frame's header.
            .{ .stream = &.{ post_head.items, "\x01\x05ab" }, .told = "head failed=106 closed" },
            .{ .stream = &.{ post_head.items, "\x00" }, .told = "head failed=106 closed" },
            // DATA behind the trailers.
            .{ .stream = &.{ post_head.items, trailers.items, "\x00\x02hi" }, .told = "head trailers failed=105 closed" },
            // A frame of HTTP/2, a frame too many, a section that does not decode: what is
            // inside and behind them looks like a request.
            .{ .stream = &.{ &h2, get_head.items }, .told = "closed" },
            .{ .stream = &.{ &greased, get_head.items }, .told = "closed", .glitches = .{ .burst = 0, .per_second = 0 } },
            .{ .stream = &.{ "\x01\x03\xff\xff\xff", get_head.items }, .told = "closed" },
        };
        var log: Bytes = .empty;
        defer log.deinit(gpa);
        for (cases) |case| {
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            for (case.stream) |part| try bytes.appendSlice(gpa, part);
            try closeUnread(T, .{ .glitches = case.glitches }, bytes.items, "", false, &log);
            try testing.expectEqualStrings(case.told, log.items);
        }
        // The control stream: a second SETTINGS, with a GOAWAY for a payload.
        try closeUnread(T, .{}, get_head.items, "\x04\x03\x07\x01\x00", false, &log);
        try testing.expectEqualStrings("head end closed", log.items);
        // An error in one stream does not keep another from being read: the GOAWAY is heard.
        try closeUnread(T, .{}, get_head.items, "\x07\x01\x00", true, &log);
        try testing.expectEqualStrings("goaway head end closed", log.items);
    }
}

test "a trailer section that waits for the table is under the body timeout" {
    inline for (both) |T| {
        for ([_]bool{ false, true }) |fin| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, table_limits, quiet(T));
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            _ = try message(&bytes, &post, null);
            try harness.frameOf(&bytes, gpa, 0x01, "\x02\x00\x80");
            const id = try rawRequest(T, &h, bytes.items, fin);
            try h.wait(59 * second);
            try testing.expectEqual(null, h.seen(.server, id).failed);
            try h.wait(2 * second);
            try testing.expectEqual(@as(?u62, code.request_cancelled), h.seen(.server, id).failed);
            try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
        }
    }
}

test "PRIORITY_UPDATE between the halves of a head overrides its field" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null, .config = quiet(T) });
        defer h.deinit();
        const control = try h.control(.client);
        try h.run();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        _ = try message(&bytes, &(get ++ [_]Field{field("priority", "u=5")}), null);
        const id = try h.open(.client, .bidi);
        try h.write(.client, id, bytes.items[0..3]);
        try h.run();
        var update: Bytes = .empty;
        defer update.deinit(gpa);
        try harness.frameOf(&update, gpa, 0xf0700, "\x00u=2");
        try h.write(.client, control, update.items);
        try h.run();
        try h.write(.client, id, bytes.items[3..]);
        h.finish(.client, id);
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
        try testing.expectEqual(2, h.ses(.server).streams.items[0].priority.urgency);
    }
}
