// SPDX-License-Identifier: MIT

//! What a peer can cost, each bound shown twice: with it the attack ends, without it it works. And
//! what happens at a close, a shutdown, a slow reader and a blocked stream.

const std = @import("std");
const testing = std.testing;
const transport = @import("transport.zig");
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("session_harness.zig");
const SocketModel = @import("socket_model.zig").SocketModel;
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const Harness = harness.Harness;
const Side = harness.Side;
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

fn pattern(out: []u8, seed: u8) []u8 {
    for (out, 0..) |*b, i| b.* = @truncate(i *% 7 +% (i >> 8) *% 13 +% seed);
    return out;
}

/// A server session and a bare client with its control stream.
pub fn serverAlone(comptime T: type, h: *Harness(T), limits: Limits, config: T.Config) !void {
    try h.init(gpa, .{ .client = null, .server = limits, .config = config });
    _ = try h.control(.client);
    try h.run();
}

/// A bare client opens a request stream and writes `bytes` on it.
pub fn rawRequest(comptime T: type, h: *Harness(T), bytes: []const u8, fin: bool) !StreamId {
    const id = try h.open(.client, .bidi);
    try h.write(.client, id, bytes);
    if (fin) h.finish(.client, id);
    try h.run();
    return id;
}

fn head(out: *Bytes, fields: []const Field) ![]const u8 {
    out.clearRetainingCapacity();
    try harness.headersFrame(out, gpa, fields);
    return out.items;
}

fn requestFields(comptime extra: []const Field) []const Field {
    return &(get[0..get.len].* ++ extra[0..extra.len].*);
}

const off: session.Rate = .{ .burst = std.math.maxInt(u32), .per_second = 0 };

// ── rows of the attack table ────────────────────────────────────────────────

test "row 19: requests cancelled before they are answered, again and again" {
    inline for (both) |T| {
        for ([_]bool{ false, true }) |provoked| for ([_]session.Rate{ .{ .burst = 100, .per_second = 10 }, off }) |rate| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{ .resets = rate }, .{ .max_streams_bidi = 400 });
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            // The client cancels, or makes the server do it: a body short of its content-length.
            const request = try head(&bytes, if (provoked) &(post ++ [_]Field{field("content-length", "5")}) else &get);
            for (0..150) |_| {
                const id = try h.open(.client, .bidi);
                try h.write(.client, id, request);
                if (provoked) h.finish(.client, id) else {
                    h.t(.client).reset(id, code.request_cancelled);
                    h.t(.client).stopSending(id, code.request_cancelled);
                }
                _ = try h.turn();
                if (h.end(.server).code != null) break;
            }
            try h.run();
            try testing.expectEqual(if (rate.burst == 100) @as(?u62, code.excessive_load) else null, h.end(.server).code);
        };
    }
}

test "row 20: a head or a body that never comes" {
    inline for (both) |T| {
        // The head.
        for ([_]u64{ 10 * second, 0 }) |limit| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{ .head_timeout = limit, .body_timeout = 0 }, .{});
            defer h.deinit();
            const id = try rawRequest(T, &h, "\x01\x20\x00", false);
            try testing.expectEqual(@as(usize, 1), h.ses(.server).live());
            try testing.expectEqual(limit != 0, h.ses(.server).nextDeadline(h.now) != null);
            try h.wait(9 * second);
            // More of the head does not extend it.
            try h.write(.client, id, "\x00");
            try h.wait(2 * second);
            // Nobody has seen the request: it may be sent again (RFC 9114 section 4.1.1).
            try testing.expectEqual(if (limit != 0) @as(?u62, code.request_rejected) else null, h.raw(.client, id).reset);
            try testing.expectEqual(if (limit != 0) @as(?u62, code.request_rejected) else null, h.raw(.client, id).stopped);
            try testing.expectEqual(@as(usize, if (limit != 0) 0 else 1), h.ses(.server).live());
        }
        // The body: every octet starts the time again.
        for ([_]u64{ 60 * second, 0 }) |limit| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{ .body_timeout = limit }, .{});
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            const id = try rawRequest(T, &h, try head(&bytes, &post), false);
            try h.wait(50 * second);
            try h.write(.client, id, "\x00\x05ab");
            try h.run();
            try h.wait(50 * second);
            try testing.expectEqual(null, h.raw(.client, id).reset);
            try h.wait(11 * second);
            try testing.expectEqual(if (limit != 0) @as(?u62, code.request_cancelled) else null, h.raw(.client, id).reset);
            try testing.expectEqual(if (limit != 0) @as(?u62, code.request_cancelled) else null, h.seen(.server, id).failed);
        }
    }
}

test "row 23: a field section too large, by its size, its count and its declared length" {
    inline for (both) |T| {
        const many = requestFields(&@as([10]Field, @splat(field("x", "y"))));
        const long = requestFields(&.{field("x", &@as([300]u8, @splat('a')))});
        const Row = struct { fields: []const Field, limits: Limits, refused: bool };
        for ([_]Row{
            .{ .fields = long, .limits = .{ .max_field_section_size = 250 }, .refused = true },
            .{ .fields = long, .limits = .{}, .refused = false },
            .{ .fields = many, .limits = .{ .max_fields = 8 }, .refused = true },
            .{ .fields = many, .limits = .{}, .refused = false },
        }) |row| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, row.limits, .{});
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            const id = try rawRequest(T, &h, try head(&bytes, row.fields), false);
            const seen = h.seen(.server, id);
            try testing.expectEqual(row.refused, seen.too_large);
            try testing.expectEqual(@as(u32, @intFromBool(!row.refused)), seen.heads);
            try testing.expectEqual(null, h.end(.server).code);
            if (!row.refused) continue;
            // It can still be answered.
            try h.ses(.server).sendHead(h.t(.server), id, &.{field(":status", "431")}, true, h.now);
            try h.run();
            try testing.expect(h.raw(.client, id).fin);
        }
        // Trailers: a stream error.
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{ .max_field_section_size = 250 }, .{});
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.headersFrame(&bytes, gpa, &post);
        try harness.headersFrame(&bytes, gpa, &.{field("x", &@as([300]u8, @splat('a')))});
        const id = try rawRequest(T, &h, bytes.items, false);
        try testing.expectEqual(@as(?u62, code.excessive_load), h.raw(.client, id).reset);
    }
}

/// Counts what is held.
pub const Counting = struct {
    inner: std.mem.Allocator,
    held: usize = 0,
    peak: usize = 0,
    /// Blocks asked for.
    calls: usize = 0,

    pub fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn moved(c: *Counting, from: usize, to: usize) void {
        c.held = c.held - from + to;
        c.peak = @max(c.peak, c.held);
    }
    fn alloc(p: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(p));
        const got = c.inner.rawAlloc(n, a, ra) orelse return null;
        c.moved(0, n);
        c.calls += 1;
        return got;
    }
    fn resize(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(p));
        if (!c.inner.rawResize(m, a, n, ra)) return false;
        c.moved(m.len, n);
        return true;
    }
    fn remap(p: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(p));
        const got = c.inner.rawRemap(m, a, n, ra) orelse return null;
        c.moved(m.len, n);
        return got;
    }
    fn free(p: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(p));
        c.inner.rawFree(m, a, ra);
        c.moved(m.len, 0);
    }
};

test "row 26: a huge length on a HEADERS frame claims no memory" {
    inline for (both) |T| {
        for ([_]u32{ 64 * 1024, std.math.maxInt(u32) }) |limit| {
            var counting: Counting = .{ .inner = gpa };
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .client = null, .server = .{ .max_field_section_size = limit }, .session_gpa = counting.allocator() });
            defer h.deinit();
            _ = try h.control(.client);
            try h.run();
            const before = counting.held;
            // HEADERS of 2^30 octets, of which 200000 come.
            const id = try rawRequest(T, &h, "\x01\xc0\x00\x00\x00\x40\x00\x00\x00", false);
            try testing.expect(counting.held - before < 4096);
            try h.write(.client, id, &@as([200_000]u8, @splat(0)));
            try h.run();
            try testing.expectEqual(limit == 64 * 1024, counting.held - before < 4096);
            try testing.expectEqual(limit == 64 * 1024, h.seen(.server, id).too_large);
        }
    }
}

test "row 27: PRIORITY_UPDATE for streams that are not there" {
    inline for (both) |T| {
        for ([_]session.Rate{ .{ .burst = 50, .per_second = 0 }, off }) |rate| {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .client = null, .server = .{ .glitches = rate, .max_priority_updates = 100, .max_streams_bidi = 300 } });
            defer h.deinit();
            const control = try h.control(.client);
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            for (0..200) |i| {
                var id: [4]u8 = undefined;
                const n = try @import("quic").varint.write(&id, @intCast(4 * i));
                try harness.frameOf(&bytes, gpa, 0xf0700, id[0..n]);
            }
            try h.write(.client, control, bytes.items);
            try h.run();
            try testing.expect(h.ses(.server).updates.items.len <= 100);
            try testing.expectEqual(if (rate.burst == 50) @as(?u62, code.excessive_load) else null, h.end(.server).code);
        }
        // Beyond the limit of streams, and for what is no request stream.
        for ([_][]const u8{ "\xc0\x00\x00\x00\x00\x00\x04\xb0u=1", "\x02u=1" }) |payload| {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .client = null });
            defer h.deinit();
            const control = try h.control(.client);
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            try harness.frameOf(&bytes, gpa, 0xf0700, payload);
            try h.write(.client, control, bytes.items);
            try h.run();
            try testing.expectEqual(@as(?u62, code.id_error), h.end(.server).code);
        }
    }
}

test "row 28: frames with nothing in them" {
    inline for (both) |T| {
        const flood = [_][]const u8{ "\x00\x00", "\x21\x00", "\x21\x01x" };
        for (flood) |one| for ([_]session.Rate{ .{ .burst = 1000, .per_second = 33 }, off }) |rate| {
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, .{ .glitches = rate }, .{ .stream_buffer = 8192, .connection_buffer = 32768 });
            defer h.deinit();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            try harness.headersFrame(&bytes, gpa, &post);
            for (0..1100) |_| try bytes.appendSlice(gpa, one);
            _ = try rawRequest(T, &h, bytes.items, false);
            try testing.expectEqual(if (rate.burst == 1000) @as(?u62, code.excessive_load) else null, h.end(.server).code);
        };
    }
}

test "an honest peer's greased frames stay far from the limit" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, .{ .glitches = .{ .burst = 1000, .per_second = 0 } }, .{});
        defer h.deinit();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.frameOf(&bytes, gpa, 0x21, "grease");
        try harness.headersFrame(&bytes, gpa, &get);
        for (0..100) |_| {
            const id = try h.open(.client, .bidi);
            try h.write(.client, id, bytes.items);
            h.finish(.client, id);
        }
        try h.run();
        try testing.expectEqual(null, h.end(.server).code);
        try testing.expectEqual(@as(usize, 100), h.end(.server).streams.count());
        for (h.end(.server).streams.values()) |seen| try testing.expect(seen.ended);
        try testing.expect(h.ses(.server).glitches.spent <= 100 * second);
    }
}

// ── readers ─────────────────────────────────────────────────────────────────

test "a body nobody reads is given up by the clock, and the request can still be answered" {
    inline for (both) |T| {
        for ([_]u64{ 60 * second, 0 }) |limit| {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .server = .{ .stuck_reader = limit } });
            defer h.deinit();
            h.end(.server).read = false;
            const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
            try h.sendAll(.client, id, "unread", false);
            try h.run();
            try h.wait(59 * second);
            try testing.expectEqual(null, h.seen(.server, id).abandoned);
            // One octet taken starts the time again.
            var one: [1]u8 = undefined;
            try testing.expectEqual(@as(usize, 1), try h.ses(.server).readBody(h.t(.server), id, &one, h.now));
            try h.run();
            try h.wait(59 * second);
            try testing.expectEqual(null, h.seen(.server, id).abandoned);
            try h.wait(2 * second);
            const want: ?u62 = if (limit != 0) code.request_cancelled else null;
            try testing.expectEqual(want, h.seen(.server, id).abandoned);
            try testing.expectEqual(want, h.seen(.client, id).stopped);
            try h.ses(.server).sendHead(h.t(.server), id, &ok, true, h.now);
            try h.run();
            try testing.expect(h.seen(.client, id).ended);
            try h.blameless();
        }
    }
}

/// An echo at the server: it reads what it can send on.
fn Echo(comptime T: type) type {
    return struct {
        buf: [4096]u8 = undefined,
        have: usize = 0,
        sent: usize = 0,
        finished: bool = false,

        fn step(e: *@This(), h: *Harness(T), id: StreamId) !bool {
            var progress = false;
            while (!e.finished) {
                if (e.sent == e.have) {
                    e.sent = 0;
                    e.have = h.ses(.server).readBody(h.t(.server), id, &e.buf, h.now) catch 0;
                    if (e.have == 0) {
                        if (h.seen(.server, id).ended or h.seen(.server, id).abandoned != null) {
                            _ = h.ses(.server).sendData(h.t(.server), id, "", true, h.now) catch return progress;
                            e.finished = true;
                        }
                        return progress;
                    }
                }
                const n = h.ses(.server).sendData(h.t(.server), id, e.buf[e.sent..e.have], false, h.now) catch {
                    h.ses(.server).stopBody(h.t(.server), id, code.no_error);
                    e.finished = true;
                    return progress;
                };
                e.sent += n;
                if (n != 0) progress = true;
                if (e.sent != e.have) return progress;
            }
            return progress;
        }
    };
}

test "a slow reader of a 4 MiB echo: throttled where streams are apart, given up where not" {
    const total = 4 << 20;
    const up = try gpa.alloc(u8, total);
    defer gpa.free(up);
    _ = pattern(up, 3);
    inline for (both) |T| {
        const bound = 64 * 1024;
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = .{ .max_held_stream = bound }, .config = .{ .stream_buffer = 16 * 1024, .connection_buffer = 64 * 1024 } });
        defer h.deinit();
        h.end(.server).read = false;
        h.end(.client).slow = 1000;
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        try h.ses(.server).sendHead(h.t(.server), id, &ok, false, h.now);
        var echo: Echo(T) = .{};
        var at: usize = 0;
        var most: usize = 0;
        var uploading = true;
        var idle: u32 = 0;
        var turns: u32 = 0;
        while (idle < 3) : (turns += 1) {
            try testing.expect(turns < 100_000);
            var progress = false;
            if (uploading) {
                if (h.ses(.client).sendData(h.t(.client), id, up[at..], true, h.now)) |n| {
                    at += n;
                    if (n != 0) progress = true;
                    if (at == total) uploading = false;
                } else |_| uploading = false;
            }
            if (try h.turn()) progress = true;
            if (try echo.step(&h, id)) progress = true;
            most = @max(most, h.ses(.server).heldOctets());
            idle = if (progress) 0 else idle + 1;
        }
        try testing.expect(most <= bound);
        try testing.expectEqual(null, h.end(.server).code);
        try testing.expectEqual(null, h.end(.client).code);
        const client = h.seen(.client, id);
        const server = h.seen(.server, id);
        if (T.caps.per_stream_backpressure) {
            // The bound was reached, and the client only slowed down.
            try testing.expect(most > bound - 16 * 1024);
            try testing.expectEqual(null, server.abandoned);
            try testing.expectEqual(null, client.abandoned);
            try testing.expect(client.ended);
            try testing.expectEqualSlices(u8, up, client.body.items);
        } else {
            // One side gave up reading, the other was told; the connection goes on.
            try testing.expect(server.abandoned != null or client.abandoned != null);
            if (server.abandoned) |c| try testing.expectEqual(@as(u62, code.excessive_load), c);
            if (client.abandoned) |c| try testing.expectEqual(@as(u62, code.excessive_load), c);
            try testing.expectEqualSlices(u8, up[0..client.body.items.len], client.body.items);
            const after = try h.ses(.client).request(h.t(.client), &get, true, h.now);
            try h.run();
            try testing.expectEqual(@as(u32, 1), h.seen(.server, after).heads);
        }
        try h.blameless();
    }
}

// ── a close ─────────────────────────────────────────────────────────────────

/// Moves octets between the transports while the client's session is not looking.
fn deliver(comptime T: type, h: *Harness(T)) void {
    for (0..200) |_| {
        _ = h.pair.step();
        while (h.t(.server).event()) |e| h.ses(.server).handle(h.t(.server), e, h.now);
        while (h.ses(.server).next(h.t(.server), h.now)) |_| {}
    }
}

test "an answer that came with the close is delivered before it, a cut one fails" {
    inline for (both) |T| {
        for ([_]bool{ true, false }) |whole| for ([_]bool{ true, false }) |reads| {
            var h: Harness(T) = undefined;
            var config: T.Config = .{};
            if (@hasField(T.Config, "luck")) config.luck = false;
            try h.init(gpa, .{ .config = config });
            defer h.deinit();
            const id = try h.ses(.client).request(h.t(.client), &get, true, h.now);
            try h.run();
            h.end(.client).read = reads;
            const s = h.ses(.server);
            try s.sendHead(h.t(.server), id, &ok, false, h.now);
            _ = try s.sendData(h.t(.server), id, "the answer", whole, h.now);
            deliver(T, &h);
            h.t(.server).close(code.no_error, "");
            _ = h.pair.step();
            try h.run();
            const seen = h.seen(.client, id);
            const log = h.end(.client).log.items;
            try testing.expectEqual(@as(u32, 1), seen.heads);
            try testing.expect(h.end(.client).closed != null);
            if (!reads) {
                // Read after `.closed`, and the end is reported then.
                try testing.expectEqualStrings("", seen.body.items);
                var buf: [64]u8 = undefined;
                const n = try h.ses(.client).readBody(h.t(.client), id, &buf, h.now);
                try testing.expectEqualStrings("the answer", buf[0..n]);
                try h.run();
            } else {
                try testing.expectEqualStrings("the answer", seen.body.items);
                try testing.expect(std.mem.endsWith(u8, log, "closed "));
            }
            try testing.expectEqual(whole, seen.ended);
            try testing.expectEqual(if (whole) null else @as(?u62, code.request_cancelled), seen.failed);
            try testing.expectError(error.Closed, h.ses(.client).request(h.t(.client), &get, true, h.now));
            try h.blameless();
        };
    }
}

test "GOAWAY in two phases: what was accepted is answered, what came late is rejected" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const first = try c.request(h.t(.client), &get, true, h.now);
        const second_ = try c.request(h.t(.client), &get, true, h.now);
        try h.run();
        h.ses(.server).shutdown(h.t(.server), .announce);
        try h.run();
        try testing.expectEqual(@as(?u62, std.math.maxInt(u62) - 3), h.end(.client).goaway);
        try testing.expectError(error.GoingAway, c.request(h.t(.client), &get, true, h.now));
        h.ses(.server).shutdown(h.t(.server), .final);
        try h.run();
        try testing.expectEqual(@as(?u62, 8), h.end(.client).goaway);
        for ([_]StreamId{ first, second_ }) |id| {
            try h.ses(.server).sendHead(h.t(.server), id, &ok, true, h.now);
        }
        try h.run();
        for ([_]StreamId{ first, second_ }) |id| try testing.expect(h.seen(.client, id).ended and h.seen(.client, id).delivered == true);
        try testing.expectEqual(null, h.end(.client).code);
        try h.blameless();
    }
}

test "a request on its way when the final GOAWAY leaves is rejected" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        try h.run();
        h.ses(.server).shutdown(h.t(.server), .final);
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        try testing.expectEqual(@as(?u62, 0), h.end(.client).goaway);
        // The reset of the stream may overtake the GOAWAY; either says that it may be sent again.
        const got = h.seen(.client, id);
        try testing.expectEqual(@as(?u62, code.request_rejected), got.failed orelse got.reset);
        try testing.expectEqual(@as(u32, 0), h.seen(.server, id).heads);
        try testing.expectEqual(@as(usize, 0), h.ses(.client).live());
        try h.blameless();
    }
}

// ── priorities ──────────────────────────────────────────────────────────────

test "priorities: the request's field, PRIORITY_UPDATE before and behind the stream" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const c = h.ses(.client);
        const id = try c.request(h.t(.client), &(get ++ [_]Field{field("priority", "u=1, i")}), true, h.now);
        try h.run();
        const s = h.ses(.server);
        try testing.expectEqual(transport.Priority{ .urgency = 1, .incremental = true }, s.streams.items[0].priority);
        c.reprioritize(h.t(.client), id, .{ .urgency = 6 });
        try h.run();
        try testing.expectEqual(transport.Priority{ .urgency = 6 }, s.streams.items[0].priority);
        try h.blameless();

        var raw: Harness(T) = undefined;
        try raw.init(gpa, .{ .client = null });
        defer raw.deinit();
        const control = try raw.control(.client);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.frameOf(&bytes, gpa, 0xf0700, "\x00u=0");
        try harness.frameOf(&bytes, gpa, 0xf0700, "\x00u=2");
        try raw.write(.client, control, bytes.items);
        try raw.run();
        bytes.clearRetainingCapacity();
        _ = try rawRequest(T, &raw, try head(&bytes, &(get ++ [_]Field{field("priority", "u=5")})), true);
        // The frame overrides the field (RFC 9218 section 7).
        try testing.expectEqual(transport.Priority{ .urgency = 2 }, raw.ses(.server).streams.items[0].priority);
    }
}

test "writable is told in the order of the priorities" {
    var h: Harness(SocketModel) = undefined;
    try h.init(gpa, .{});
    defer h.deinit();
    const Wanted = struct { field: []const u8, rank: usize };
    // Asked in this order; told by urgency, those that are not incremental first and by id.
    const wanted = [_]Wanted{ .{ .field = "u=5", .rank = 4 }, .{ .field = "u=1, i", .rank = 2 }, .{ .field = "u=3", .rank = 3 }, .{ .field = "u=1", .rank = 0 }, .{ .field = "u=1", .rank = 1 } };
    var ids: [wanted.len]StreamId = undefined;
    for (wanted, &ids) |w, *id| {
        id.* = try h.ses(.client).request(h.t(.client), &(get ++ [_]Field{field("priority", w.field)}), true, h.now);
    }
    try h.run();
    const s = h.ses(.server);
    for (s.streams.items) |st| {
        st.want_writable = true;
        st.queued = true;
    }
    var order: [wanted.len]StreamId = undefined;
    for (&order) |*o| o.* = s.next(h.t(.server), h.now).?.writable;
    for (wanted, ids) |w, id| try testing.expectEqual(id, order[w.rank]);
}

// ── QPACK's dynamic table and blocked streams ───────────────────────────────

pub const table_limits: Limits = .{ .qpack_max_table_capacity = 4096, .qpack_max_blocked_streams = 16, .encoder_table_capacity = 4096 };

test "both sides with a dynamic table" {
    inline for (both) |T| {
        for (0..8) |seed| {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .client = table_limits, .server = table_limits, .seed = seed });
            defer h.deinit();
            try h.run();
            var ids: [20]StreamId = undefined;
            for (&ids, 0..) |*id, i| {
                id.* = try h.ses(.client).request(h.t(.client), &(post ++ [_]Field{field("x-long-repeated-name", "a value that is worth an entry")}), false, h.now);
                try h.sendAll(.client, id.*, "body", true);
                if (i % 4 == 3) try h.run();
            }
            try h.run();
            for (ids) |id| {
                const seen = h.seen(.server, id);
                try testing.expect(std.mem.endsWith(u8, seen.fields.items, "x-long-repeated-name: a value that is worth an entry\n"));
                try testing.expectEqualStrings("body", seen.body.items);
                try h.ses(.server).sendHead(h.t(.server), id, &(ok ++ [_]Field{field("x-served-by", "one and the same server")}), true, h.now);
            }
            try h.run();
            for (ids) |id| try testing.expectEqualStrings(":status: 200\nx-served-by: one and the same server\n", h.seen(.client, id).fields.items);
            try testing.expect(h.ses(.server).decoder.?.insertCount() != 0);
            try testing.expect(h.ses(.client).decoder.?.insertCount() != 0);
            try testing.expectEqual(null, h.end(.client).code);
            try testing.expectEqual(null, h.end(.server).code);
            try h.blameless();
        }
    }
}

/// GET https a /, and one field from the dynamic table's first entry.
pub const blocked_head = "\x01\x09\x02\x00\xd1\xd7\x50\x01a\xc1\x80";
/// Set the capacity to 4096, then insert `x: y`.
pub const instructions = "\x3f\xe1\x1f\x41x\x01y";

test "a section that waits for its table entry, with a body and the end behind it" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, .{});
        defer h.deinit();
        const encoder = try h.uni(.client, "\x02");
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try bytes.appendSlice(gpa, blocked_head);
        var body: [5000]u8 = undefined;
        try harness.frameOf(&bytes, gpa, 0x00, pattern(&body, 9));
        const id = try rawRequest(T, &h, bytes.items, true);
        try testing.expectEqual(@as(u32, 0), h.seen(.server, id).heads);
        // Its octets do not stay in the transport.
        try testing.expect(h.ses(.server).heldOctets() >= body.len);
        try h.write(.client, encoder, instructions);
        try h.run();
        const seen = h.seen(.server, id);
        try testing.expectEqualStrings(":method: GET\n:scheme: https\n:authority: a\n:path: /\nx: y\n", seen.fields.items);
        try testing.expectEqualSlices(u8, &body, seen.body.items);
        try testing.expect(seen.ended);
        try testing.expectEqual(@as(usize, 0), h.ses(.server).heldOctets());
        // The decoder's acknowledgment left on its stream.
        var acknowledged = false;
        for (h.end(.client).raw.values()) |r| {
            if (r.octets.items.len > 1 and r.octets.items[0] == 0x03) acknowledged = true;
        }
        try testing.expect(acknowledged);
        try h.blameless();
    }
}

test "a blocked stream is under the head timeout" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, .{});
        defer h.deinit();
        const id = try rawRequest(T, &h, blocked_head, false);
        try h.wait(11 * second);
        try testing.expectEqual(@as(?u62, code.request_rejected), h.raw(.client, id).reset);
    }
}

test "a section unblocked late leaves its request under the body timeout" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, .{});
        defer h.deinit();
        const encoder = try h.uni(.client, "\x02");
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.headersFrame(&bytes, gpa, &post);
        try harness.frameOf(&bytes, gpa, 0x00, "up");
        // Trailers that wait for the first entry of the table.
        try harness.frameOf(&bytes, gpa, 0x01, "\x02\x00\x80");
        const id = try rawRequest(T, &h, bytes.items, false);
        try h.wait(50 * second);
        try h.write(.client, encoder, instructions);
        try h.run();
        // The table entry is progress: the time starts anew with it.
        try testing.expect(h.seen(.server, id).trailers);
        try testing.expectEqual(null, h.seen(.server, id).failed);
        // The FIN never comes.
        try h.wait(50 * second);
        try testing.expectEqual(null, h.seen(.server, id).failed);
        try h.wait(11 * second);
        try testing.expectEqual(@as(?u62, code.request_cancelled), h.seen(.server, id).failed);
        try testing.expectEqual(@as(?u62, code.request_cancelled), h.raw(.client, id).reset);
        try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
    }
}

test "row 24: more streams or octets blocked than allowed" {
    inline for (both) |T| {
        for ([_]u16{ 1, 2 }) |allowed| {
            var limits = table_limits;
            limits.qpack_max_blocked_streams = allowed;
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, limits, .{});
            defer h.deinit();
            _ = try rawRequest(T, &h, blocked_head, false);
            _ = try rawRequest(T, &h, blocked_head, false);
            try testing.expectEqual(if (allowed == 1) @as(?u62, 0x200) else null, h.end(.server).code);
        }
        // Two sections of 40000 octets: above the 64 KiB held for all of them.
        var h: Harness(T) = undefined;
        try serverAlone(T, &h, table_limits, .{ .stream_buffer = 64 * 1024, .connection_buffer = 256 * 1024 });
        defer h.deinit();
        var section: Bytes = .empty;
        defer section.deinit(gpa);
        // Required Insert Count 1, then a literal `x` of 40000 octets (length behind a 7-bit prefix).
        try section.appendSlice(gpa, "\x02\x00\x21x\x7f\xc1\xb7\x02");
        try section.appendSlice(gpa, &@as([40_000]u8, @splat('a')));
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.frameOf(&bytes, gpa, 0x01, section.items);
        const one = try rawRequest(T, &h, bytes.items, false);
        const two = try rawRequest(T, &h, bytes.items, false);
        try testing.expectEqual(null, h.raw(.client, one).reset);
        try testing.expectEqual(@as(?u62, code.excessive_load), h.raw(.client, two).reset);
    }
}

test "row 25: acknowledgments the peer does not take" {
    inline for (both) |T| {
        for ([_]u32{ 64, std.math.maxInt(u32) }) |backlog| {
            var limits = table_limits;
            limits.max_decoder_backlog = backlog;
            var h: Harness(T) = undefined;
            try serverAlone(T, &h, limits, .{ .stream_buffer = 64, .connection_buffer = if (T.caps.per_stream_backpressure) 8192 else 200, .max_streams_bidi = 1000 });
            defer h.deinit();
            _ = try h.uni(.client, "\x02" ++ instructions);
            try h.run();
            h.end(.client).deaf = true;
            for (0..400) |_| {
                _ = try rawRequest(T, &h, blocked_head, true);
                if (h.end(.server).code != null) break;
            }
            try testing.expectEqual(if (backlog == 64) @as(?u62, code.excessive_load) else null, h.end(.server).code);
        }
    }
}

// ── codes and errors of the calls ───────────────────────────────────────────

test "a code of 62 bits reaches the peer as the transport can carry it" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        const id = try h.ses(.client).request(h.t(.client), &post, false, h.now);
        try h.run();
        const large: u62 = 0x1f * (1 << 40) + 0x21;
        h.ses(.client).abort(h.t(.client), id, large);
        try h.run();
        try testing.expectEqual(@as(?u62, transport.fitCode(T.caps, large)), h.seen(.server, id).reset);
        try testing.expectEqual(!T.caps.wide_error_codes, h.seen(.server, id).reset.? == code.no_error);
        // Nothing is told of a stream we aborted.
        try testing.expectEqual(null, h.seen(.client, id).failed);
        try h.blameless();
    }
}

test "what the calls refuse" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = .{ .max_streams_bidi = 1, .stream_buffer = 256, .connection_buffer = 1024 } });
        defer h.deinit();
        const c = h.ses(.client);
        const q = h.t(.client);
        try testing.expectError(error.InvalidMessage, c.request(q, &ok, true, h.now));
        const id = try c.request(q, &post, false, h.now);
        try testing.expectError(error.StreamLimit, c.request(q, &get, true, h.now));
        try testing.expectError(error.InvalidMessage, c.sendHead(q, id, &ok, false, h.now));
        try testing.expectError(error.InvalidMessage, c.sendTrailers(q, id, &ok, h.now));
        const big: [3000]u8 = @splat('b');
        const taken = try c.sendData(q, id, &big, false, h.now);
        try testing.expect(taken < big.len);
        // A frame is announced for the rest.
        try testing.expectError(error.FrameOwed, c.sendData(q, id, "", true, h.now));
        try testing.expectError(error.FrameOwed, c.sendTrailers(q, id, &.{}, h.now));
        try h.sendAll(.client, id, big[taken..], true);
        try testing.expectError(error.Finished, c.sendData(q, id, "x", false, h.now));
        try testing.expectError(error.UnknownStream, c.sendData(q, @fromBackingInt(400), "x", false, h.now));
        try h.run();
        try testing.expect(h.seen(.client, id).writable != 0 or taken != 0);
        try testing.expectEqualSlices(u8, &big, h.seen(.server, id).body.items);
        const s = h.ses(.server);
        const st = h.t(.server);
        try testing.expectError(error.InvalidMessage, s.sendHead(st, id, &.{field(":status", "100")}, true, h.now));
        try testing.expectError(error.InvalidMessage, s.sendData(st, id, "early", false, h.now));
        try s.sendHead(st, id, &ok, true, h.now);
        try h.run();
        try testing.expect(h.end(.client).can_request != 0);
        const second_ = try c.request(q, &get, true, h.now);
        try h.run();
        s.stopBody(st, second_, code.no_error);
        c.abort(q, second_, code.request_cancelled);
        try h.run();
        try testing.expectError(error.UnknownStream, s.sendHead(st, second_, &ok, true, h.now));
        c.close(q, code.no_error);
        try h.run();
        try testing.expectError(error.Closed, c.sendData(q, id, "x", false, h.now));
        var buf: [8]u8 = undefined;
        try testing.expectError(error.Closed, c.readBody(q, id, &buf, h.now));
        try testing.expectEqual(@as(?u62, code.no_error), h.end(.client).code);
        try h.blameless();
    }
}

test "the peer's limit of the field section holds for what we send" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = .{ .max_field_section_size = 300 } });
        defer h.deinit();
        try h.run();
        const long = get ++ [_]Field{field("x", &@as([300]u8, @splat('a')))};
        try testing.expectError(error.FieldSectionTooLarge, h.ses(.client).request(h.t(.client), &long, true, h.now));
        try testing.expectEqual(@as(usize, 0), h.ses(.client).live());
        try h.run();
    }
}

test "limits known late, and early data refused" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = .{ .limits_at_handshake = true } });
        defer h.deinit();
        try h.run();
        try testing.expectError(error.StreamLimit, h.ses(.client).request(h.t(.client), &get, true, h.now));
        h.pair.completeHandshake();
        try h.run();
        try testing.expect(h.end(.client).can_request != 0 and h.end(.server).settings != null);
        const id = try h.ses(.client).request(h.t(.client), &get, true, h.now);
        try h.run();
        try testing.expectEqual(@as(u32, 1), h.seen(.server, id).heads);
        try h.blameless();

        var early: Harness(T) = undefined;
        try early.init(gpa, .{ .config = .{ .early_data = .rejected } });
        defer early.deinit();
        const lost = try early.ses(.client).request(early.t(.client), &get, true, early.now);
        try early.run();
        early.pair.completeHandshake();
        try early.run();
        try testing.expect(early.end(.client).rejected);
        const again = try early.ses(.client).request(early.t(.client), &get, true, early.now);
        try testing.expectEqual(lost, again);
        try early.run();
        try testing.expectEqual(@as(u32, 1), early.seen(.server, again).heads);
        try testing.expect(early.end(.server).settings != null);
        try early.blameless();
    }
}

test "a request taken in early data says so" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .config = .{ .early_data = .accepted } });
        defer h.deinit();
        const id = try h.ses(.client).request(h.t(.client), &get, true, h.now);
        try h.run();
        try testing.expect(h.seen(.server, id).early);
        h.pair.completeHandshake();
        const late = try h.ses(.client).request(h.t(.client), &get, true, h.now);
        try h.run();
        try testing.expect(!h.seen(.server, late).early);
    }
}

test "our own control stream stopped by the peer" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null });
        defer h.deinit();
        _ = try h.control(.client);
        try h.run();
        for (h.end(.client).raw.keys()) |id| {
            if (id.dir() == .uni and id.initiator() == .server) h.t(.client).stopSending(id, code.no_error);
        }
        try h.run();
        try testing.expectEqual(@as(?u62, code.closed_critical_stream), h.end(.server).code);
    }
}

// ── messages without a body ─────────────────────────────────────────────────

test "HEAD, 204 and 304 answers carry a length and no body; interim answers come first" {
    inline for (both) |T| {
        const head_request = [_]Field{ field(":method", "HEAD"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/") };
        const Row = struct { request: []const Field, status: []const u8, data: bool, broken: bool };
        for ([_]Row{
            .{ .request = &head_request, .status = "200", .data = false, .broken = false },
            .{ .request = &head_request, .status = "200", .data = true, .broken = true },
            .{ .request = &get, .status = "204", .data = false, .broken = false },
            .{ .request = &get, .status = "304", .data = false, .broken = false },
            .{ .request = &get, .status = "304", .data = true, .broken = true },
            // The length is owed.
            .{ .request = &get, .status = "200", .data = false, .broken = true },
        }) |row| {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .server = null });
            defer h.deinit();
            _ = try h.control(.server);
            const id = try h.ses(.client).request(h.t(.client), row.request, true, h.now);
            try h.run();
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            try harness.headersFrame(&bytes, gpa, &.{field(":status", "103")});
            try harness.headersFrame(&bytes, gpa, &.{ field(":status", row.status), field("content-length", "3") });
            if (row.data) try harness.frameOf(&bytes, gpa, 0x00, "abc");
            try h.write(.server, id, bytes.items);
            h.finish(.server, id);
            try h.run();
            const seen = h.seen(.client, id);
            try testing.expectEqual(@as(u32, 2), seen.heads);
            try testing.expectEqual(!row.broken, seen.ended);
            try testing.expectEqual(if (row.broken) @as(?u62, code.message_error) else null, seen.failed);
            try testing.expectEqual(null, h.end(.client).code);
        }
    }
}

// ── memory ──────────────────────────────────────────────────────────────────

/// A request with a body and its answer; every error of memory is one the session may report.
fn exchange(comptime T: type, failing: std.mem.Allocator, limits: Limits) !void {
    var h: Harness(T) = undefined;
    var config: T.Config = .{};
    if (@hasField(T.Config, "luck")) config.luck = false;
    try h.init(gpa, .{ .client = limits, .server = limits, .session_gpa = failing, .config = config });
    defer h.deinit();
    try h.run();
    const id = h.ses(.client).request(h.t(.client), &(post ++ [_]Field{field("x-a", "a repeated value")}), false, h.now) catch |err| switch (err) {
        error.OutOfMemory, error.Closed => return,
        else => return err,
    };
    _ = h.ses(.client).sendData(h.t(.client), id, "up", true, h.now) catch |err| switch (err) {
        error.OutOfMemory, error.Closed => return,
        else => return err,
    };
    try h.run();
    if (h.end(.server).closed != null or h.end(.client).closed != null) return;
    h.ses(.server).sendHead(h.t(.server), id, &ok, false, h.now) catch |err| switch (err) {
        // The request's stream did not come to be.
        error.OutOfMemory, error.Closed, error.UnknownStream, error.Stopped => return,
        else => return err,
    };
    _ = h.ses(.server).sendData(h.t(.server), id, "down", true, h.now) catch |err| switch (err) {
        error.OutOfMemory, error.Closed, error.UnknownStream, error.Stopped => return,
        else => return err,
    };
    try h.run();
    // A memory error that was swallowed would leave the request half done with no one told.
    if (h.end(.server).closed != null or h.end(.client).closed != null) return;
    try testing.expectEqualStrings("up", h.seen(.server, id).body.items);
    try testing.expectEqualStrings("down", h.seen(.client, id).body.items);
    try testing.expect(h.seen(.client, id).ended and h.seen(.server, id).ended);
}

test "no memory, at every step" {
    inline for (both) |T| {
        for ([_]Limits{ .{}, table_limits }) |limits| {
            var index: usize = 0;
            while (true) : (index += 1) {
                var failing: testing.FailingAllocator = .init(gpa, .{ .fail_index = index });
                try exchange(T, failing.allocator(), limits);
                try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
                if (!failing.has_induced_failure) break;
                try testing.expect(index < 500);
            }
        }
    }
}

test "the headers of many DATA frames share one block, and none stays" {
    const data: [70_000]u8 = @splat('d');
    inline for (both) |T| {
        var counting: Counting = .{ .inner = gpa };
        var h: Harness(T) = undefined;
        var config: T.Config = .{};
        config.stream_buffer = 48 * 1024;
        config.connection_buffer = 128 * 1024;
        if (@hasField(T.Config, "luck")) config.luck = false;
        try h.init(gpa, .{ .client = null, .session_gpa = counting.allocator(), .config = config });
        defer h.deinit();
        _ = try h.control(.client);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        const id = try rawRequest(T, &h, try head(&bytes, &get), true);
        const s = h.ses(.server);
        // Before the head: its block stays for the first frame's header, and goes with that call.
        const before = counting;
        try s.sendHead(h.t(.server), id, &ok, false, h.now);
        try h.run();
        var at: usize = 0;
        var turns: usize = 0;
        var most: usize = 0;
        while (at < data.len) : (turns += 1) {
            try testing.expect(turns < 100);
            const calls = counting.calls;
            const n = try s.sendData(h.t(.server), id, data[at..], false, h.now);
            try testing.expect(counting.calls - calls <= 1);
            most = @max(most, n);
            at += n;
            try h.run();
        }
        // Some call wrote more than one header.
        try testing.expect(most > 16 * 1024);
        try testing.expectEqual(before.held, counting.held);
    }
}

test "the header of a body's first frame goes into the block of its head, a large head's block does not stay" {
    const long: [400]u8 = @splat('v');
    const large = ok ++ [_]Field{field("x-long", &long)};
    inline for (both) |T| {
        for ([_]bool{ false, true }) |big| {
            var counting: Counting = .{ .inner = gpa };
            var h: Harness(T) = undefined;
            var config: T.Config = .{};
            if (@hasField(T.Config, "luck")) config.luck = false;
            try h.init(gpa, .{ .client = null, .session_gpa = counting.allocator(), .config = config });
            defer h.deinit();
            _ = try h.control(.client);
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            const id = try rawRequest(T, &h, try head(&bytes, &get), true);
            const s = h.ses(.server);
            const idle = counting;
            try s.sendHead(h.t(.server), id, if (big) &large else &ok, false, h.now);
            const sent = counting;
            // What stays between the head and the body is a small head's block, and nothing of a large one.
            if (big) {
                try testing.expectEqual(idle.held, sent.held);
            } else {
                try testing.expect(sent.held > idle.held and sent.held - idle.held <= 256);
            }
            try testing.expectEqual(@as(usize, 4), try s.sendData(h.t(.server), id, "down", true, h.now));
            try testing.expectEqual(sent.calls + @intFromBool(big), counting.calls);
            try testing.expectEqual(idle.held, counting.held);
            try h.run();
            const raw = h.raw(.client, id);
            try testing.expect(raw.fin);
            try testing.expect(std.mem.endsWith(u8, raw.octets.items, "\x00\x04down"));
        }
    }
}

test "a head's block that stayed goes with trailers, with an end without a body, and with the stream" {
    const Way = enum { trailers, end, reset };
    inline for (both) |T| {
        for ([_]Way{ .trailers, .end, .reset }) |way| {
            var counting: Counting = .{ .inner = gpa };
            var h: Harness(T) = undefined;
            var config: T.Config = .{};
            if (@hasField(T.Config, "luck")) config.luck = false;
            try h.init(gpa, .{ .client = null, .session_gpa = counting.allocator(), .config = config });
            defer h.deinit();
            _ = try h.control(.client);
            var bytes: Bytes = .empty;
            defer bytes.deinit(gpa);
            const id = try rawRequest(T, &h, try head(&bytes, &get), true);
            const s = h.ses(.server);
            const q = h.t(.server);
            const idle = counting;
            try s.sendHead(q, id, &ok, false, h.now);
            try testing.expect(counting.held > idle.held);
            switch (way) {
                .trailers => try s.sendTrailers(q, id, &.{field("x-sum", "1")}, h.now),
                .end => try testing.expectEqual(@as(usize, 0), try s.sendData(q, id, "", true, h.now)),
                .reset => s.abort(q, id, code.internal_error),
            }
            try testing.expectEqual(idle.held, counting.held);
            try h.run();
        }
    }
}

test "a head that is the whole answer keeps no block, also while the request's body still comes" {
    inline for (both) |T| {
        var counting: Counting = .{ .inner = gpa };
        var h: Harness(T) = undefined;
        var config: T.Config = .{};
        if (@hasField(T.Config, "luck")) config.luck = false;
        try h.init(gpa, .{ .client = null, .session_gpa = counting.allocator(), .config = config });
        defer h.deinit();
        _ = try h.control(.client);
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        // The stream stays: nothing that ends with it hides a block that was kept.
        const id = try rawRequest(T, &h, try head(&bytes, &post), false);
        const s = h.ses(.server);
        const idle = counting;
        try s.sendHead(h.t(.server), id, &ok, true, h.now);
        try testing.expectEqual(idle.held, counting.held);
    }
}

test "the header of a request body's first frame goes into the block of the request's head" {
    inline for (both) |T| {
        var counting: Counting = .{ .inner = gpa };
        var h: Harness(T) = undefined;
        var config: T.Config = .{};
        if (@hasField(T.Config, "luck")) config.luck = false;
        try h.init(gpa, .{ .session_gpa = counting.allocator(), .config = config });
        defer h.deinit();
        const c = h.ses(.client);
        const q = h.t(.client);
        const id = try c.request(q, &post, false, h.now);
        const sent = counting;
        try testing.expectEqual(@as(usize, 2), try c.sendData(q, id, "up", true, h.now));
        // No block for the frame's header: the head's was kept for it, and goes with the end of the body.
        try testing.expectEqual(sent.calls, counting.calls);
        try testing.expect(counting.held < sent.held);
        try h.run();
    }
}

test "what an idle connection and a request cost" {
    var client: Counting = .{ .inner = gpa };
    var h: Harness(SocketModel) = undefined;
    try h.init(gpa, .{ .client = null, .session_gpa = client.allocator() });
    defer h.deinit();
    _ = try h.control(.client);
    try h.run();
    const idle = @sizeOf(Harness(SocketModel).Session) + client.held;
    try testing.expect(idle <= 1024);
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    const before = client.held;
    for (0..16) |_| _ = try rawRequest(SocketModel, &h, try head(&bytes, &get), true);
    // Stream state and its place in the list; the field section is the application's.
    try testing.expect((client.held - before) / 16 <= 400);
}
