// SPDX-License-Identifier: MIT

//! What a session can notice of the difference between our streams and a kernel's connection, one
//! test for each, through the contract alone; and that the model catches a session that breaks it.

const std = @import("std");
const testing = std.testing;
const transport = @import("transport.zig");
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const SocketModel = @import("socket_model.zig").SocketModel;
const StreamId = transport.StreamId;
const both = .{ StreamsTransport, SocketModel };

/// Takes every event until nothing moves, and accepts every stream; the events by kind.
const Seen = struct {
    opened: u32 = 0,
    available: u32 = 0,
    readable: u32 = 0,
    writable: u32 = 0,
    done: u32 = 0,
    reset: ?transport.StreamCode = null,
    stop: ?transport.StreamCode = null,
    rejected: u32 = 0,
    closed: ?transport.Closed = null,
    first_readable: ?StreamId = null,
    last: ?std.meta.Tag(transport.Event) = null,

    fn take(seen: *Seen, t: anytype) !bool {
        var any = false;
        while (t.event()) |e| {
            any = true;
            seen.last = e;
            switch (e) {
                .stream_opened => |d| {
                    seen.opened += 1;
                    while (try t.acceptStream(d)) |_| {}
                },
                .streams_available => seen.available += 1,
                .readable => |id| {
                    seen.readable += 1;
                    if (seen.first_readable == null) seen.first_readable = id;
                },
                .writable => seen.writable += 1,
                .stream_done => seen.done += 1,
                .stream_reset => |x| seen.reset = x,
                .stop_sending => |x| seen.stop = x,
                .early_data_rejected => seen.rejected += 1,
                .closed => |c| seen.closed = c,
            }
        }
        return any;
    }
};

/// Both ends' events until nothing moves.
fn settle(pair: anytype) ![2]Seen {
    var seen: [2]Seen = .{ .{}, .{} };
    while (true) {
        const a = try seen[0].take(&pair.client);
        const b = try seen[1].take(&pair.server);
        if (!pair.step() and !a and !b) return seen;
    }
}

/// Reads what there is; true when the FIN was among it.
fn drain(t: anytype, id: StreamId, out: *std.ArrayList(u8)) !bool {
    while (true) {
        const r = try t.peek(id);
        if (r.bytes.len == 0 and !r.fin) return false;
        try out.appendSlice(testing.allocator, r.bytes);
        t.consume(id, r.bytes.len);
        if (r.fin) return true;
    }
}

/// Writes all of it, with the peer reading into `got`.
fn send(pair: anytype, id: StreamId, bytes: []const u8, got: *std.ArrayList(u8)) !void {
    var at: usize = 0;
    var fin = false;
    while (!fin) {
        if (at < bytes.len) {
            at += try pair.client.write(id, bytes[at..]);
            if (at == bytes.len) try pair.client.finish(id);
        }
        _ = try settle(pair);
        fin = try drain(&pair.server, id, got);
    }
}

/// Ends a stream of the client from both ends; the events of it.
fn overBothWays(pair: anytype, id: StreamId) ![2]Seen {
    pair.client.reset(id, 1);
    _ = try settle(pair);
    pair.server.reset(id, 1);
    const seen = try settle(pair);
    try testing.expectEqual(@as(usize, 0), pair.client.live());
    return seen;
}

fn repeated(comptime n: usize, b: u8) [n]u8 {
    return @splat(b);
}

test "row recvmsg: one stream nobody reads stops the others, unless back-pressure is per stream" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 3, .{ .stream_buffer = 1024, .connection_buffer = 4096 });
        defer pair.deinit();
        const slow = try pair.client.openStream(.bidi);
        const quick = try pair.client.openStream(.bidi);
        const bytes = repeated(1024, 'a');
        var at: usize = 0;
        while (at < bytes.len) {
            at += try pair.client.write(slow, bytes[at..]);
            _ = try settle(&pair);
        }
        while (try pair.client.write(quick, "hello") == 0) _ = try settle(&pair);
        const seen = try settle(&pair);
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(testing.allocator);
        if (T.caps.per_stream_backpressure) {
            _ = try drain(&pair.server, quick, &got);
            try testing.expect(got.items.len != 0);
        } else {
            // Neither its octets nor any other event gets through, a close included.
            try testing.expectEqual(@as(u32, 0), seen[1].readable);
            pair.client.close(0x100, "");
            const after = try settle(&pair);
            try testing.expectEqual(transport.Closed.local, after[0].closed.?);
            try testing.expectEqual(@as(?transport.Closed, null), after[1].closed);
            // Reading the slow one sets everything going again.
            _ = try drain(&pair.server, slow, &got);
            const last = try settle(&pair);
            try testing.expectEqual(transport.Closed.unknown, last[1].closed.?);
        }
        try testing.expectEqual(@as(?[]const u8, null), pair.server.misused());
    }
}

test "row recvmsg: octets come of whichever stream, in order within each" {
    // Two streams written one after the other: the model gives the second first for some seed.
    var second_first = false;
    for (0..20) |seed| {
        var pair: SocketModel.Pair = undefined;
        try pair.init(testing.allocator, seed, .{ .luck = false });
        defer pair.deinit();
        const a = try pair.client.openStream(.bidi);
        const b = try pair.client.openStream(.bidi);
        _ = try pair.client.write(a, "first");
        _ = try pair.client.write(b, "second");
        const seen = try settle(&pair);
        if (seen[1].first_readable.? == b) second_first = true;
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(testing.allocator);
        _ = try drain(&pair.server, a, &got);
        try testing.expectEqualStrings("first", got.items);
    }
    try testing.expect(second_first);
}

test "row priority: a hint, which only a transport with the cap follows" {
    inline for (both) |T| {
        var urgent_last = false;
        for (0..20) |seed| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{});
            defer pair.deinit();
            const plain = try pair.client.openStream(.bidi);
            const urgent = try pair.client.openStream(.bidi);
            pair.client.setPriority(plain, .{ .urgency = 7 });
            pair.client.setPriority(urgent, .{ .urgency = 0 });
            while (try pair.client.write(plain, "p") == 0) {}
            while (try pair.client.write(urgent, "u") == 0) {}
            const seen = try settle(&pair);
            if (seen[1].first_readable.? != urgent) urgent_last = true;
        }
        try testing.expectEqual(!T.caps.priorities, urgent_last);
    }
}

test "row copy: write is done with the octets when it returns" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 1, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        var mine = "keep this".*;
        var at: usize = 0;
        while (at < mine.len) at += try pair.client.write(id, mine[at..]);
        @memset(&mine, 0);
        try pair.client.finish(id);
        _ = try settle(&pair);
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(testing.allocator);
        while (!try drain(&pair.server, id, &got)) _ = try settle(&pair);
        try testing.expectEqualStrings("keep this", got.items);
        // The borrowing one exists where the cap says so, and there only.
        try testing.expectEqual(T.caps.borrowed_write, @hasDecl(T, "writeBorrowed"));
    }
}

test "row codes: 32 bits, a larger one arrives as H3_NO_ERROR" {
    const big = 0x1_0000_0107;
    inline for (both) |T| {
        for ([_]u62{ 0x107, 0xffff_ffff, big }) |code| {
            const want: u62 = if (code == big and !T.caps.wide_error_codes) 0x100 else code;
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, 1, .{});
            defer pair.deinit();
            const id = try pair.client.openStream(.bidi);
            while (try pair.client.write(id, "x") == 0) {}
            _ = try settle(&pair);
            pair.client.reset(id, code);
            pair.client.stopSending(id, code);
            const seen = try settle(&pair);
            try testing.expectEqual(transport.StreamCode{ .id = id, .code = want }, seen[1].reset.?);
            try testing.expectEqual(transport.StreamCode{ .id = id, .code = want }, seen[1].stop.?);
            // Over in both directions, and the server had to do nothing for it.
            try testing.expectEqual(@as(usize, 0), pair.server.live());
        }
    }
}

test "row limits: the kernel counts streams in 16 bits; the limit shows as StreamLimit in both" {
    try testing.expectEqual(u16, @FieldType(SocketModel.Config, "max_streams_bidi"));
    try testing.expectEqual(u16, @FieldType(SocketModel.Config, "max_streams_uni"));
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 5, .{ .max_streams_bidi = 2 });
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        _ = try pair.client.openStream(.bidi);
        try testing.expectError(error.StreamLimit, pair.client.openStream(.bidi));
        pair.client.reset(id, 1);
        var seen = try settle(&pair);
        // Not yet: the answer is still to come.
        try testing.expectEqual(@as(u32, 0), seen[0].available);
        pair.server.reset(id, 1);
        seen = try settle(&pair);
        try testing.expectEqual(@as(u32, 1), seen[0].available);
        const third = try pair.client.openStream(.bidi);
        try testing.expectEqual(@as(u60, 2), third.index());
        try testing.expectError(error.StreamLimit, pair.client.openStream(.bidi));
        try testing.expectError(error.StreamLimit, blk: {
            for (0..3) |_| _ = try pair.client.openStream(.uni);
            break :blk pair.client.openStream(.uni);
        });
    }
}

test "row close: the kernel's has no cause" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 5, .{});
        defer pair.deinit();
        pair.client.close(0x10c, "why");
        pair.client.close(0x100, "a second one is ignored");
        const seen = try settle(&pair);
        try testing.expectEqual(transport.Closed.local, seen[0].closed.?);
        const want: transport.Closed = if (T.caps.wide_error_codes) .{ .application = 0x10c } else .unknown;
        try testing.expectEqual(want, seen[1].closed.?);
        try testing.expectEqual(@as(?transport.Event, null), pair.server.event());
        try testing.expectError(error.Closed, pair.server.openStream(.bidi));
        try testing.expectError(error.Closed, pair.client.openStream(.bidi));
        try testing.expectEqual(@as(?StreamId, null), try pair.server.acceptStream(.bidi));
    }
}

test "what came whole before the close can still be read; what the kernel lost cannot" {
    inline for (both) |T| {
        var whole: u32 = 0;
        var lost: u32 = 0;
        for (0..60) |seed| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{});
            defer pair.deinit();
            const id = try pair.client.openStream(.bidi);
            while (try pair.client.write(id, "?") == 0) {}
            var seen = try settle(&pair);
            try testing.expectEqual(@as(u32, 1), seen[1].opened);
            var at: usize = 0;
            while (at < 6) at += try pair.server.write(id, "answer"[at..]);
            try pair.server.finish(id);
            // Our streams hand over the octets, then the close; the model decides at the close.
            if (T == StreamsTransport) while (pair.step()) {};
            pair.server.close(0x100, "");
            seen = try settle(&pair);
            try testing.expectEqual(std.meta.Tag(transport.Event).closed, seen[0].last.?);
            try testing.expectError(error.UnknownStream, pair.client.write(id, "!"));
            try testing.expectError(error.UnknownStream, pair.client.finish(id));
            // Its own close takes everything with it.
            try testing.expectError(error.UnknownStream, pair.server.peek(id));
            var got: std.ArrayList(u8) = .empty;
            defer got.deinit(testing.allocator);
            if (try drain(&pair.client, id, &got)) {
                try testing.expectEqualStrings("answer", got.items);
                whole += 1;
            } else {
                // The kernel decides once, at the close.
                try testing.expectEqual(@as(usize, 0), got.items.len);
                lost += 1;
            }
            try testing.expectEqual(null, pair.client.misused());
        }
        try testing.expect(whole != 0);
        try testing.expectEqual(T == SocketModel, lost != 0);
    }
}

test "a close after the peer's was heard: no event, nothing for the peer, and twice is no mistake" {
    inline for (both) |T| for (0..20) |seed| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, seed, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        while (try pair.client.write(id, "?") == 0) {}
        _ = try settle(&pair);
        while (try pair.server.write(id, "answer") == 0) {}
        if (T == StreamsTransport) while (pair.step()) {};
        pair.server.close(0x100, "");
        const seen = try settle(&pair);
        try testing.expectEqual(std.meta.Tag(transport.Event).closed, seen[0].last.?);
        // The answer lies there unread.
        if (T == StreamsTransport) try testing.expect(pair.client.streams.unread() != 0);
        for (0..2) |_| {
            pair.client.close(0x101, "");
            try testing.expectEqual(null, pair.client.event());
            try testing.expect(!pair.step());
            if (T == StreamsTransport) try testing.expectEqual(@as(u64, 0), pair.client.streams.holds());
        }
        // What an owner may still do on its way out.
        try testing.expectError(error.UnknownStream, pair.client.write(id, "!"));
        pair.client.consume(id, 0);
        pair.client.reset(id, 0x100);
        pair.client.stopSending(id, 0x100);
        pair.client.keepAlive(false);
        try testing.expectEqual(null, pair.server.event());
    };
}

test "what is stream_done survives a close" {
    inline for (both) |T| {
        for (0..60) |seed| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{});
            defer pair.deinit();
            const id = try pair.client.openStream(.bidi);
            while (try pair.client.write(id, "?") == 0) {}
            _ = try settle(&pair);
            var at: usize = 0;
            while (at < 6) at += try pair.server.write(id, "answer"[at..]);
            try pair.server.finish(id);
            // The client takes its events, as it has to, and reads nothing yet.
            var done = false;
            while (!done) {
                while (pair.server.event()) |e| {
                    if (e == .stream_done) {
                        done = true;
                        break;
                    }
                }
                if (done) break;
                while (pair.client.event()) |_| {}
                _ = pair.step();
            }
            pair.server.close(0x100, "");
            try testing.expect((try settle(&pair))[0].closed != null);
            var got: std.ArrayList(u8) = .empty;
            defer got.deinit(testing.allocator);
            try testing.expect(try drain(&pair.client, id, &got));
            try testing.expectEqualStrings("answer", got.items);
        }
    }
}

test "a reader that is stuck hides the peer's cancel, giving its stream up shows what is behind" {
    inline for (both) |T| {
        for (0..20) |seed| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{ .stream_buffer = 1024, .connection_buffer = 8192 });
            defer pair.deinit();
            const stuck = try pair.client.openStream(.bidi);
            const bytes = repeated(1024, 's');
            var at: usize = 0;
            while (at < bytes.len) {
                at += try pair.client.write(stuck, bytes[at..]);
                _ = try settle(&pair);
            }
            pair.client.reset(stuck, 7);
            pair.client.stopSending(stuck, 7);
            const other = try pair.client.openStream(.bidi);
            while (try pair.client.write(other, "x") == 0) {}
            const seen = (try settle(&pair))[1];
            try testing.expectEqual(T.caps.per_stream_backpressure, seen.reset != null);
            try testing.expectEqual(T.caps.per_stream_backpressure, seen.stop != null);
            try testing.expectEqual(T.caps.per_stream_backpressure, seen.readable != 0);
            if (T.caps.per_stream_backpressure) continue;
            pair.server.stopSending(stuck, 1);
            pair.server.reset(stuck, 1);
            const after = (try settle(&pair))[1];
            try testing.expectEqual(other, after.first_readable.?);
            try testing.expectEqual(@as(?transport.StreamCode, null), after.reset);
        }
    }
}

test "the peer's limits come with the end of the handshake" {
    inline for (both) |T| {
        for ([_]bool{ false, true }) |asked| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, 3, .{ .limits_at_handshake = true, .max_streams_uni = 1 });
            defer pair.deinit();
            inline for (.{ &pair.client, &pair.server }) |t| {
                if (asked) {
                    try testing.expectError(error.StreamLimit, t.openStream(.bidi));
                    try testing.expectError(error.StreamLimit, t.openStream(.uni));
                }
            }
            try testing.expectEqual([2]Seen{ .{}, .{} }, try settle(&pair));
            pair.completeHandshake();
            const seen = try settle(&pair);
            inline for (.{ &pair.client, &pair.server }, seen) |t, x| {
                try testing.expectEqual(@as(u32, if (asked) 2 else 0), x.available);
                _ = try t.openStream(.uni);
                try testing.expectError(error.StreamLimit, t.openStream(.uni));
                for (0..100) |_| _ = try t.openStream(.bidi);
                try testing.expectError(error.StreamLimit, t.openStream(.bidi));
            }
        }
    }
}

test "readable is an edge, and its FIN has to be consumed" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 2, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.uni);
        while (try pair.client.write(id, "a") == 0) {}
        try testing.expect((try settle(&pair))[1].readable != 0);
        // Left unread: no event says so again.
        try testing.expectEqual(@as(u32, 0), (try settle(&pair))[1].readable);
        const r = try pair.server.peek(id);
        try testing.expectEqualStrings("a", r.bytes);
        try testing.expect(!r.fin);
        pair.server.consume(id, 1);
        try pair.client.finish(id);
        try pair.client.finish(id); // again: nothing
        const seen = try settle(&pair);
        try testing.expectEqual(@as(u32, 1), seen[0].done);
        try testing.expect(seen[1].readable != 0);
        try testing.expectEqual(@as(usize, 1), pair.server.live());
        // Over at the client, though the server has not read all.
        try testing.expectEqual(@as(usize, 0), pair.client.live());
        try testing.expectError(error.UnknownStream, pair.client.write(id, "b"));
        const last = try pair.server.peek(id);
        try testing.expect(last.fin and last.bytes.len == 0);
        pair.server.consume(id, 0);
        try testing.expectEqual(@as(usize, 0), pair.server.live());
        try testing.expectError(error.UnknownStream, pair.server.peek(id));
        if (T == SocketModel) try testing.expectEqual(@as(usize, 0), pair.streams.count());
        // Dead at both ends: harmless.
        pair.server.stopSending(id, 1);
        pair.client.reset(id, 1);
        try testing.expectError(error.UnknownStream, pair.client.write(id, "b"));
        try testing.expectEqual([2]Seen{ .{}, .{} }, try settle(&pair));
    }
}

test "the peer learns of a stream with its first octet, FIN or reset, and of all before it" {
    inline for (both) |T| {
        for (0..3) |how| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, how, .{});
            defer pair.deinit();
            _ = try pair.client.openStream(.bidi);
            const second = try pair.client.openStream(.bidi);
            try testing.expectEqual(@as(u32, 0), (try settle(&pair))[1].opened);
            switch (how) {
                0 => while (try pair.client.write(second, "x") == 0) {},
                1 => try pair.client.finish(second),
                else => pair.client.reset(second, 9),
            }
            try testing.expect((try settle(&pair))[1].opened != 0);
            try testing.expectEqual(@as(usize, 2), pair.server.live());
        }
    }
}

test "a stream stopped as soon as it is taken gives no reading event any more" {
    inline for (both) |T| {
        for (0..40) |seed| {
            const how = seed % 2;
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{});
            defer pair.deinit();
            const id = try pair.client.openStream(.bidi);
            const next = try pair.client.openStream(.bidi);
            while (try pair.client.write(id, "x") == 0) {}
            if (how == 1) pair.client.reset(id, 7);
            while (try pair.client.write(next, "y") == 0) {}
            var stopped = false;
            var other = false;
            while (true) {
                const e = pair.server.event() orelse {
                    if (!pair.step()) break;
                    continue;
                };
                switch (e) {
                    .stream_opened => |d| while (try pair.server.acceptStream(d)) |got| if (got == id) {
                        pair.server.stopSending(id, 1);
                        stopped = true;
                    },
                    .readable => |got| {
                        try testing.expectEqual(next, got);
                        other = true;
                    },
                    else => return error.UnexpectedEvent,
                }
            }
            try testing.expect(stopped and other);
        }
    }
}

test "early data rejected: every stream is gone and ids start again" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 4, .{ .early_data = .rejected, .max_streams_bidi = 1 });
        defer pair.deinit();
        try testing.expect(pair.client.earlyData());
        try testing.expect(!pair.server.earlyData());
        const id = try pair.client.openStream(.bidi);
        _ = try pair.client.write(id, "early");
        try testing.expectError(error.StreamLimit, pair.client.openStream(.bidi));
        try testing.expectEqual(@as(u32, 0), (try settle(&pair))[1].opened);
        pair.completeHandshake();
        try testing.expect(!pair.client.earlyData());
        // Before the event was taken: nothing is there, and nobody is to blame.
        try testing.expectError(error.UnknownStream, pair.client.write(id, "x"));
        const seen = try settle(&pair);
        try testing.expectEqual(@as(u32, 1), seen[0].rejected);
        try testing.expectEqual(@as(u32, 0), seen[1].opened);
        try testing.expectEqual(id, try pair.client.openStream(.bidi));
        // The refusal went with the streams: nothing is owed when this one ends.
        try testing.expectEqual(@as(u32, 0), (try overBothWays(&pair, id))[0].available);
        try testing.expectEqual(@as(?[]const u8, null), pair.client.misused());
    }
}

test "early data accepted: true until the handshake is over, then false" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 4, .{ .early_data = .accepted });
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        while (try pair.client.write(id, "early") == 0) {}
        try testing.expectEqual(@as(u32, 1), (try settle(&pair))[1].opened);
        try testing.expect(pair.server.earlyData() and pair.client.earlyData());
        pair.completeHandshake();
        try testing.expect(!pair.server.earlyData() and !pair.client.earlyData());
        try testing.expectEqual(@as(u32, 0), (try settle(&pair))[0].rejected);
        try testing.expect((try pair.server.peek(id)).bytes.len != 0);
    }
}

test "the model: a full connection takes nothing, and says when there is room" {
    var pair: SocketModel.Pair = undefined;
    try pair.init(testing.allocator, 0, .{ .stream_buffer = 64, .message = 32, .connection_buffer = 100, .luck = false });
    defer pair.deinit();
    const a = try pair.client.openStream(.bidi);
    const b = try pair.client.openStream(.bidi);
    const bytes = repeated(150, 'z');
    try testing.expectEqual(@as(usize, 100), try pair.client.write(a, &bytes));
    try testing.expectEqual(@as(usize, 0), try pair.client.write(b, "b"));
    var seen: Seen = .{};
    // No room yet: no event.
    try testing.expect(!try seen.take(&pair.client));
    // The adapter takes two messages; a third would not fit, so it stops at 64 of 100.
    try testing.expect(try seen.take(&pair.server));
    try testing.expectEqual(@as(u32, 2), seen.readable);
    try testing.expectEqual(@as(u64, 36), pair.client.in_kernel);
    seen = .{};
    _ = try seen.take(&pair.client);
    try testing.expectEqual(@as(u32, 2), seen.writable);
    // An empty write is no short write, and does not cancel one.
    try testing.expectEqual(@as(usize, 64), try pair.client.write(a, bytes[0..100]));
    try testing.expectEqual(@as(usize, 0), try pair.client.write(a, ""));
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(testing.allocator);
    _ = try drain(&pair.server, a, &got);
    try testing.expectEqual(@as(usize, 64), got.items.len);
    const both_ends = try settle(&pair);
    try testing.expectEqual(@as(u32, 1), both_ends[0].writable);
}

test "the model: octets of a peek are gone at the next call" {
    var pair: SocketModel.Pair = undefined;
    try pair.init(testing.allocator, 0, .{ .luck = false });
    defer pair.deinit();
    const id = try pair.client.openStream(.bidi);
    _ = try pair.client.write(id, "hello");
    try pair.client.finish(id);
    _ = try settle(&pair);
    const calls = 9;
    for (0..calls) |i| {
        const r = try pair.server.peek(id);
        try testing.expectEqualStrings("hello", r.bytes);
        switch (i) {
            // The octets may be an argument of the call that ends their life.
            0 => try testing.expectEqual(@as(usize, 5), try pair.server.write(id, r.bytes)),
            1 => _ = pair.server.event(),
            2 => _ = try pair.server.acceptStream(.bidi),
            3 => _ = try pair.server.openStream(.bidi),
            4 => pair.server.setPriority(id, .{}),
            5 => pair.server.consume(id, 0), // the end was shown: allowed, and too little to take it
            6 => try pair.server.finish(id),
            7 => pair.server.reset(id, 1),
            else => pair.server.close(1, ""),
        }
        for (r.bytes) |b| try testing.expectEqual(@as(u8, SocketModel.poison), b);
    }
    try testing.expectEqual(@as(?[]const u8, null), pair.server.misused());
}

test "the model names a session's mistakes" {
    const Case = enum { too_much, twice, after_event, end_after_event, unseen_end, no_such_stream, not_accepted };
    for (std.enums.values(Case)) |case| {
        var pair: SocketModel.Pair = undefined;
        try pair.init(testing.allocator, 0, .{ .luck = false });
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        _ = try pair.client.write(id, "hello");
        const s = &pair.server;
        if (case == .not_accepted) {
            try testing.expectEqual(transport.Dir.bidi, s.event().?.stream_opened);
            try testing.expectError(error.UnknownStream, s.peek(id));
        } else {
            _ = try settle(&pair);
            _ = try s.peek(id);
            try testing.expectEqual(@as(?[]const u8, null), s.misused());
        }
        switch (case) {
            .too_much => {
                s.consume(id, 6);
                try testing.expectEqual(@as(usize, 0), (try s.peek(id)).bytes.len);
            },
            .twice => {
                s.consume(id, 3);
                s.consume(id, 2);
                try testing.expectEqual(@as(?[]const u8, null), s.misused());
                s.consume(id, 1);
            },
            .after_event => {
                _ = s.event();
                s.consume(id, 1);
            },
            .end_after_event => {
                try pair.client.finish(id);
                while (s.event()) |_| {}
                s.consume(id, (try s.peek(id)).bytes.len - 1);
                try testing.expect((try s.peek(id)).fin);
                try testing.expectEqual(@as(?[]const u8, null), s.misused());
                _ = s.event();
                s.consume(id, 0);
            },
            // The end comes between a look that did not show it and the taking of nothing.
            .unseen_end => {
                s.consume(id, 5);
                try testing.expect(!(try s.peek(id)).fin);
                try testing.expectEqual(@as(?[]const u8, null), s.misused());
                try pair.client.finish(id);
                while (s.event()) |_| {}
                s.consume(id, 0);
            },
            .no_such_stream => s.reset(StreamId.init(.client, .bidi, 1), 0),
            .not_accepted => {},
        }
        const want = switch (case) {
            .too_much, .twice => "consumed more than peek gave",
            .unseen_end => "consumed an end that peek did not show",
            .after_event, .end_after_event => "consumed after an event what was peeked before it",
            .no_such_stream, .not_accepted => "a stream id the transport never gave",
        };
        try testing.expectEqualStrings(want, s.misused() orelse return error.NotNoticed);
    }
}

test "both ends say who they are" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 0, .{});
        defer pair.deinit();
        try testing.expectEqualStrings("h3", pair.client.alpn());
        try testing.expectEqualStrings("h3", pair.server.alpn());
        try testing.expectEqual(@as(u16, 443), pair.client.peer().?.ip4.port);
        try testing.expectEqual(@as(u16, 50_000), pair.server.peer().?.ip4.port);
    }
}

test "octets sent in pieces of any size arrive in order over both" {
    inline for (both) |T| {
        for (0..40) |seed| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{ .stream_buffer = 600, .connection_buffer = 1500 });
            defer pair.deinit();
            var bytes: [5000]u8 = undefined;
            var prng: std.Random.DefaultPrng = .init(seed);
            prng.random().bytes(&bytes);
            const id = try pair.client.openStream(.uni);
            var got: std.ArrayList(u8) = .empty;
            defer got.deinit(testing.allocator);
            try send(&pair, id, &bytes, &got);
            try testing.expectEqualSlices(u8, &bytes, got.items);
            try testing.expectEqual(@as(?[]const u8, null), pair.server.misused());
        }
    }
}

test "a stream reset before it was accepted is still handed out, and is over then" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 1, .{ .max_streams_uni = 1 });
        defer pair.deinit();
        const id = try pair.client.openStream(.uni);
        try testing.expectError(error.StreamLimit, pair.client.openStream(.uni));
        pair.client.reset(id, 5);
        while (pair.server.event() != null or pair.step()) {}
        try testing.expectEqual(@as(usize, 1), pair.server.live());
        try testing.expectEqual(id, (try pair.server.acceptStream(.uni)).?);
        try testing.expectEqual(@as(usize, 0), pair.server.live());
        try testing.expectEqual(@as(u32, 1), (try settle(&pair))[0].available);
        _ = try pair.client.openStream(.uni);
        try testing.expectError(error.StreamLimit, pair.client.openStream(.uni));
    }
}

test "one refusal is one streams_available" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 3, .{ .max_streams_bidi = 1 });
        defer pair.deinit();
        const first = try pair.client.openStream(.bidi);
        try testing.expectError(error.StreamLimit, pair.client.openStream(.bidi));
        try testing.expectEqual(@as(u32, 1), (try overBothWays(&pair, first))[0].available);
        const second = try pair.client.openStream(.bidi);
        try testing.expectEqual(@as(u32, 0), (try overBothWays(&pair, second))[0].available);
    }
}

test "a stream is announced once, however many pieces it comes in" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 2, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        var opened: u32 = 0;
        for (0..4) |_| {
            while (try pair.client.write(id, "x") == 0) {}
            opened += (try settle(&pair))[1].opened;
        }
        try testing.expectEqual(@as(u32, 1), opened);
    }
}

test "a stream that takes no more octets says why" {
    const Why = enum { finished, was_reset, stopped, only_ours_to_read };
    inline for (both) |T| {
        for (std.enums.values(Why)) |why| {
            for ([_]bool{ false, true }) |server_opens| {
                var pair: T.Pair = undefined;
                try pair.init(testing.allocator, 1, .{});
                defer pair.deinit();
                const opener, const taker = if (server_opens) .{ &pair.server, &pair.client } else .{ &pair.client, &pair.server };
                const id = try opener.openStream(if (why == .only_ours_to_read) .uni else .bidi);
                while (try opener.write(id, "x") == 0) {}
                _ = try settle(&pair);
                const writer = if (why == .only_ours_to_read) taker else opener;
                switch (why) {
                    .finished => try opener.finish(id),
                    .was_reset => opener.reset(id, 1),
                    .stopped => taker.stopSending(id, 1),
                    .only_ours_to_read => {},
                }
                for (0..2) |_| {
                    switch (why) {
                        .finished => {
                            try testing.expectError(error.Finished, writer.write(id, "y"));
                            try writer.finish(id);
                        },
                        .was_reset => {
                            try testing.expectError(error.Finished, writer.write(id, "y"));
                            try testing.expectError(error.Finished, writer.finish(id));
                        },
                        .stopped => if (T == SocketModel or !pair.step()) {
                            try testing.expectError(error.Stopped, writer.write(id, "y"));
                            try testing.expectError(error.Stopped, writer.finish(id));
                        },
                        .only_ours_to_read => {
                            try testing.expectError(error.UnknownStream, writer.write(id, "y"));
                            try testing.expectError(error.UnknownStream, writer.finish(id));
                        },
                    }
                    _ = try settle(&pair);
                }
                try testing.expectEqual(@as(?[]const u8, null), writer.misused());
            }
        }
    }
}

test "the first reset and the first stop count, later ones are ignored" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 1, .{});
        defer pair.deinit();
        // Two streams: one that is reset and stopped is over, and a later call finds nothing.
        const a = try pair.client.openStream(.bidi);
        const b = try pair.client.openStream(.bidi);
        while (try pair.client.write(a, "x") == 0) {}
        while (try pair.client.write(b, "x") == 0) {}
        _ = try settle(&pair);
        for ([_]u62{ 7, 8 }) |code| {
            pair.client.reset(a, code);
            pair.client.stopSending(b, code);
        }
        const seen = try settle(&pair);
        try testing.expectEqual(transport.StreamCode{ .id = a, .code = 7 }, seen[1].reset.?);
        try testing.expectEqual(transport.StreamCode{ .id = b, .code = 7 }, seen[1].stop.?);
    }
}

test "a stream stopped between peek and consume" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 1, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        while (try pair.client.write(id, "x") == 0) {}
        _ = try settle(&pair);
        const n = (try pair.server.peek(id)).bytes.len;
        try testing.expectEqual(@as(usize, 1), n);
        pair.server.stopSending(id, 1);
        pair.server.consume(id, n);
        try testing.expectError(error.UnknownStream, pair.server.peek(id));
        try testing.expectEqual(@as(?[]const u8, null), pair.server.misused());
    }
}

test "writable comes after a short write, and not once the stream takes nothing more" {
    const How = enum { short, all_taken, finished, was_reset, stopped };
    const bytes = repeated(2000, 'w');
    inline for (both) |T| {
        for (0..40) |seed| {
            for (std.enums.values(How)) |how| {
                var pair: T.Pair = undefined;
                try pair.init(testing.allocator, seed, .{ .stream_buffer = 1000, .connection_buffer = 1000 });
                defer pair.deinit();
                const id = try pair.client.openStream(.bidi);
                while (try pair.client.write(id, "w") == 0) {}
                _ = try settle(&pair);
                if (how == .all_taken) {
                    while (try pair.client.write(id, "w") == 0) {}
                } else try testing.expect(try pair.client.write(id, &bytes) < bytes.len);
                switch (how) {
                    .short, .all_taken => {},
                    .finished => try pair.client.finish(id),
                    .was_reset => pair.client.reset(id, 1),
                    .stopped => pair.server.stopSending(id, 1),
                }
                var writable = false;
                var stopped = false;
                while (true) {
                    while (pair.client.event()) |e| switch (e) {
                        .stop_sending => stopped = true,
                        .writable => {
                            // Before the stop was heard of it is in order.
                            try testing.expect(how == .short or (how == .stopped and !stopped));
                            writable = true;
                        },
                        else => {},
                    };
                    var seen: Seen = .{};
                    const moved = try seen.take(&pair.server);
                    var got: std.ArrayList(u8) = .empty;
                    defer got.deinit(testing.allocator);
                    _ = drain(&pair.server, id, &got) catch |err| if (err == error.OutOfMemory) return err;
                    if (!pair.step() and !moved and got.items.len == 0) break;
                }
                try testing.expectEqual(how == .stopped, stopped);
                if (how == .short) try testing.expect(writable);
            }
        }
    }
}

test "octets and FIN come together or one after the other, whole or in pieces" {
    inline for (both) |T| {
        var together = false;
        var alone = false;
        var pieces = false;
        for (0..60) |seed| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{});
            defer pair.deinit();
            const id = try pair.client.openStream(.bidi);
            var at: usize = 0;
            while (at < 10) at += try pair.client.write(id, "0123456789"[at..]);
            try pair.client.finish(id);
            var seen: usize = 0;
            while (true) {
                const e = pair.server.event() orelse {
                    if (!pair.step()) return error.NoFin;
                    continue;
                };
                switch (e) {
                    .stream_opened => |d| while (try pair.server.acceptStream(d)) |_| {},
                    else => {},
                }
                if (e != .readable) continue;
                const r = try pair.server.peek(id);
                seen += r.bytes.len;
                pair.server.consume(id, r.bytes.len);
                if (r.bytes.len != 0 and seen < 10) pieces = true;
                if (r.fin) {
                    if (r.bytes.len == 0) alone = true else together = true;
                    break;
                }
                if (seen == 10) continue;
                // `readable` is an edge: the rest of what is there is ours to ask for.
                var got: std.ArrayList(u8) = .empty;
                defer got.deinit(testing.allocator);
                const fin = try drain(&pair.server, id, &got);
                seen += got.items.len;
                if (fin) break;
            }
            try testing.expectEqual(@as(usize, 10), seen);
        }
        try testing.expect(together);
        // Our streams send a FIN that is known with the last octets.
        try testing.expectEqual(T == SocketModel, alone);
        try testing.expectEqual(T == SocketModel, pieces);
    }
}

test "after its own close nothing a session does reaches the peer, and it hears of nothing else" {
    inline for (both) |T| {
        for (0..40) |seed| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, seed, .{ .max_streams_uni = 1 });
            defer pair.deinit();
            const uni = try pair.client.openStream(.uni);
            try testing.expectError(error.StreamLimit, pair.client.openStream(.uni));
            while (try pair.client.write(uni, "u") == 0) {}
            try pair.client.finish(uni);
            const bidi = try pair.client.openStream(.bidi);
            while (try pair.client.write(bidi, "b") == 0) {}
            var got: std.ArrayList(u8) = .empty;
            defer got.deinit(testing.allocator);
            _ = try settle(&pair);
            const r = try pair.server.peek(uni);
            try testing.expect(r.fin);
            // More for the server, which it will not take any more: a stream, and octets.
            const late = try pair.client.openStream(.bidi);
            while (try pair.client.write(late, "l") == 0) {}
            while (try pair.client.write(bidi, "b") == 0) {}
            _ = pair.step();
            while (pair.server.event()) |e| if (e == .stream_opened) break;

            pair.server.close(0x100, "");
            pair.server.consume(uni, r.bytes.len);
            pair.server.reset(bidi, 1);
            pair.server.stopSending(bidi, 1);
            try testing.expectEqual(@as(?StreamId, null), try pair.server.acceptStream(.bidi));
            const seen = try settle(&pair);
            try testing.expectEqual(Seen{ .closed = .local, .last = .closed }, seen[1]);
            try testing.expectEqual(@as(u32, 0), seen[0].available);
            try testing.expectEqual(@as(?transport.StreamCode, null), seen[0].reset);
            try testing.expectEqual(@as(?transport.StreamCode, null), seen[0].stop);
            try testing.expect(seen[0].closed != null);
        }
    }
}

test "a stream that was not accepted before the close event is not handed out after it" {
    inline for (both) |T| {
        for (0..2) |own| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, 1, .{});
            defer pair.deinit();
            const id = try pair.client.openStream(.bidi);
            while (try pair.client.write(id, "x") == 0) {}
            var opened = false;
            while (true) {
                const e = pair.server.event() orelse {
                    if (!pair.step()) break;
                    continue;
                };
                if (e == .stream_opened) opened = true;
            }
            try testing.expect(opened);
            if (own == 1) pair.server.close(0x100, "") else {
                pair.client.close(0x100, "");
                while (true) {
                    while (pair.server.event()) |_| {}
                    if (!pair.step()) break;
                }
            }
            try testing.expectEqual(@as(?StreamId, null), try pair.server.acceptStream(.bidi));
        }
    }
}

test "a close of its own before the rejection was heard: only the close is heard" {
    inline for (both) |T| {
        var pair: T.Pair = undefined;
        try pair.init(testing.allocator, 4, .{ .early_data = .rejected });
        defer pair.deinit();
        _ = try pair.client.openStream(.bidi);
        pair.completeHandshake();
        pair.client.close(0x100, "");
        try testing.expectEqual(Seen{ .closed = .local, .last = .closed }, (try settle(&pair))[0]);
    }
}

test "our streams: a step moves what is due or a part, and a close overtakes what was written before it or not" {
    const bytes = repeated(2000, 's');
    var parts: u32 = 0;
    var whole: u32 = 0;
    var came: u32 = 0;
    for (0..60) |seed| {
        var pair: StreamsTransport.Pair = undefined;
        try pair.init(testing.allocator, seed, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.uni);
        try testing.expectEqual(bytes.len, try pair.client.write(id, &bytes));
        try testing.expect(pair.step());
        var seen: Seen = .{};
        _ = try seen.take(&pair.server);
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(testing.allocator);
        _ = try drain(&pair.server, id, &got);
        if (got.items.len == bytes.len) whole += 1 else parts += 1;
        _ = try settle(&pair);
        _ = try drain(&pair.server, id, &got);
        try testing.expectEqual(bytes.len, got.items.len);

        try pair.client.finish(id);
        pair.client.close(0x100, "");
        _ = try settle(&pair);
        came += @intFromBool(try drain(&pair.server, id, &got));
    }
    try testing.expect(parts != 0 and whole != 0 and came != 0 and came != 60);
}

test "our streams: nothing is taken of a side that closed, and nothing borrowed" {
    var pair: StreamsTransport.Pair = undefined;
    for (0..20) |seed| {
        try pair.init(testing.allocator, seed, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.uni);
        _ = try pair.client.write(id, "x");
        try pair.client.finish(id);
        pair.server.close(0x100, "");
        // Sent to nobody: no `stream_done`.
        try testing.expectEqual(@as(u32, 0), (try settle(&pair))[0].done);
        const release: transport.Release = .{
            .ctx = undefined,
            .func = struct {
                fn func(_: ?*anyopaque, _: []const u8) void {
                    unreachable; // was not taken
                }
            }.func,
        };
        try testing.expectError(error.UnknownStream, pair.client.writeBorrowed(id, "y", release));
    }
}

test "the model: a reading half that is over is gone, the stream or not" {
    const How = enum { fin, was_reset, stopped };
    for (std.enums.values(How)) |how| {
        var pair: SocketModel.Pair = undefined;
        try pair.init(testing.allocator, 0, .{ .luck = false });
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        _ = try pair.client.write(id, "x");
        if (how == .fin) try pair.client.finish(id);
        _ = try settle(&pair);
        switch (how) {
            .fin => pair.server.consume(id, (try pair.server.peek(id)).bytes.len),
            .was_reset => pair.client.reset(id, 1),
            .stopped => pair.server.stopSending(id, 1),
        }
        _ = try settle(&pair);
        try testing.expectEqual(@as(usize, 1), pair.server.live());
        try testing.expectError(error.UnknownStream, pair.server.peek(id));
    }
}

test "the model: a stream stopped after its FIN was taken by the kernel is delivered, not stopped" {
    var pair: SocketModel.Pair = undefined;
    try pair.init(testing.allocator, 0, .{ .luck = false });
    defer pair.deinit();
    const id = try pair.client.openStream(.bidi);
    _ = try pair.client.write(id, "x");
    _ = try settle(&pair);
    try pair.client.finish(id);
    pair.server.stopSending(id, 1);
    const seen = try settle(&pair);
    try testing.expectEqual(@as(u32, 1), seen[0].done);
    try testing.expectEqual(@as(?transport.StreamCode, null), seen[0].stop);
}

test "the model: a reset or a stop gives the space of the stream back" {
    var pair: SocketModel.Pair = undefined;
    try pair.init(testing.allocator, 0, .{ .connection_buffer = 100, .message = 32, .luck = false });
    defer pair.deinit();
    const a = try pair.client.openStream(.bidi);
    const b = try pair.client.openStream(.bidi);
    const bytes = repeated(100, 'z');
    try testing.expectEqual(@as(usize, 100), try pair.client.write(a, &bytes));
    try testing.expectEqual(@as(usize, 0), try pair.client.write(b, "b"));
    pair.client.reset(a, 1);
    try testing.expectEqual(@as(usize, 100), try pair.client.write(b, &bytes));
    // Until the server has b, of which one message came with it.
    var last: ?StreamId = null;
    while (last != b) {
        _ = pair.server.event() orelse return error.NothingCame;
        while (try pair.server.acceptStream(.bidi)) |id| last = id;
    }
    try testing.expect(pair.client.in_kernel != 0);
    pair.server.stopSending(b, 1);
    const c = try pair.client.openStream(.bidi);
    try testing.expectEqual(@as(usize, 100), try pair.client.write(c, &bytes));
}

test "the model: a receive that gives nothing gives nothing until the next step" {
    var starved: u32 = 0;
    for (0..60) |seed| {
        var pair: SocketModel.Pair = undefined;
        try pair.init(testing.allocator, seed, .{});
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        while (try pair.client.write(id, "x") == 0) {}
        if (pair.server.event() != null) continue;
        starved += 1;
        for (0..30) |_| try testing.expectEqual(@as(?transport.Event, null), pair.server.event());
        try testing.expect(pair.step());
        try testing.expect(!pair.step());
        while (pair.server.event() == null) try testing.expect(pair.step());
    }
    try testing.expect(starved != 0);
}

test "the model: room to send is told before or after what there is to read" {
    var first: std.EnumSet(std.meta.Tag(transport.Event)) = .empty;
    for (0..20) |seed| {
        var pair: SocketModel.Pair = undefined;
        try pair.init(testing.allocator, seed, .{ .connection_buffer = 10, .luck = false });
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        try testing.expectEqual(@as(usize, 10), try pair.client.write(id, "0123456789+"));
        var seen: Seen = .{};
        _ = try seen.take(&pair.server);
        _ = try pair.server.write(id, "answer");
        first.insert(pair.client.event().?);
    }
    try testing.expect(first.contains(.writable) and first.contains(.readable));
}

test "the model: the kernel knows of the close before its event is taken" {
    for (0..20) |seed| {
        var pair: SocketModel.Pair = undefined;
        try pair.init(testing.allocator, seed, .{ .connection_buffer = 10, .luck = false });
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        try testing.expectEqual(@as(usize, 10), try pair.client.write(id, "0123456789+"));
        var seen: Seen = .{};
        _ = try seen.take(&pair.server);
        pair.server.close(0x100, "");
        try testing.expectError(error.Closed, pair.client.openStream(.bidi));
        try testing.expectError(error.UnknownStream, pair.client.write(id, "+"));
        // There is room now, for nothing.
        try testing.expectEqual(@as(u32, 0), (try settle(&pair))[0].writable);
    }
}

test "the model: what the kernel throws away at a close it throws away altogether" {
    var all: u32 = 0;
    var none: u32 = 0;
    for (0..60) |seed| {
        var pair: SocketModel.Pair = undefined;
        try pair.init(testing.allocator, seed, .{ .max_streams_uni = 1 });
        defer pair.deinit();
        const id = try pair.client.openStream(.bidi);
        while (try pair.client.write(id, "x") == 0) {}
        const uni = try pair.client.openStream(.uni);
        try testing.expectError(error.StreamLimit, pair.client.openStream(.uni));
        while (try pair.client.write(uni, "x") == 0) {}
        // The client takes no event before the close.
        while (true) {
            var seen: Seen = .{};
            const any = try seen.take(&pair.server);
            if (!pair.step() and !any) break;
        }
        try pair.client.finish(uni);
        pair.server.reset(id, 1);
        pair.server.stopSending(id, 1);
        pair.server.stopSending(uni, 1);
        pair.server.close(0x100, "");
        const seen = (try settle(&pair))[0];
        try testing.expectEqual(transport.Closed.unknown, seen.closed.?);
        if (seen.reset != null) {
            all += 1;
            try testing.expect(seen.stop != null and seen.done == 1 and seen.available == 1);
        } else {
            none += 1;
            try testing.expect(seen.stop == null and seen.done == 0 and seen.available == 0);
        }
    }
    try testing.expect(all != 0 and none != 0);
}
