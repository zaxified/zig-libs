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
            } else lost += 1;
        }
        try testing.expect(whole != 0);
        try testing.expectEqual(T == SocketModel, lost != 0);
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
        const last = try pair.server.peek(id);
        try testing.expect(last.fin and last.bytes.len == 0);
        pair.server.consume(id, 0);
        try testing.expectEqual(@as(usize, 0), pair.server.live());
        try testing.expectError(error.UnknownStream, pair.server.peek(id));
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
        for (0..2) |how| {
            var pair: T.Pair = undefined;
            try pair.init(testing.allocator, 1, .{});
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
            5 => pair.server.consume(id, 0),
            6 => try pair.server.finish(id),
            7 => pair.server.reset(id, 1),
            else => pair.server.close(1, ""),
        }
        for (r.bytes) |b| try testing.expectEqual(@as(u8, SocketModel.poison), b);
    }
    try testing.expectEqual(@as(?[]const u8, null), pair.server.misused());
}

test "the model names a session's mistakes" {
    const Case = enum { too_much, twice, after_event, no_such_stream, not_accepted };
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
                s.consume(id, 0);
                try testing.expectEqual(@as(?[]const u8, null), s.misused());
                s.consume(id, 1);
            },
            .no_such_stream => s.reset(StreamId.init(.client, .bidi, 1), 0),
            .not_accepted => {},
        }
        const want = switch (case) {
            .too_much, .twice => "consumed more than peek gave",
            .after_event => "consumed after an event what was peeked before it",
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
