// SPDX-License-Identifier: MIT

//! DATAGRAM frames (RFC 9221) between two real ends: what is negotiated, the queues and their
//! bounds, loss, congestion and 0-RTT.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const real = @import("sim/real.zig");
const duo = @import("sim/duo.zig");
const frame = @import("frame.zig");
const Duo = duo.Duo;
const ms = duo.ms;
const Setup = real.Setup;
const World = real.World;
const Connection = quic.Connection;

fn setup(w: *World, size: u16) Setup {
    return .{ .world = w, .config = .{ .max_datagram = 1200, .datagrams = .{ .max_frame_size = size } } };
}

/// Both ends take datagrams of `sizes`, and are connected.
const Pair = struct {
    w: *World,
    d: *Duo,

    fn init(sizes: [2]u16) !Pair {
        const w: *World = try .create(testing.allocator);
        errdefer w.destroy();
        const d = try testing.allocator.create(Duo);
        errdefer testing.allocator.destroy(d);
        try d.init(testing.allocator, .{ .client = setup(w, sizes[0]), .server = setup(w, sizes[1]) });
        errdefer d.deinit();
        try d.connect();
        return .{ .w = w, .d = d };
    }

    fn deinit(p: Pair) void {
        p.d.deinit();
        testing.allocator.destroy(p.d);
        p.w.destroy();
    }
};

fn expectNext(c: *Connection, want: []const u8) !void {
    try testing.expectEqualStrings(want, c.peekDatagram() orelse return error.NoDatagram);
    c.consumeDatagram();
}

test "datagrams: off by default, and then nothing is taken or sent" {
    const p = try Pair.init(.{ 0, 0 });
    defer p.deinit();
    const c = p.d.client();
    try testing.expectError(error.Unsupported, c.sendDatagram("x"));
    try testing.expectEqual(@as(?usize, null), c.maxDatagramPayload());
    // RFC 9221 §3: a frame nobody offered to take.
    try p.d.attack(0, &.{.{ .datagram = .{ .data = "x" } }}, .{});
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), p.d.fault(1));
}

test "datagrams: both ways, in order, and only the side that offers is sent to" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    const s = p.d.server();
    try c.sendDatagram("one");
    try c.sendDatagram("");
    try c.sendDatagram("three");
    try s.sendDatagram("back");
    try p.d.settle();
    try expectNext(s, "one");
    try expectNext(s, "");
    try expectNext(s, "three");
    try testing.expectEqual(@as(?[]const u8, null), s.peekDatagram());
    try expectNext(c, "back");
    try testing.expectEqual(@as(u64, 3), c.stats.datagram_frames_sent);
    try testing.expectEqual(@as(u64, 3), s.stats.datagram_frames_received);

    const one = try Pair.init(.{ 0, 1000 });
    defer one.deinit();
    try testing.expectError(error.Unsupported, one.d.server().sendDatagram("x"));
    try one.d.client().sendDatagram("y");
    try one.d.settle();
    try expectNext(one.d.server(), "y");
}

test "datagrams: the largest payload fits one packet, one octet more is refused, on both sides of the limit" {
    for ([_]u16{ 65535, 100, 3, 2 }) |size| {
        const p = try Pair.init(.{ size, size });
        defer p.deinit();
        const c = p.d.client();
        const max = c.maxDatagramPayload().?;
        // Type and length belong to the frame the peer counts.
        const want: ?usize = switch (size) {
            // One octet of type, then the Length (two octets from 64 on) and the data.
            100 => 97,
            3 => 1,
            2 => 0,
            else => null,
        };
        if (want) |n| {
            try testing.expectEqual(n, max);
        } else try testing.expect(max > 1100 and max < 1200);
        const bytes: [1300]u8 = @splat('d');
        try testing.expectError(error.TooLarge, c.sendDatagram(bytes[0 .. max + 1]));
        try c.sendDatagram(bytes[0..max]);
        const before = c.stats.datagrams_sent;
        try p.d.settle();
        try testing.expect(c.stats.datagrams_sent > before);
        try testing.expectEqual(max, p.d.server().peekDatagram().?.len);
        try testing.expectEqual(@as(?quic.TransportError, null), p.d.fault(1));
    }
}

test "datagrams: a frame larger than what we said closes the connection, one of that size does not" {
    const p = try Pair.init(.{ 65535, 10 });
    defer p.deinit();
    const eight: [8]u8 = @splat('a');
    // Type, length and 8 octets: 10.
    try p.d.attack(0, &.{.{ .datagram = .{ .data = &eight } }}, .{});
    try testing.expectEqual(@as(?quic.TransportError, null), p.d.fault(1));
    try expectNext(p.d.server(), &eight);
    // A length field written longer than it has to be is part of the frame the peer counts.
    try p.d.attack(0, &.{}, .{ .raw = &.{ 0x31, 0x40, 0x08, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a' } });
    try testing.expectEqual(@as(?quic.TransportError, .protocol_violation), p.d.fault(1));
}

test "datagrams: not allowed in a Handshake or Initial packet" {
    var rules_say: usize = 0;
    for ([_]quic.rules.PacketType{ .initial, .handshake, .zero_rtt, .one_rtt }) |kind| {
        if (quic.rules.allowed(.datagram, kind, .client)) rules_say += 1;
    }
    try testing.expectEqual(@as(usize, 2), rules_say);
}

test "datagrams: a full send queue refuses, and says when there is room again" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    while (c.notice()) |_| {}
    var i: usize = 0;
    while (i < 64) : (i += 1) try c.sendDatagram("q");
    try testing.expectError(error.QueueFull, c.sendDatagram("q"));
    try testing.expectEqual(@as(?quic.connection.Notice, null), c.notice());
    try p.d.settle();
    try testing.expectEqual(quic.connection.Notice.datagram_room, c.notice().?);
    try testing.expectEqual(@as(?quic.connection.Notice, null), c.notice());
    try c.sendDatagram("q");
}

test "datagrams: a full receive queue gives up the oldest" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    var sent: u32 = 0;
    while (sent < 80) : (sent += 1) {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, sent, .big);
        try c.sendDatagram(&b);
        try p.d.settle();
    }
    const s = p.d.server();
    try testing.expectEqual(@as(u64, 16), s.stats.datagrams_dropped_receive);
    var want: u32 = 16;
    while (s.peekDatagram()) |d| : (want += 1) {
        try testing.expectEqual(want, std.mem.readInt(u32, d[0..4], .big));
        s.consumeDatagram();
    }
    try testing.expectEqual(@as(u32, 80), want);
}

test "datagrams: what is lost is not sent again" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    try c.sendDatagram("gone");
    _ = try p.d.send(0);
    p.d.lose(1);
    try p.d.wait(5_000 * ms);
    try testing.expectEqual(@as(?[]const u8, null), p.d.server().peekDatagram());
    try testing.expectEqual(@as(u64, 1), c.stats.datagram_frames_sent);
    try testing.expect(c.stats.packets_lost != 0);
    try testing.expectEqual(@as(u64, 0), c.inspect().bytes_in_flight);
}

test "datagrams: under loss what arrives is a part of what was sent, in order, and streams go on" {
    for (0..6) |seed| {
        const p = try Pair.init(.{ 65535, 65535 });
        defer p.deinit();
        const d = p.d;
        const c = d.client();
        const s = d.server();
        var prng = std.Random.DefaultPrng.init(seed);
        const random = prng.random();
        const id = try c.openStream(.bidi);
        const chunk: [900]u8 = @splat('s');
        var written: usize = 0;
        var read: usize = 0;
        var sent: u32 = 0;
        var received: u32 = 0;
        var next_at_least: u32 = 0;
        const all = 300;
        var rounds: usize = 0;
        while (sent < all or read < written) : (rounds += 1) {
            try testing.expect(rounds < 4000);
            if (sent < all) {
                var b: [700]u8 = @splat('g');
                std.mem.writeInt(u32, b[0..4], sent, .big);
                if (c.sendDatagram(b[0 .. 4 + random.uintLessThan(usize, 600)])) {
                    sent += 1;
                } else |e| try testing.expectEqual(error.QueueFull, e);
                if (written < 100_000) written += try c.write(id, &chunk);
            }
            _ = try d.send(0);
            _ = try d.send(1);
            for (0..2) |to| {
                var i: usize = 0;
                while (i < d.queue[to].items.len) {
                    if (random.uintLessThan(u8, 10) == 0) testing.allocator.free(d.queue[to].orderedRemove(i).bytes) else i += 1;
                }
                try d.deliver(@intCast(to));
            }
            while (s.acceptStream(.bidi) catch null) |_| {}
            while (s.event()) |_| {}
            while (s.peek(id)) |r| {
                if (r.bytes.len == 0) break;
                read += r.bytes.len;
                s.consume(id, r.bytes.len);
            } else |_| {}
            while (s.peekDatagram()) |got| {
                const n = std.mem.readInt(u32, got[0..4], .big);
                try testing.expect(n >= next_at_least and n < sent);
                next_at_least = n + 1;
                received += 1;
                s.consumeDatagram();
            }
            while (c.event()) |_| {}
            while (c.notice()) |_| {}
            while (s.notice()) |_| {}
            try d.wait(1 * ms);
        }
        try d.wait(3_000 * ms);
        while (s.peekDatagram()) |_| {
            received += 1;
            s.consumeDatagram();
        }
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(0));
        try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
        // Some were lost, most were not; the queue never held more than its bound.
        try testing.expect(received > all / 2 and received <= all);
        try testing.expectEqual(@as(u64, sent), c.stats.datagram_frames_sent + c.stats.datagrams_dropped_send);
    }
}

test "datagrams: held back by the congestion window like data" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const d = p.d;
    const c = d.client();
    const bytes: [1000]u8 = @splat('c');
    for (0..64) |_| try c.sendDatagram(&bytes);
    // Nothing comes back, so the window fills and the rest waits.
    _ = try d.send(0);
    d.lose(1);
    try testing.expect(c.datagram_out.len() > 0);
    try testing.expect(c.stats.datagram_frames_sent < 20);
    try testing.expect(c.inspect().bytes_in_flight <= c.recovery.current.congestion.window() + 1200 * 2);
}

test "datagrams: one that no longer fits the path is dropped, not waited for" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    const bytes: [1300]u8 = @splat('p');
    // As if the search had found a larger size, and a black hole then took it back.
    c.max_datagram = 1452;
    try c.sendDatagram(&bytes);
    try c.sendDatagram("small");
    c.max_datagram = 1200;
    try p.d.settle();
    try testing.expectEqual(@as(u64, 1), c.stats.datagrams_dropped_send);
    try expectNext(p.d.server(), "small");
    try testing.expectEqual(@as(?[]const u8, null), p.d.server().peekDatagram());
}

test "datagrams: after close nothing is taken or sent" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    try c.sendDatagram("kept by nobody");
    c.close(0, "");
    try testing.expectError(error.Closed, c.sendDatagram("late"));
    try testing.expectEqual(@as(?usize, null), c.maxDatagramPayload());
}

test "datagrams: 0-RTT under the remembered limit, dropped when the server refuses it" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var client = setup(w, 65535);
    client.sessions = true;
    client.early = true;
    var server = client;
    server.tickets = true;
    server.sessions = false;
    // A server that takes less than when it gave the ticket refuses the 0-RTT.
    var smaller = server;
    smaller.config.datagrams.max_frame_size = 1000;
    const Case = struct { server: Setup, early: @FieldType(Connection, "early") };
    var seed: u64 = 1;
    // The first connection only gets the ticket.
    for ([_]Case{
        .{ .server = server, .early = .none },
        .{ .server = server, .early = .accepted },
        .{ .server = smaller, .early = .rejected },
    }) |case| {
        const d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(d);
        try d.init(testing.allocator, .{ .seed = seed, .client = client, .server = case.server });
        defer d.deinit();
        const c = d.client();
        if (case.early != .none) {
            try testing.expect(c.maxDatagramPayload() != null);
            try c.sendDatagram("early");
        } else try testing.expectError(error.Unsupported, c.sendDatagram("early"));
        try d.connect();
        try testing.expectEqual(case.early, c.early);
        switch (case.early) {
            .accepted => try expectNext(d.server(), "early"),
            else => {
                try testing.expectEqual(@as(?[]const u8, null), d.server().peekDatagram());
                // After the handshake the server's own limit holds.
                try testing.expect(c.maxDatagramPayload() != null);
            },
        }
        seed += 1;
        w.now_ms += 1000;
    }
}

test "datagrams: a configuration that says it takes what its queue cannot hold is refused" {
    var c: quic.connection.Config = .{ .datagrams = .{ .max_frame_size = 1000, .recv = .{ .octets = 999, .count = 4 } } };
    try testing.expectError(error.InvalidConfig, c.check());
    c.datagrams.recv = .{ .octets = 1000, .count = 0 };
    try testing.expectError(error.InvalidConfig, c.check());
    c.datagrams.recv.count = 1;
    try c.check();
    // With nothing taken, the queue does not matter.
    c.datagrams = .{ .recv = .{ .octets = 0, .count = 0 } };
    try c.check();
}

test "datagrams: one as large as the packet gets out though an ACK is always waiting" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const d = p.d;
    const c = d.client();
    const s = d.server();
    // Something of the server for the client to acknowledge in every round.
    try s.sendDatagram("tick");
    _ = try d.send(1);
    try d.deliver(0);
    var bytes: [1200]u8 = @splat('L');
    const max = c.maxDatagramPayload().?;
    try c.sendDatagram(bytes[0..max]);
    _ = try d.send(0);
    try testing.expectEqual(@as(u64, 1), c.stats.datagram_frames_sent);
}
