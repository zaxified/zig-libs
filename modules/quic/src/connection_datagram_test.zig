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
    try testing.expectEqualStrings(want, (c.peekDatagram() orelse return error.NoDatagram).bytes);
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
    try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), s.peekDatagram());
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
        } else {
            // Behind a short header: its octet, the connection ID, a packet number of four, the tag; then the frame's type and
            // two octets of Length.
            try testing.expectEqual(1200 - (1 + @as(usize, c.remote_ids.cid().len) + 4) - 16 - 3, max);
        }
        const bytes: [1300]u8 = @splat('d');
        try testing.expectError(error.TooLarge, c.sendDatagram(bytes[0 .. max + 1]));
        try c.sendDatagram(bytes[0..max]);
        const before = c.stats.datagrams_sent;
        try p.d.settle();
        try testing.expect(c.stats.datagrams_sent > before);
        try testing.expectEqual(max, p.d.server().peekDatagram().?.bytes.len);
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
    // Said once: who has not been refused again is not told again.
    try p.d.settle();
    try testing.expectEqual(@as(?quic.connection.Notice, null), c.notice());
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
        try testing.expectEqual(want, std.mem.readInt(u32, d.bytes[0..4], .big));
        s.consumeDatagram();
    }
    try testing.expectEqual(@as(u32, 80), want);
}

test "datagrams: one there is no memory for is counted as dropped, and the connection goes on" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{});
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = setup(w, 65535), .server = setup(w, 65535), .allocators = .{ null, failing.allocator() } });
    defer d.deinit();
    try d.connect();
    const x = try d.forge(0, &.{.{ .datagram = .{ .data = "unkept" } }}, .{});
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    d.hit(1, x);
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    const s = d.server();
    try testing.expectEqual(@as(u64, 1), s.stats.datagram_frames_received);
    try testing.expectEqual(@as(u64, 1), s.stats.datagrams_dropped_receive);
    try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), s.peekDatagram());
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
}

test "datagrams: the one that fills a packet to its last octet goes in it" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const d = p.d;
    const c = d.client();
    const bytes: [1100]u8 = @splat('f');
    // Which size that is depends on the header and on what else is owed: all around it are tried.
    var n: usize = 700;
    while (n > 500) : (n -= 1) {
        const sent = c.stats.datagram_frames_sent;
        try c.sendDatagram(bytes[0..500]);
        try c.sendDatagram(bytes[0..n]);
        const t = c.transmit(c.now, &d.out, 1).?;
        // Both went, and nothing of the packet is left: so long it is only when the second filled it, as none waits for padding.
        const full = c.stats.datagram_frames_sent == sent + 2 and t.len == 1200;
        // It arrives and is acknowledged, so packet numbers stay short.
        d.hit(1, d.out[0..t.len]);
        try d.wait(1000 * ms);
        if (full) return;
    }
    return error.NoneFits;
}

test "datagrams: many of them that nearly fill a packet leave as one batch of equal packets" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    const bytes: [1200]u8 = @splat('b');
    const size = c.maxDatagramPayload().? - 20;
    for (0..4) |_| try c.sendDatagram(bytes[0..size]);
    const t = c.transmit(c.now, &p.d.out, 4).?;
    try testing.expectEqual(@as(u16, 1200), t.segment_size);
    try testing.expectEqual(@as(usize, 4), c.stats.datagram_frames_sent);
    try testing.expect(t.len > 3 * 1200);
}

test "datagrams: an acknowledgement that is due goes before a datagram that would fill the packet" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const d = p.d;
    const c = d.client();
    const s = d.server();
    for (0..2) |_| {
        try s.sendDatagram("ask");
        _ = try d.send(1);
    }
    try d.deliver(0);
    try testing.expect(s.recovery.path().in_flight != 0);
    const bytes: [1200]u8 = @splat('b');
    try c.sendDatagram(bytes[0..c.maxDatagramPayload().?]);
    const t = c.transmit(c.now, &d.out, 1).?;
    d.hit(1, d.out[0..t.len]);
    try testing.expectEqual(@as(u64, 0), s.recovery.path().in_flight);
    try testing.expectEqual(@as(usize, 1), c.datagram_out.len());
}

test "datagrams: once the word of room is taken, there is nothing to wake for at once" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    while (c.notice()) |_| {}
    c.max_datagram = 1452;
    const big: [1300]u8 = @splat('b');
    while (c.sendDatagram(&big)) {} else |e| try testing.expectEqual(error.QueueFull, e);
    c.max_datagram = 1200;
    try testing.expectEqual(@as(?quic.connection.Transmit, null), c.transmit(c.now, &p.d.out, 1));
    try testing.expectEqual(quic.connection.Notice.datagram_room, c.notice().?);
    try testing.expect(c.nextTimeout().? > c.now);
}

test "datagrams: what is lost is not sent again" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    try c.sendDatagram("gone");
    _ = try p.d.send(0);
    p.d.lose(1);
    try p.d.wait(5_000 * ms);
    try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), p.d.server().peekDatagram());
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
                const n = std.mem.readInt(u32, got.bytes[0..4], .big);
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
    try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), p.d.server().peekDatagram());
}

test "datagrams: after close nothing is taken or sent" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    try c.sendDatagram("kept by nobody");
    try p.d.server().sendDatagram("never read");
    _ = try p.d.send(1);
    try p.d.deliver(0);
    try testing.expect(c.peekDatagram() != null);
    c.close(0, "");
    // Its owner has given it up, with what had arrived.
    try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), c.peekDatagram());
    try testing.expectError(error.Closed, c.sendDatagram("late"));
    try testing.expectEqual(@as(?usize, null), c.maxDatagramPayload());
}

test "datagrams: a close after the peer's close was heard gives up what was never taken" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const d = p.d;
    const c = d.client();
    try d.server().sendDatagram("never read");
    _ = try d.send(1);
    try d.deliver(0);
    d.server().close(0, "");
    _ = try d.send(1);
    try d.deliver(0);
    while (c.event()) |ev| if (ev == .closed) break;
    try testing.expect(c.peekDatagram() != null);
    c.close(0, "");
    try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), c.peekDatagram());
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
            .accepted => {
                // Read after the handshake, when `earlyData` says no: the mark stays with the datagram.
                try testing.expect(!d.server().earlyData());
                try testing.expect(d.server().peekDatagram().?.early);
                try expectNext(d.server(), "early");
                try c.sendDatagram("late");
                try d.settle();
                try testing.expect(!d.server().peekDatagram().?.early);
                try expectNext(d.server(), "late");
            },
            else => {
                try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), d.server().peekDatagram());
                // After the handshake the server's own limit holds.
                try testing.expect(c.maxDatagramPayload() != null);
            },
        }
        seed += 1;
        w.now_ms += 1000;
    }
}

test "datagrams: 0-RTT that is refused takes what still waits with it, and who waited for room is told" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var client = setup(w, 65535);
    client.sessions = true;
    client.early = true;
    var server = client;
    server.tickets = true;
    server.sessions = false;
    var smaller = server;
    smaller.config.datagrams.max_frame_size = 1000;
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    for ([_]Setup{ server, smaller }, 0..) |srv, i| {
        try d.init(testing.allocator, .{ .seed = 1 + i, .client = client, .server = srv });
        defer d.deinit();
        const c = d.client();
        if (i == 1) {
            // In 0-RTT the header is the long one, with both connection IDs: the largest payload leaves room for it.
            const head = 1 + 4 + 1 + @as(usize, c.remote_ids.cid().len) + 1 + c.local_cid.len + 2 + 4;
            try testing.expectEqual(@as(?usize, 1200 - head - 16 - 3), c.maxDatagramPayload());
            // More than the first flight takes: the rest waits.
            const bytes: [500]u8 = @splat('e');
            while (c.sendDatagram(&bytes)) {} else |e| try testing.expectEqual(error.QueueFull, e);
            while (c.notice()) |_| {}
        }
        try d.connect();
        if (i == 1) {
            try testing.expectEqual(.rejected, c.early);
            try testing.expectEqual(@as(usize, 0), c.datagram_out.len());
            try testing.expectEqual(@as(?Connection.ReceivedDatagram, null), d.server().peekDatagram());
            var told = false;
            while (c.notice()) |n| told = told or n == .datagram_room;
            try testing.expect(told);
        }
        w.now_ms += 1000;
    }
}

test "datagrams: once 0-RTT is refused nothing is taken under the limit remembered, and a writer that waits hears of it" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var client = setup(w, 65535);
    client.sessions = true;
    client.early = true;
    var first = client;
    first.tickets = true;
    first.sessions = false;
    // Knows no tickets, and its certificates take more than one datagram: what comes of the handshake comes in parts.
    var other = setup(w, 65535);
    other.long_chain = true;
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    {
        try d.init(testing.allocator, .{ .seed = 1, .client = client, .server = first });
        defer d.deinit();
        try d.connect();
        w.now_ms += 1000;
    }
    try d.init(testing.allocator, .{ .seed = 2, .client = client, .server = other });
    defer d.deinit();
    const c = d.client();
    _ = try d.send(0);
    try d.deliver(1);
    // What the first flight left room for waits, and no more is taken.
    const bytes: [500]u8 = @splat('e');
    while (c.sendDatagram(&bytes)) {} else |e| try testing.expectEqual(error.QueueFull, e);
    while (c.notice()) |_| {}
    try testing.expect(try d.send(1) > 1);
    d.hit(0, d.queue[0].items[0].bytes);
    try testing.expect(c.early == .rejected and c.state == .handshaking);
    try testing.expectEqual(quic.connection.Notice.datagram_room, c.notice().?);
    try testing.expectError(error.Unsupported, c.sendDatagram("x"));
    try testing.expectEqual(@as(?usize, null), c.maxDatagramPayload());
}

test "datagrams: a server that takes 0-RTT and takes smaller datagrams than it did is in violation" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var client = setup(w, 65535);
    client.sessions = true;
    client.early = true;
    var server = client;
    server.tickets = true;
    server.sessions = false;
    var smaller = server;
    smaller.config.datagrams.max_frame_size = 1000;
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    {
        try d.init(testing.allocator, .{ .seed = 1, .client = client, .server = server });
        defer d.deinit();
        try d.connect();
        w.now_ms += 1000;
    }
    try d.init(testing.allocator, .{ .seed = 2, .client = client, .server = smaller });
    defer d.deinit();
    // It has said 1000; the check of the ticket, which reads the configuration, is told otherwise.
    d.ends[1].held.setup.config.datagrams.max_frame_size = 65535;
    _ = d.wait(200 * ms) catch {};
    try testing.expectEqual(.accepted, d.client().early);
    try testing.expectEqual(quic.TransportError.protocol_violation, d.fault(0).?);
}

test "datagrams: after 0-RTT the limit of the server holds, which may be larger than the ticket's" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var client = setup(w, 65535);
    client.sessions = true;
    client.early = true;
    var server = client;
    server.tickets = true;
    server.sessions = false;
    var smaller = server;
    smaller.config.datagrams.max_frame_size = 100;
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    for ([_]Setup{ smaller, server }, 0..) |srv, i| {
        try d.init(testing.allocator, .{ .seed = 1 + i, .client = client, .server = srv });
        defer d.deinit();
        const c = d.client();
        if (i == 1) try testing.expectEqual(@as(?usize, 97), c.maxDatagramPayload());
        try d.connect();
        if (i == 1) {
            try testing.expectEqual(.accepted, c.early);
            try testing.expect(c.maxDatagramPayload().? > 1100);
        }
        w.now_ms += 1000;
    }
}

test "datagrams: when datagrams and stream data both wait, they take turns" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const d = p.d;
    const c = d.client();
    const s = d.server();
    const id = try c.openStream(.bidi);
    const chunk: [4000]u8 = @splat('s');
    var written: usize = 0;
    while (written < 40_000) written += try c.write(id, &chunk);
    // What waits to be sent is of what the connection holds.
    try testing.expect(c.holds() >= @sizeOf(Connection) + 40_000);
    const bytes: [1100]u8 = @splat('g');
    for (0..20) |_| try c.sendDatagram(&bytes);
    // What the congestion window lets go at once.
    _ = try d.send(0);
    try d.deliver(1);
    while (s.acceptStream(.bidi) catch null) |_| {}
    var read: usize = 0;
    while (s.peek(id)) |r| {
        if (r.bytes.len == 0) break;
        read += r.bytes.len;
        s.consume(id, r.bytes.len);
    } else |_| {}
    try testing.expect(c.stats.datagram_frames_sent >= 3);
    try testing.expect(read >= 3000);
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
    const before = c.stats.packets_sent;
    _ = try d.send(0);
    try testing.expectEqual(@as(u64, 1), c.stats.datagram_frames_sent);
    // In the first packet: an ACK that is not due waits for the next one.
    try testing.expectEqual(before + 1, c.stats.packets_sent);
}

test "datagrams: a peer that takes frames of 1 octet or less is sent none" {
    for ([_]u16{ 0, 1 }) |size| {
        const p = try Pair.init(.{ 65535, size });
        defer p.deinit();
        const c = p.d.client();
        try testing.expectEqual(@as(?usize, null), c.maxDatagramPayload());
        try testing.expectError(error.Unsupported, c.sendDatagram(""));
        try p.d.settle();
        try testing.expectEqual(@as(?quic.TransportError, null), p.d.fault(1));
    }
}

test "datagrams: a transmit buffer smaller than the path's size does not wedge the queue" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    // As after a successful MTU search.
    c.max_datagram = 1452;
    const big: [1500]u8 = @splat('b');
    try c.sendDatagram(big[0..c.maxDatagramPayload().?]);
    try c.sendDatagram("small");
    var out: [1200]u8 = undefined;
    var i: usize = 0;
    while (i < 20) : (i += 1) _ = c.transmit(c.now + i * 100 * ms, &out, 1);
    try testing.expectEqual(@as(usize, 0), c.datagram_out.len());
    try testing.expectEqual(@as(u64, 1), c.stats.datagrams_dropped_send);
    try testing.expectEqual(@as(u64, 1), c.stats.datagram_frames_sent);
    try testing.expect(c.maxDatagramPayload().? < 1200);
}

/// A client that may queue so much.
fn sendLimited(d: *Duo, w: *World, send: @import("datagram.zig").Limits) !void {
    var s = setup(w, 65535);
    s.config.datagrams.send = send;
    try d.init(testing.allocator, .{ .client = s, .server = setup(w, 65535) });
    errdefer d.deinit();
    try d.connect();
    while (d.client().notice()) |_| {}
}

test "datagrams: what the send queue can never hold is too large, not a full queue" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    const big: [500]u8 = @splat('b');
    {
        try sendLimited(d, w, .{ .octets = 100, .count = 64 });
        defer d.deinit();
        const c = d.client();
        try testing.expectEqual(@as(?usize, 100), c.maxDatagramPayload());
        try testing.expectError(error.TooLarge, c.sendDatagram(&big));
        try c.sendDatagram(big[0..100]);
    }
    try sendLimited(d, w, .{ .octets = 100, .count = 0 });
    defer d.deinit();
    try testing.expectEqual(@as(?usize, null), d.client().maxDatagramPayload());
    try testing.expectError(error.TooLarge, d.client().sendDatagram(""));
}

test "datagrams: room made by dropping is said though nothing is sent" {
    const p = try Pair.init(.{ 65535, 65535 });
    defer p.deinit();
    const c = p.d.client();
    while (c.notice()) |_| {}
    c.max_datagram = 1452;
    const big: [1300]u8 = @splat('b');
    while (c.sendDatagram(&big)) {} else |e| try testing.expectEqual(error.QueueFull, e);
    // The path shrinks: all of them are dropped, and no datagram leaves.
    c.max_datagram = 1200;
    try testing.expectEqual(@as(?quic.connection.Transmit, null), c.transmit(c.now, &p.d.out, 1));
    try testing.expectEqual(@as(usize, 0), c.datagram_out.len());
    try testing.expectEqual(@as(?u64, c.now), c.nextTimeout());
    // What an endpoint does then: the timer, and the notices.
    c.handleTimeout(c.now);
    try testing.expect(c.nextTimeout().? > c.now);
    try testing.expectEqual(quic.connection.Notice.datagram_room, c.notice().?);
}

test "datagrams: what was not sent is wiped when the peer closes or nothing is heard" {
    for ([_]bool{ true, false }) |by_peer| {
        const p = try Pair.init(.{ 65535, 65535 });
        defer p.deinit();
        const d = p.d;
        const c = d.client();
        try d.server().sendDatagram("received");
        _ = try d.send(1);
        try d.deliver(0);
        try c.sendDatagram("never leaves");
        if (by_peer) {
            d.server().close(0, "");
            _ = try d.send(1);
            try d.deliver(0);
        } else {
            c.handleTimeout(c.now + 100_000 * ms);
        }
        try testing.expect(c.isOver());
        try testing.expectEqual(@as(usize, 0), c.datagram_out.len());
        // What had arrived can still be read.
        try expectNext(c, "received");
    }
}

test "qlog: a packet full of ACK frames makes one metrics record" {
    const Count = struct {
        metrics: usize = 0,
        fn take(ctx: ?*anyopaque, _: *const quic.qlog.Origin, ev: *const quic.qlog.Event) void {
            const x: *@This() = @ptrCast(@alignCast(ctx.?));
            if (ev.* == .metrics_updated) x.metrics += 1;
        }
    };
    var count: Count = .{};
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var s = setup(w, 0);
    s.config.qlog = .{ .ctx = &count, .event = Count.take };
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = setup(w, 0), .server = s });
    defer d.deinit();
    try d.connect();
    var raw: [1000]u8 = undefined;
    var i: usize = 0;
    while (i < raw.len) : (i += 5) raw[i..][0..5].* = .{ 0x02, 0x00, 0x00, 0x00, 0x00 };
    count.metrics = 0;
    try d.attack(0, &.{}, .{ .raw = &raw });
    try testing.expectEqual(@as(usize, 1), count.metrics);
    try testing.expectEqual(@as(?quic.TransportError, null), d.fault(1));
}
