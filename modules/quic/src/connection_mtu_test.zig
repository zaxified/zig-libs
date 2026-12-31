// SPDX-License-Identifier: MIT

//! The search for the size of datagrams a path carries: step by step, and over simulated links.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const connection = @import("connection.zig");
const mtu = @import("connection_mtu.zig");
const unit = @import("connection_unit_test.zig");
const real = @import("sim/real.zig");
const rigmod = @import("sim/rig.zig");
const netmod = @import("sim/net.zig");
const Duo = @import("sim/duo.zig").Duo;
const Connection = quic.Connection;
const Address = quic.Address;
const World = real.World;
const Setup = real.Setup;
const Rig = rigmod.Rig(real.Subject, real.Subject);
const Bench = unit.Bench;

const ms = std.time.ns_per_ms;
const second = 1000 * ms;

const wide: Setup = .{ .world = undefined, .config = .{ .max_datagram = 1452 } };

/// A server with much to say, whose client has asked.
fn busy(d: *Duo) !quic.StreamId {
    // A driver takes a window in several batches, and a probe goes between two of them.
    d.segments = 4;
    const id = try unit.request(d, 10);
    try d.settle();
    try more(d, id);
    return id;
}

fn more(d: *Duo, id: quic.StreamId) !void {
    const chunk: [4096]u8 = @splat('a');
    for (0..8) |_| _ = try d.server().write(id, &chunk);
}

/// What the server gave by hand goes on its way.
fn put(d: *Duo, t: connection.Transmit) !void {
    var at: usize = 0;
    while (at < t.len) : (at += t.segment_size) {
        const bytes = try d.gpa.dupe(u8, d.out[at..@min(t.len, at + t.segment_size)]);
        errdefer d.gpa.free(bytes);
        try d.queue[0].append(d.gpa, .{ .bytes = bytes, .ecn = t.ecn, .outside = t.remote });
    }
}

/// Everything a client got so far is read.
fn read(d: *Duo, id: quic.StreamId) !void {
    while (true) {
        const x = try d.client().peek(id);
        if (x.bytes.len == 0) return;
        d.client().consume(id, x.bytes.len);
    }
}

/// Datagrams longer than `most` do not reach the client. How many there were.
fn narrow(d: *Duo, most: usize) usize {
    const q = &d.queue[0];
    var n: usize = 0;
    var i: usize = 0;
    while (i < q.items.len) if (q.items[i].bytes.len > most) {
        d.gpa.free(q.orderedRemove(i).bytes);
        n += 1;
    } else {
        i += 1;
    };
    return n;
}

/// The server sends as long as it can, over a path that carries `most`.
fn flow(d: *Duo, id: quic.StreamId, most: usize, rounds: usize) !void {
    for (0..rounds) |_| {
        try more(d, id);
        // Now, and whenever the pacer lets more go.
        for (0..4) |_| {
            _ = try d.send(1);
            d.now += 2 * ms;
            if (d.server().nextTimeout()) |t| if (t <= d.now) d.server().handleTimeout(d.now);
        }
        _ = narrow(d, most);
        d.now += 2 * ms;
        try d.deliver(0);
        try read(d, id);
        _ = try d.send(0);
        d.now += 10 * ms;
        try d.deliver(1);
        for (&d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= d.now) e.c.handleTimeout(d.now);
    }
}

test "mtu: a connection begins with 1200 octets, and the first larger datagram that arrives is the size" {
    var b: Bench = try .connected(wide, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try testing.expect(s.max_datagram == 1200 and s.largest == 1452 and s.stats.mtu_probes == 0);
    const id = try busy(d);
    const window = s.recovery.current.congestion.window();
    // The first datagrams are data. The next one holds nothing, and nothing depends on it.
    var t = s.transmit(d.now, &d.out, 4).?;
    try testing.expect(t.segment_size == 1200 and s.stats.mtu_probes == 0);
    try put(d, t);
    t = s.transmit(d.now, &d.out, 4).?;
    try testing.expect(t.len == 1452 and t.segment_size == 1452 and s.stats.mtu_probes == 1);
    try put(d, t);
    // One at a time.
    t = s.transmit(d.now, &d.out, 4).?;
    try testing.expect(t.segment_size == 1200 and s.stats.mtu_probes == 1);
    try put(d, t);
    try testing.expectEqual(window, s.recovery.current.congestion.window());
    try flow(d, id, 65535, 4);
    try testing.expect(s.max_datagram == 1452 and s.recovery.current.max_datagram == 1452);
    try testing.expect(s.stats.mtu_probes == 1 and s.stats.mtu_probes_lost == 0);
    // Whole datagrams of that size now.
    try more(d, id);
    try testing.expectEqual(@as(usize, 1452), s.transmit(d.now, &d.out, 4).?.segment_size);
}

test "mtu: a probe timeout of the handshake stops no search" {
    var b: Bench = try .init(wide, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    _ = try d.send(0);
    d.now += 5 * ms;
    try d.deliver(1);
    _ = try d.send(1);
    d.now += 5 * ms;
    try d.deliver(0);
    _ = try d.send(0);
    // The client's last word is on its way. The server's probe timeout comes first, and one of two datagrams has left.
    d.now = s.nextTimeout().?;
    s.handleTimeout(d.now);
    try testing.expect(s.probes[0] | s.probes[1] != 0);
    _ = s.transmit(d.now, &d.out, 1).?;
    try testing.expect(s.probes[0] | s.probes[1] != 0);
    try d.deliver(1);
    try d.wait(2 * second);
    try testing.expect(s.state == .confirmed and s.probes[0] | s.probes[1] == 0);
    const id = try busy(d);
    try flow(d, id, 65535, 4);
    try testing.expect(s.stats.mtu_probes == 1 and s.max_datagram == 1452);
}

// Whichever of the first eight datagrams are lost. The timers fire, then everything leaves, then everything arrives: the
// order in which a probe is owed for longest.
test "mtu: after no handshake with losses a probe is owed for good" {
    for ([_]bool{ false, true }) |long| {
        var done: usize = 0;
        for (0..256) |pattern| {
            var b: Bench = try .init(.{ .world = undefined, .long_chain = long }, null);
            defer b.deinit();
            const d = b.d;
            var n: u5 = 0;
            for (0..40) |_| {
                for ([_]u1{ 0, 1 }) |from| {
                    _ = try d.send(from);
                    const q = &d.queue[from ^ 1];
                    var i: usize = 0;
                    while (i < q.items.len) {
                        const lost = n < 8 and pattern >> @intCast(n) & 1 != 0;
                        n +|= 1;
                        if (lost) d.gpa.free(q.orderedRemove(i).bytes) else i += 1;
                    }
                    d.now += 5 * ms;
                    try d.deliver(from ^ 1);
                }
                if (d.client().state == .confirmed and d.server().state == .confirmed) break;
                var next: ?u64 = null;
                for (&d.ends) |*e| if (e.c.nextTimeout()) |t| {
                    next = @min(t, next orelse t);
                };
                d.now = @max(d.now, next orelse break);
                for (&d.ends) |*e| if (e.c.nextTimeout()) |t| if (t <= d.now) e.c.handleTimeout(d.now);
            }
            if (d.client().state != .confirmed or d.server().state != .confirmed) continue;
            done += 1;
            for (&d.ends) |*e| try testing.expectEqual(@as(usize, 0), e.c.probes[0] | e.c.probes[1]);
        }
        try testing.expect(done > 200);
    }
}

test "mtu: no memory while a probe goes out" {
    var went_on: usize = 0;
    var k: usize = 0;
    while (true) : (k += 1) {
        if (k == 100) return error.StillNoMemory;
        var tight: std.testing.FailingAllocator = .init(testing.allocator, .{});
        var b: Bench = undefined;
        b.w = try .create(testing.allocator);
        defer b.w.destroy();
        b.d = try testing.allocator.create(Duo);
        defer testing.allocator.destroy(b.d);
        const d = b.d;
        try d.init(testing.allocator, .{ .client = .{ .world = b.w, .config = wide.config }, .allocators = .{ null, tight.allocator() } });
        defer d.deinit();
        try d.connect();
        const s = d.server();
        const id = try busy(d);
        try put(d, s.transmit(d.now, &d.out, 4).?);
        try testing.expect(mtu.due(s) != null);
        tight.fail_index = tight.alloc_index + k;
        try testing.expect(s.transmit(d.now, &d.out, 0) == null and s.stats.mtu_probes == 0);
        _ = try d.send(1);
        tight.fail_index = std.math.maxInt(usize);
        if (s.isOver()) try testing.expectEqual(@as(?quic.TransportError, .internal_error), d.fault(1)) else {
            went_on += 1;
            try flow(d, id, 65535, 4);
            try testing.expect(s.max_datagram == 1452);
        }
        if (!tight.has_induced_failure) {
            try testing.expect(s.stats.mtu_probes == 1);
            break;
        }
    }
    try testing.expect(went_on != 0);
}

test "mtu: every size a path may carry is found, to the step below it, with few probes" {
    for ([_]u16{ 1452, 8952 }) |ceiling| for ([_]usize{ 1200, 1231, 1232, 1391, 1392, 1419, 1420, 1443, 1444, 1451, 1452, 1471, 1472, 1500, 4095, 4096, 8951, 8952, 9000 }) |carries| {
        // Above the ceiling nothing larger than it is sent, so every path of 1452 octets or
        // more is the same case there: Debug runs two of them, 1452 and 9000.
        if (!@import("testkit").longForm("QUIC_FUZZ") and ceiling == 1452 and carries > 1452 and carries != 9000) continue;
        var x = wide;
        x.config.max_datagram = ceiling;
        x.chunk_size = 9000;
        var b: Bench = try .connected(x, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const id = try busy(d);
        try flow(d, id, carries, 60);
        var best: u16 = 1200;
        for ([_]u16{ 1232, 1392, 1420, 1444, 1452, 1472, 4096, 8952 }) |step| if (step <= carries and step <= ceiling) {
            best = step;
        };
        errdefer std.debug.print("ceiling {d}, path {d}: {d} instead of {d}, {any}\n", .{ ceiling, carries, s.max_datagram, best, s.stats });
        try testing.expectEqual(best, s.max_datagram);
        // The ceiling, then halving what is between: three tries each at the most.
        try testing.expect(s.stats.mtu_probes <= 3 * 4 and s.stats.mtu_black_holes == 0);
        // Then it is quiet for ten minutes, and looks whether there is room above.
        const before = s.stats.mtu_probes;
        try flow(d, id, carries, 60);
        try testing.expectEqual(before, s.stats.mtu_probes);
        d.now += 25 * second;
        s.mtu.rest_until -|= 600 * second;
        try flow(d, id, 65535, 20);
        try testing.expectEqual(ceiling, s.max_datagram);
    };
}

test "mtu: nobody searches who has no data, or whose address is not proved, or below the ceiling of 1200" {
    // A client that only listens.
    var b: Bench = try .connected(wide, null);
    defer b.deinit();
    const d = b.d;
    const id = try busy(d);
    try flow(d, id, 65535, 20);
    try testing.expect(d.client().stats.mtu_probes == 0 and d.server().stats.mtu_probes == 1);

    var idle: Bench = try .connected(wide, null);
    defer idle.deinit();
    const s = idle.d.server();
    try idle.d.wait(20 * second);
    for (0..20) |_| {
        s.ping_owed = true;
        try idle.d.settle();
    }
    try testing.expect(s.stats.mtu_probes == 0);

    var off: Bench = try .connected(unit.plain, null);
    defer off.deinit();
    const other = try busy(off.d);
    try flow(off.d, other, 65535, 20);
    try testing.expect(off.d.server().stats.mtu_probes == 0 and off.d.server().max_datagram == 1200);
}

test "mtu: no more than the peer takes" {
    var small = wide;
    small.chunk_size = 1300;
    var b: Bench = try .connected(small, wide);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    try testing.expectEqual(@as(u16, 1300), s.largest);
    const id = try busy(d);
    try flow(d, id, 65535, 10);
    try testing.expectEqual(@as(u16, 1300), s.max_datagram);
}

test "mtu: a datagram longer than we said we take: read, or left, never written past a buffer" {
    var small = wide;
    small.chunk_size = 1300;
    const long = try testing.allocator.alloc(u8, 65527);
    defer testing.allocator.free(long);
    {
        // Before there are keys a packet is kept if it fits into a chunk.
        var b: Bench = try .init(small, null);
        defer b.deinit();
        const s = b.d.server();
        for ([_]usize{ 1300, 1301, 2048, 65527 }, 0..) |len, dropped| {
            @memset(long, 0x55);
            long[0] = 0x41;
            @memcpy(long[1..][0..s.local_cid.len], s.local_cid.slice());
            b.d.hit(1, long[0..len]);
            try testing.expect(s.kept_count == 1 and s.stats.dropped_no_keys == dropped);
        }
        try testing.expect(s.kept[0].len == 1300 and std.mem.allEqual(u8, s.kept[0].chunk[1 + s.local_cid.len .. 1300], 0x55));
        try b.d.connect();
    }
    // Later it is read where it lies.
    var b: Bench = try .connected(small, null);
    defer b.deinit();
    const s = b.d.server();
    const id = try b.d.client().openStream(.bidi);
    const data: [1900]u8 = @splat('d');
    for ([_]usize{ 1290, 1900 }, 1..) |n, i| {
        const before = s.stats.packets_received;
        b.d.hit(1, try b.d.forge(0, &.{.{ .stream = .{ .id = id, .offset = if (i == 1) 0 else 1290, .data = data[0..n] } }}, .{}));
        try testing.expect(s.stats.packets_received == before + 1 and s.state == .confirmed);
    }
    var got: usize = 0;
    while (true) {
        const x = try s.peek(id);
        if (x.bytes.len == 0) break;
        try testing.expect(std.mem.allEqual(u8, x.bytes, 'd'));
        got += x.bytes.len;
        s.consume(id, x.bytes.len);
    }
    try testing.expectEqual(@as(usize, 1290 + 1900), got);
    // And one of the longest kind that nobody sealed.
    @memset(long, 0x55);
    long[0] = 0x41;
    @memcpy(long[1..][0..s.local_cid.len], s.local_cid.slice());
    b.d.hit(1, long);
    try testing.expect(s.stats.dropped_refused == 1 and s.state == .confirmed);
}

test "mtu: output shorter than the size in use gives datagrams that fit" {
    var b: Bench = try .connected(wide, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try busy(d);
    try flow(d, id, 65535, 10);
    try testing.expectEqual(@as(u16, 1452), s.max_datagram);
    for ([_]usize{ 1200, 1201, 1451, 1452, 2399, 2500, 2904 }) |room| for ([_]u16{ 1, 8 }) |most| {
        try flow(d, id, 65535, 1);
        try more(d, id);
        // What is behind it stays as it was.
        @memset(&d.out, 0xee);
        const t = s.transmit(d.now, d.out[0..room], most).?;
        try testing.expect(t.len <= room and t.segment_size == @min(room, 1452));
        try testing.expect(std.mem.allEqual(u8, d.out[room..][0..5000], 0xee));
        // They arrive, and say the right thing.
        var at: usize = 0;
        const got = d.client().stats.packets_received;
        while (at < t.len) : (at += t.segment_size) d.hit(0, d.out[at..@min(at + t.segment_size, t.len)]);
        try testing.expectEqual(got + (std.math.divCeil(usize, t.len, t.segment_size) catch unreachable), d.client().stats.packets_received);
        // The rest of the window.
        _ = try d.send(1);
        try d.deliver(0);
    };
    // Less than every path carries is no room at all.
    try flow(d, id, 65535, 1);
    try more(d, id);
    try testing.expect(s.transmit(d.now, d.out[0..1199], 8) == null);
    try testing.expect(s.transmit(d.now, d.out[0..1200], 8) != null);
    // Nor is there a probe that does not fit.
    var short: Bench = try .connected(wide, null);
    defer short.deinit();
    _ = try busy(short.d);
    while (short.d.server().transmit(short.d.now, short.d.out[0..1451], 1)) |t| try testing.expectEqual(@as(usize, 1200), t.len);
    try testing.expectEqual(@as(u64, 0), short.d.server().stats.mtu_probes);
}

/// The client's address with another port, or another host.
fn elsewhere(host: bool) Address {
    var a = netmod.client_local[0];
    if (host) a.ip4.bytes[3] = 150 else a.setPort(a.getPort() + 1);
    return a;
}

test "mtu: the answer to a probe counts only for the path it went over" {
    for ([_]bool{ false, true }) |host| for ([_]bool{ false, true }) |back| {
        var b: Bench = try .connected(wide, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        _ = try busy(d);
        _ = try d.send(1);
        try testing.expect(s.stats.mtu_probes == 1 and s.mtu.asked == 1452);
        d.now += 10 * ms;
        try d.deliver(0);
        // The ACK for it leaves from somewhere else.
        d.outside = elsewhere(host);
        _ = try d.send(0);
        if (back) {
            // Another copy of the client's packets came first, and the client is where it was.
            d.arrive(elsewhere(true), try d.forge(0, &.{.ping}, .{}));
            for (d.queue[1].items) |*x| x.outside = netmod.client_local[0];
        }
        try d.deliver(1);
        try testing.expect(s.stats.paths_followed == 1);
        // Only the port is new, and the ACK is read before the packet around it moves the path: that is the
        // same as an ACK a moment before.
        const size: u16 = if (host or back) 1200 else 1452;
        try testing.expect(s.max_datagram == size and s.recovery.current.max_datagram == size);
        try testing.expect(s.mtu.asked == 0);
    };
}

test "mtu: another host begins with 1200, another port keeps the size, and a return finds it again" {
    for ([_]bool{ false, true }) |host| {
        var b: Bench = try .connected(wide, null);
        defer b.deinit();
        const d = b.d;
        const s = d.server();
        const id = try busy(d);
        try flow(d, id, 65535, 10);
        try testing.expectEqual(@as(u16, 1452), s.max_datagram);
        d.arrive(elsewhere(host), try d.forge(0, &.{.ping}, .{ .pad_to = 1200 }));
        try testing.expectEqual(@as(u16, if (host) 1200 else 1452), s.max_datagram);
        try testing.expectEqual(s.max_datagram, s.recovery.current.max_datagram);
        // Nobody answers there: no probe goes to an address without a proof.
        const probes = s.stats.mtu_probes;
        try more(d, id);
        _ = try d.send(1);
        d.lose(0);
        try testing.expectEqual(probes, s.stats.mtu_probes);
        d.arrive(netmod.client_local[0], try d.forge(0, &.{.ping}, .{ .pad_to = 1200 }));
        try testing.expectEqual(@as(u16, 1452), s.max_datagram);
        // And a real move: the search begins anew.
        d.outside = elsewhere(host);
        d.client().ping_owed = true;
        try d.settle();
        try flow(d, id, 65535, 10);
        try testing.expect(s.stats.paths_validated == 1 and s.max_datagram == 1452);
        try testing.expectEqual(probes + @intFromBool(host), s.stats.mtu_probes);
    }
}

test "mtu: what is lost on the way to the address before says nothing about the size" {
    var b: Bench = try .connected(wide, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try busy(d);
    try flow(d, id, 65535, 10);
    try testing.expectEqual(@as(u16, 1452), s.max_datagram);
    // A NAT forgets the client while many large datagrams are under way.
    try more(d, id);
    const lost = s.stats.packets_lost;
    _ = try d.send(1);
    try testing.expect(narrow(d, 1200) >= 8);
    d.lose(0);
    d.outside = elsewhere(false);
    d.client().ping_owed = true;
    // The first datagram to the new address is a small one: three times a PING is not much.
    try d.settle();
    try testing.expect(s.stats.paths_validated == 1 and s.stats.packets_lost >= lost + 8);
    try testing.expect(s.stats.mtu_black_holes == 0 and s.max_datagram == 1452);
}

test "mtu: a path that carries less than before is noticed by what is lost, and by silence" {
    var b: Bench = try .connected(wide, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try busy(d);
    try flow(d, id, 65535, 10);
    try testing.expectEqual(@as(u16, 1452), s.max_datagram);
    // Congestion loses many in a row, and what comes after them arrives: that is no narrow path.
    for (0..5) |_| {
        try more(d, id);
        _ = try d.send(1);
        const q = &d.queue[0];
        while (q.items.len > 4) d.gpa.free(q.orderedRemove(0).bytes);
        d.now += 10 * ms;
        try d.deliver(0);
        _ = try d.send(0);
        d.now += 10 * ms;
        try d.deliver(1);
        try flow(d, id, 65535, 5);
    }
    try testing.expect(s.stats.packets_lost > 20 and s.stats.mtu_black_holes == 0 and s.max_datagram == 1452);
    // Now everything over 1300 vanishes. The second timeout in a row says so.
    const start = d.now;
    var timeouts: usize = 0;
    while (s.max_datagram != 1200) {
        try more(d, id);
        _ = try d.send(1);
        _ = narrow(d, 1300);
        try d.deliver(0);
        _ = try d.send(0);
        try d.deliver(1);
        d.now = @max(d.now, s.nextTimeout().?);
        s.handleTimeout(d.now);
        timeouts += 1;
        try testing.expect(timeouts < 40);
    }
    try testing.expect(d.now - start < 2 * second and s.stats.mtu_black_holes == 1);
    // No search for a minute; then what fits is found.
    const probes = s.stats.mtu_probes;
    try flow(d, id, 1300, 40);
    try testing.expect(s.stats.mtu_probes == probes and s.max_datagram == 1200);
    s.mtu.rest_until -|= 60 * second;
    try flow(d, id, 1300, 40);
    try testing.expect(s.max_datagram == 1232 and s.stats.mtu_black_holes == 1);
}

test "mtu: large datagrams that are lost while small ones arrive: six, and not five" {
    for ([_]usize{ 5, 6 }) |n| {
        var b: Bench = try .connected(wide, null);
        defer b.deinit();
        const s = b.d.server();
        mtu.use(s, 1452);
        // All but the last were under way when the first of them was given up; the last was sent after that.
        mtu.onLost(s, .{ .pn = 100, .size = 1452, .ack_eliciting = true, .zero_rtt = false });
        s.mtu.known = 150;
        for (1..n - 1) |i| mtu.onLost(s, .{ .pn = @intCast(100 + 2 * i), .size = 1452, .ack_eliciting = true, .zero_rtt = false });
        mtu.onLost(s, .{ .pn = 150, .size = 1452, .ack_eliciting = true, .zero_rtt = false });
        // Neither small ones nor what was sent before the last that arrived counts.
        mtu.onLost(s, .{ .pn = 200, .size = 1200, .ack_eliciting = true, .zero_rtt = false });
        mtu.settle(s, 1);
        try testing.expectEqual(@as(u16, if (n == 6) 1200 else 1452), s.max_datagram);
        if (n == 6) continue;
        mtu.onAcked(s, .{ .pn = 300, .size = 1201, .ack_eliciting = true, .zero_rtt = false });
        for (0..5) |i| mtu.onLost(s, .{ .pn = @intCast(301 + i), .size = 1201, .ack_eliciting = true, .zero_rtt = false });
        for (0..5) |i| mtu.onLost(s, .{ .pn = @intCast(296 + i), .size = 1201, .ack_eliciting = true, .zero_rtt = false });
        mtu.settle(s, 0);
        try testing.expectEqual(@as(u16, 1452), s.max_datagram);
        mtu.settle(s, 2);
        try testing.expectEqual(@as(u16, 1200), s.max_datagram);
    }
}

test "mtu: a batch of large datagrams that a full queue drops, told by a short one behind it, is no narrow path" {
    {
        // However many of one batch: they were all under way when the first was given up.
        var b: Bench = try .connected(wide, null);
        defer b.deinit();
        const s = b.d.server();
        mtu.use(s, 1452);
        mtu.onLost(s, .{ .pn = 100, .size = 1452, .ack_eliciting = true, .zero_rtt = false });
        try testing.expectEqual(s.recovery.numbers()[2], s.mtu.known);
        s.mtu.known = 150;
        for (101..150) |pn| mtu.onLost(s, .{ .pn = @intCast(pn), .size = 1452, .ack_eliciting = true, .zero_rtt = false });
        mtu.settle(s, 0);
        try testing.expectEqual(@as(u16, 1452), s.max_datagram);
        // A large one that arrives begins the count again, and the number from which one was sent knowing.
        mtu.onAcked(s, .{ .pn = 160, .size = 1452, .ack_eliciting = true, .zero_rtt = false });
        mtu.onLost(s, .{ .pn = 170, .size = 1452, .ack_eliciting = true, .zero_rtt = false });
        try testing.expectEqual(s.recovery.numbers()[2], s.mtu.known);
        mtu.settle(s, 0);
        try testing.expect(s.mtu.missing == 1 and s.max_datagram == 1452);
    }
    // And through the connection: the server sends a window of full datagrams and a short one, the full ones are
    // dropped, the short one arrives and is acknowledged.
    var b: Bench = try .connected(wide, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try busy(d);
    try flow(d, id, 65535, 10);
    try testing.expectEqual(@as(u16, 1452), s.max_datagram);
    const lost = s.stats.packets_lost;
    try more(d, id);
    const q = &d.queue[0];
    for (0..4) |_| {
        _ = try d.send(1);
        d.now += 2 * ms;
    }
    errdefer {
        std.debug.print("on their way:", .{});
        for (q.items) |x| std.debug.print(" {d}", .{x.bytes.len});
        std.debug.print("\n", .{});
    }
    try testing.expect(q.items.len >= 10 and q.items[q.items.len - 1].bytes.len <= 1200);
    try testing.expect(narrow(d, 1200) >= 9);
    d.now += 10 * ms;
    try d.deliver(0);
    _ = try d.send(0);
    d.now += 10 * ms;
    try d.deliver(1);
    try testing.expect(s.stats.packets_lost >= lost + 6 and s.mtu.missing >= 6);
    try testing.expect(s.stats.mtu_black_holes == 0 and s.max_datagram == 1452);
    // What comes after them arrives, and the count is over.
    try flow(d, id, 65535, 5);
    try testing.expect(s.mtu.missing == 0 and s.stats.mtu_black_holes == 0 and s.max_datagram == 1452);
}

test "mtu: a path that carries less is told by the large ones sent after the first were known lost, without a timeout" {
    var b: Bench = try .connected(wide, null);
    defer b.deinit();
    const d = b.d;
    const s = d.server();
    const id = try busy(d);
    try flow(d, id, 65535, 10);
    try testing.expectEqual(@as(u16, 1452), s.max_datagram);
    // From here on nothing over 1300 arrives, and the short ones behind do. There are never two probe timeouts in a
    // row: the acknowledgements of the short ones are what tells.
    var rounds: usize = 0;
    while (s.max_datagram != 1200) : (rounds += 1) {
        try testing.expect(rounds < 20);
        try flow(d, id, 1300, 1);
        try testing.expect(s.recovery.probe_count < 2);
    }
    // Not in the round in which the first were given up: those were under way.
    try testing.expect(rounds >= 2 and s.stats.mtu_black_holes == 1);
}

// ── over simulated links ────────────────────────────────────────────────────

/// One transfer down and a little up, over links that carry `carries` and later `after`.
fn over(w: *World, seed: u64, carries: usize, after: ?usize, rebind: ?netmod.Rebind, loss: u16, out_len: usize) !u64 {
    var link: netmod.Link = .{ .rate = 2_500_000, .loss_pm = loss, .mtu = carries };
    if (after) |x| link.narrow = .{ .at_us = 200_000, .mtu = x };
    const rebinds: []const netmod.Rebind = if (rebind) |*r| r[0..1] else &.{};
    const p: netmod.Profile = .{ .name = "mtu", .up = link, .down = link, .rebinds = rebinds };
    var c = wide;
    c.world = w;
    c.config.keep_alive_ms = 500;
    var s = c;
    s.long_chain = seed % 2 == 0;
    w.now_ms += 1000;
    var res = Rig.expectClean(testing.allocator, .{ .seed = seed, .profile = &p, .workload = .{ .up = 40_000, .down = 4_000_000 }, .out_len = out_len, .client_ctx = &c, .server_ctx = &s }) catch |e| {
        std.debug.print("path {d}, later {?d}, {any}, loss {d}, output {d}, seed {d}\n", .{ carries, after, rebind, loss, out_len, seed });
        return e;
    };
    defer res.deinit(testing.allocator);
    try testing.expect(res.complete[0] and res.complete[1]);
    return res.closed_at[0];
}

test "mtu: transfers over paths of every width, also with loss and with little room for output" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var seed: u64 = 1;
    for ([_]usize{ 1200, 1300, 1420, 1500 }, [_]u16{ 1200, 1232, 1420, 1452 }) |carries, best| {
        _ = try over(w, seed, carries, null, null, 0, 65536);
        try testing.expectEqual(best, w.sizes[1].size);
        try testing.expect(w.sizes[1].black_holes == 0);
        _ = try over(w, seed, carries, null, null, 30, 65536);
        _ = try over(w, seed, carries, null, null, 0, 1200);
        try testing.expect(w.sizes[1].size == 1200 and w.sizes[1].probes == 0);
        seed += 1;
    }
}

test "mtu: a path that shrinks in the middle, alone or with a new port or host" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    var seed: u64 = 1;
    for ([_]?netmod.Rebind{ null, .{ .at_us = 200_000, .kind = .port }, .{ .at_us = 200_000, .kind = .address } }) |rebind| {
        const base = try over(w, seed, 1500, null, rebind, 0, 65536);
        // The floor and one below the ceiling.
        for ([_]usize{ 1200, 1451 }) |after| for ([_]u16{ 0, 20 }) |loss| {
            const time = try over(w, seed, 1500, after, rebind, loss, 65536);
            // A new host begins with 1200 anyway.
            const moved = rebind != null and rebind.?.kind == .address;
            if (loss == 0) {
                try testing.expectEqual(@intFromBool(!moved), w.sizes[1].black_holes);
                // Two timeouts, and what they cost.
                try testing.expect(time < base + 1_500_000);
            }
            try testing.expect(w.sizes[1].size <= after);
            seed += 1;
        };
    }
}
