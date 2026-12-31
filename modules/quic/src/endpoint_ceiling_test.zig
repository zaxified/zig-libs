// SPDX-License-Identifier: MIT

//! The ceiling on what all connections of an endpoint hold together (`endpoint.Ceiling`): what keeps to the allowance, how it can not
//! be turned against honest clients, and crowds of clients that ask for much and take little.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const connection = @import("connection.zig");
const packet = @import("packet.zig");
const endpoint = @import("endpoint.zig");
const town = @import("sim/town.zig");
const api = @import("sim/api.zig");
const Rig = @import("endpoint_rules_test.zig").Rig;
const Ceiling = endpoint.Ceiling;
const ms = town.ms;
const second = 1000 * ms;
const mib = 1 << 20;

const base: endpoint.Config = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000 };
const many: endpoint.Config = .{ .connection = undefined, .server = false, .max_connections = 3000, .unix_at_zero = 1_797_984_000 };

fn under(ceiling: Ceiling) endpoint.Config {
    var c = base;
    c.ceiling = ceiling;
    return c;
}

/// For crowds.
fn wide(octets: u64) endpoint.Config {
    var c = under(.{ .octets = octets, .close_code = 7 });
    c.max_connections = 3000;
    c.answers_per_second = 1000;
    return c;
}

/// What a connection has more than with AES of the CPU: std's portable AES keeps some 3 KiB for each key. The ceilings below are for
/// so many connections of the small kind, and get this for each beside.
const extra = @max(@sizeOf(quic.Connection), 8 << 10) - (8 << 10);

/// Not the testing allocator, which notes where each of a million chunks came from.
const quick = [2]?std.mem.Allocator{ std.heap.smp_allocator, std.heap.smp_allocator }; // global-alloc-ok: test only, crowds of 3000 clients

/// Its credit for a whole answer is a drop, so what the server wrote stays with the server.
const stingy: connection.Config = .{ .streams = .{ .max_data = 2000, .max_data_window = 2000 }, .keep_alive_ms = 5000 };
const lazy: connection.Config = .{ .keep_alive_ms = 5000 };

fn slow(streams: u8, octets: u32) town.Job {
    return .{ .streams = streams, .octets = octets, .rate = 240, .config = &stingy, .stay = true };
}

/// How many of `who` were closed by the server.
fn closed(r: *Rig, who: []const u32) usize {
    var n: usize = 0;
    for (who) |x| n += @intFromBool(r.t.ends.items[x] == .peer);
    return n;
}

fn whole(r: *Rig, who: []const u32) usize {
    var n: usize = 0;
    for (who) |x| n += @intFromBool(r.t.ends.items[x] == .done);
    return n;
}

fn say(comptime fmt: []const u8, args: anytype) void {
    if (testkit.getEnv("QUIC_SIM_STATS") != null) std.debug.print(fmt ++ "\n", args);
}

/// The endpoint weighs what it has; whose turn it is keeps it.
fn look(e: *endpoint.Endpoint, now: u64) void {
    if (e.next(now)) |h| e.wake(h);
}

/// `n` clients that are connected and ask for nothing.
fn connected(r: *Rig, n: usize) !void {
    for (0..n) |_| _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
}

/// The endpoint is `excess` above `top`: the owners of its first connections hold `parts`, the one behind them has written the
/// rest, and `nobodys` is held by handlers whose connections have gone.
fn fill(e: *endpoint.Endpoint, shared: *Ceiling.Shared, top: usize, parts: []const quic.Connection.Beside, nobodys: usize, excess: usize) void {
    var said: usize = 0;
    for (e.slots[0..parts.len], parts) |*s, x| {
        s.c.?.beside = x;
        said += x.octets;
    }
    const rest = top + excess - said - @as(usize, @intCast(e.inUse()));
    e.slots[parts.len].c.?.beside = .{ .octets = rest, .unsent = rest };
    shared.octets.store(said + rest + nobodys, .monotonic);
}

/// Looks for 10 ms, which is when what stays above the ceiling is closed for. How many were.
fn stays(e: *endpoint.Endpoint, now: u64) u64 {
    for (0..11) |i| look(e, now + i * ms);
    return e.stats().memory_closed;
}

fn unread(octets: usize) quic.Connection.Beside {
    return .{ .octets = octets, .unread = octets };
}

/// The server's connection of client `n`.
fn at(r: *Rig, n: u32) ?*quic.Connection {
    const w = r.t.server();
    for (w.apps, w.e.slots) |*a, *s| if (a.used and a.number == n) return s.c;
    return null;
}

test "ceiling: a value that has no room for one handshake is no configuration" {
    var c = under(.{ .octets = Ceiling.least });
    c.connection = &.{};
    try c.check();
    c.ceiling.?.octets -= 1;
    try testing.expectError(error.InvalidConfig, c.check());
}

test "ceiling: the least there may be has room for one connection, its handshake and its request" {
    var r: Rig = try .init(.{ .server = under(.{ .octets = Ceiling.least }) });
    defer r.deinit();
    const n = try r.t.connect(0, .{ .octets = 20_000 });
    try r.t.run(5 * second);
    say("under the least, {d}: at most {d}", .{ Ceiling.least, r.t.server().peak });
    try testing.expectEqual(town.End.done, r.t.ends.items[n]);
    try testing.expectEqual(@as(u64, 0), r.server().stats().memory_closed);
}

test "ceiling: the allowance is an eighth of what is neither held nor laid aside, and what runs beside counts" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib, .shared = &shared }) });
    defer r.deinit();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.server();
    const own = e.inUse();
    // It holds nothing but itself, so all of its part is laid aside.
    try testing.expectEqual(@as(u64, Ceiling.aside), e.aside);
    const free = 8 * mib - own - Ceiling.aside;
    for ([_]struct { usize, u64, bool }{
        .{ 0, free / 8, false },
        .{ free - 8 * (64 << 10) - 8, (64 << 10) + 1, false },
        .{ free - 8 * (64 << 10), 64 << 10, true },
        .{ free - 7, 0, true },
        .{ 8 * mib - own, 0, true },
        .{ 0, free / 8, false },
    }) |x| {
        shared.octets.store(x[0], .monotonic);
        try testing.expect(e.next(r.t.now) == null);
        try testing.expectEqual(x[1], shared.allowance.load(.monotonic));
        try testing.expectEqual(x[1], e.pool.allowance);
        try testing.expectEqual(x[2], e.crowded);
        try testing.expectEqual(own + x[0], e.stats().memory_held);
        try town.audit(e);
    }
    // What somebody will hold in a moment lowers the allowance, and is no octet in use.
    shared.soon.store(8 * mib, .monotonic);
    look(e, r.t.now);
    try testing.expectEqual(@as(u64, 0), shared.allowance.load(.monotonic));
    try testing.expect(!shared.over.load(.monotonic));
    try testing.expectEqual(own, e.stats().memory_held);
    shared.soon.store(0, .monotonic);
    // The whole is not above it: nobody was closed.
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    // What its owner holds for it, and what waits there, is of what was laid aside.
    e.slots[0].c.?.beside = .{ .octets = 9000, .unread = 1000, .unsent = 2000, .waiting = 5000 };
    e.rearm(.{ .index = 0, .generation = e.slots[0].generation }, null);
    try testing.expectEqual(@as(u64, Ceiling.aside - 8000), e.aside);
    // But what waits leaves half of it for what comes meanwhile, however much it is.
    e.slots[0].c.?.beside = .{ .octets = 40_000, .unread = 1000, .waiting = 39_000 };
    e.rearm(.{ .index = 0, .generation = e.slots[0].generation }, null);
    try testing.expectEqual(@as(u64, Ceiling.aside / 2 - 1000), e.aside);
    // So it is when the socket takes no more of it, and its streams know what runs beside them when it has a turn.
    const h: endpoint.Handle = .{ .index = 0, .generation = e.slots[0].generation };
    e.slots[0].c.?.beside = .{ .octets = 3000, .unsent = 3000 };
    e.hold(h);
    try testing.expectEqual(@as(u64, Ceiling.aside - 3000), e.aside);
    e.writable();
    e.wake(h);
    try testing.expectEqual(@as(?endpoint.Handle, h), e.next(r.t.now));
    try testing.expectEqual(@as(usize, @sizeOf(quic.Connection) + 3000), e.slots[0].c.?.streams.others);
    e.slots[0].c.?.beside = .{};
    e.rearm(h, null);
    // Short of memory is less than half free, not half.
    const half = 8 * mib - e.inUse() - Ceiling.aside - 4 * mib;
    for ([_]usize{ 0, 1 }) |more| {
        shared.octets.store(half + more, .monotonic);
        look(e, r.t.now);
        try testing.expectEqual(more == 1, e.pool.pressed);
    }
    shared.octets.store(0, .monotonic);
    // A new connection has its part laid aside from the start.
    const id = r.hit(e, api.address(77, 1), try r.initial(.{})).?.incoming;
    _ = try e.accept(r.t.now, id, .{ .tls = &r.t.tls });
    try testing.expectEqual(@as(u64, 2 * Ceiling.aside), e.aside);
}

test "ceiling: a small one refuses from a 64th on, and asks for a Retry when handshakes hold an eighth" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = mib, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    shared.octets.store(mib - mib / 8 - 8, .monotonic);
    look(e, r.t.now);
    try testing.expect(!e.crowded);
    shared.octets.store(mib - mib / 8, .monotonic);
    look(e, r.t.now);
    try testing.expect(e.crowded);
    shared.octets.store(0, .monotonic);
    // Handshakes that go no further, from the address of one who does not answer: his datagrams are taken as they come.
    var n: usize = 0;
    while (e.stats().retries == 0) : (n += 1) {
        try testing.expect(n < 20);
        const first = try r.initial(.{});
        if (r.hit(e, api.address(77, @intCast(1000 + n)), first)) |o| if (o == .incoming) {
            _ = try e.accept(r.t.now, o.incoming, .{ .tls = &r.t.tls });
        };
    }
    try testing.expect(e.stats().half_open.octets >= mib / 8 and e.stats().half_open.octets < mib / 8 + 100_000);
}

test "ceiling: a new client is told that it is refused, within the rate, and is taken when there is room again" {
    var shared: Ceiling.Shared = .{};
    var cfg = under(.{ .octets = 8 * mib, .shared = &shared });
    cfg.answers_per_second = 10;
    var r: Rig = try .init(.{ .server = cfg });
    defer r.deinit();
    const early = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    const e = r.server();
    shared.octets.store(8 * mib - e.inUse(), .monotonic);
    const held = e.inUse();
    for (0..3) |_| _ = try r.t.connect(0, .{});
    try r.t.run(second / 2);
    // One at once, a tenth of a second's worth, and more as time goes by; nothing is made for them.
    try testing.expect(r.t.count(.refused) >= 1);
    try testing.expectEqual(held, e.inUse());
    try testing.expect(e.stats().memory_refused >= 3);
    try testing.expectEqual(@as(u64, 1), e.stats().accepted);
    try testing.expectEqual(e.stats().memory_refused, e.stats().refusals + e.stats().unsaid);
    shared.octets.store(0, .monotonic);
    const late = try r.t.connect(0, .{});
    try r.t.run(5 * second);
    try testing.expectEqual(town.End.done, r.t.ends.items[late]);
    try testing.expectEqual(town.End.done, r.t.ends.items[early]);
    try town.audit(e);
}

test "ceiling: a new client is told windows for no more than the allowance, and its 0-RTT is not taken by larger ones it remembers" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib, .shared = &shared }), .server_connection = .{ .streams = .{ .max_data = 700_000, .stream_data_bidi_remote = 70_000 } }, .early = true });
    defer r.deinit();
    _ = try r.t.connect(0, .{});
    try r.t.run(2 * second);
    const before = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    try testing.expectEqual(@as(u64, 700_000), at(&r, before).?.streams.config.max_data);
    try testing.expect(r.clientOf(before).early == .accepted);
    shared.octets.store(5 * mib, .monotonic);
    const n = try r.t.connect(0, .{ .stay = true, .octets = 200_000 });
    try r.t.run(5 * second);
    const c = at(&r, n).?;
    try testing.expect(c.streams.config.max_data < 400_000 and c.streams.config.max_data > 350_000);
    try testing.expect(c.streams.config.stream_data_bidi_remote == c.streams.config.max_data * 70_000 / 700_000);
    try testing.expectEqual(town.End.done, r.t.ends.items[n]);
    try testing.expect(r.clientOf(n).early != .accepted);
}

test "ceiling: with little left a writer gets no more than its allowance, and every transfer comes to its end" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 128 * mib, .shared = &shared }), .loss = 20, .seed = 7 });
    defer r.deinit();
    const e = r.server();
    const crowd = try r.t.connect(0, slow(20, mib));
    try r.t.run(second);
    // As much as a connection may: the cap of all its streams.
    try testing.expect(at(&r, crowd).?.streams.held >= 4 * mib);
    shared.octets.store(118 * mib, .monotonic);
    const second_one = try r.t.connect(0, slow(20, mib));
    try r.t.run(second);
    const allowance = e.pool.allowance;
    const held = at(&r, second_one).?.holds();
    say("writer: allowance {d}, held {d}", .{ allowance, held });
    // No credit, so next to nothing is ready for it.
    try testing.expect(held <= quic.streams.ahead + 2048 + 3 * 4096 + @sizeOf(quic.Connection));
    var honest: [6]u32 = undefined;
    for (&honest) |*n| n.* = try r.t.connect(0, .{ .streams = 6, .octets = 400_000, .rounds = 2 });
    // It comes and goes meanwhile: nobody who waits is forgotten in between.
    for (0..400) |i| {
        shared.octets.store(([_]usize{ 0, 118 * mib, 123 * mib })[i % 3], .monotonic);
        try r.t.run(37 * ms);
        try town.audit(e);
    }
    // In the end with nothing at all beyond what is laid aside.
    shared.octets.store(127 * mib, .monotonic);
    try r.t.run(60 * second);
    try testing.expectEqual(@as(u64, 0), e.pool.allowance);
    try testing.expectEqual(honest.len, whole(&r, &honest));
    for ([_]u32{ crowd, second_one }) |n| try testing.expectEqual(town.End.running, r.t.ends.items[n]);
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
}

test "ceiling: from half of it on a client that gives no credit holds little, and whoever waits has a turn when less is used" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 64 * mib, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    shared.octets.store(33 * mib, .monotonic);
    look(e, r.t.now);
    try testing.expect(shared.pressed.load(.monotonic));
    var n: [2]u32 = undefined;
    for (&n) |*x| x.* = try r.t.connect(0, .{ .streams = 20, .octets = mib, .stops_after = 0, .config = &stingy, .stay = true });
    try r.t.run(second);
    // What is ahead with the rest of a chunk, and the few that may pass it.
    for (n) |x| try testing.expect(at(&r, x).?.streams.held <= quic.streams.ahead + 2048 + 3 * 4096);
    // Not yet: it goes off lower than on.
    shared.octets.store(31 * mib, .monotonic);
    look(e, r.t.now);
    try testing.expect(shared.pressed.load(.monotonic));
    // Nothing comes from the clients meanwhile.
    shared.octets.store(20 * mib, .monotonic);
    try r.t.settle();
    try testing.expect(!shared.pressed.load(.monotonic));
    for (n) |x| try testing.expect(at(&r, x).?.streams.held > mib);
    try town.audit(e);
}

/// Which clients send what nobody reads: on one stream, as much as they have credit for.
fn flood(r: *Rig, n: u32, octets: usize) !void {
    const c = r.clientOf(n);
    const id = try c.openStream(.uni);
    const zeros: [16384]u8 = @splat(0);
    var left = octets;
    while (left != 0) {
        const k = try c.write(id, zeros[0..@min(left, zeros.len)]);
        if (k == 0) break;
        left -= k;
    }
    rouse(r, n);
}

/// A turn for client `n`.
fn rouse(r: *Rig, n: u32) void {
    for (r.t.hosts[1..]) |*h| for (h.workers[0].apps) |*a| if (a.used and a.number == n) h.workers[0].e.wake(a.handle);
}

test "ceiling: a crowd that sends what nobody reads is closed for it, not the downloads beside it, nor who is read" {
    const size = (if (try long() != null) @as(usize, 64) else 16) * mib;
    const top = size + (size / mib * 1000 / 64 + 60) * extra; // and for those that shake hands
    var r: Rig = try .init(.{ .server = wide(top), .client = many, .clients = 2, .allocators = quick, .client_connection = .{ .streams = .{ .send_stream_cap = 1 << 20 } } });
    defer r.deinit();
    const e = r.server();
    var downloads: [10]u32 = undefined;
    for (&downloads) |*n| n.* = try r.t.connect(1, .{ .streams = 1, .octets = 600_000, .rate = 100_000, .stay = true });
    const upload = try r.t.connect(1, .{ .stay = true, .config = &lazy });
    var all: [1000]u32 = undefined;
    const crowd = all[0 .. size / mib * 1000 / 64];
    for (crowd, 0..) |*n, i| {
        n.* = try r.t.connect(0, .{ .stay = true, .octets = 1, .config = &lazy });
        if (i % 50 == 49) try r.t.run(20 * ms);
    }
    try r.t.run(500 * ms);
    try testing.expectEqual(@as(u64, 0), e.stats().memory_refused);
    var late: [10]u32 = undefined;
    for (&late) |*n| n.* = try r.t.connect(1, .{ .streams = 1, .octets = 3 * mib });
    const c = r.clientOf(upload);
    const id = try c.openStream(.uni);
    var sent: usize = 0;
    var read: usize = 0;
    var most: usize = 0;
    // Milliseconds at a stretch.
    var above: usize = 0;
    var above_most: usize = 0;
    try r.t.run(30 * ms);
    for (crowd) |n| try flood(&r, n, 100_000);
    const zeros: [32768]u8 = @splat(0);
    for (0..1500) |_| {
        if ((r.t.ends.items[upload] == .running or r.t.ends.items[upload] == .done) and sent < 5 * mib) {
            sent += c.write(id, zeros[0..@min(zeros.len, 5 * mib - sent)]) catch 0;
            rouse(&r, upload);
        }
        try r.t.run(2 * ms);
        // Without what those closed give back.
        above = if (e.inUse() - e.going > top) above + 2 else 0;
        above_most = @max(above_most, above);
        // Its handler reads as it comes.
        if (at(&r, upload)) |x| if (!x.isOver()) {
            while (try x.acceptStream(.uni)) |_| {}
            most = @max(most, x.streams.unread());
            const got = x.peek(id) catch continue;
            read += got.bytes.len;
            x.consume(id, got.bytes.len);
            for (e.slots, 0..) |*s, i| if (s.c == x) e.wake(.{ .index = @intCast(i), .generation = s.generation });
        };
    }
    try r.t.run(5 * second);
    say("{d} that send 100,000 octets nobody reads: {d} closed, at most {d} held of {d}; downloads closed {d}, whole {d} of 10, upload read {d} of {d}, at most {d} unread, ended: {t}; above it for {d} ms", .{ crowd.len, closed(&r, crowd), r.t.server().peak, top, closed(&r, &downloads), whole(&r, &late), read, sent, most, r.t.ends.items[upload], above_most });
    try testing.expect(closed(&r, crowd) > @as(usize, if (try long() != null) 100 else 50));
    try testing.expectEqual(@as(usize, 0), closed(&r, &downloads));
    try testing.expectEqual(late.len, whole(&r, &late));
    // Soon it is down to the whole, or so near to it that nobody is closed for it.
    try testing.expect(above_most <= 20);
    try testing.expect(e.inUse() <= top + top / Ceiling.closes_from);
    try town.audit(e);
}

test "ceiling: closing goes by unread octets, down to the whole, not for what others hold, and not twice for what is on its way back" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    for (0..5) |_| _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    // What handlers hold whose clients have gone: above the whole, and nobody goes for it, again and again.
    shared.octets.store(9 * mib, .monotonic);
    for (0..100) |i| look(e, r.t.now + i * ms);
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    try testing.expect(e.crowded);
    shared.octets.store(0, .monotonic);
    look(e, r.t.now + 200 * ms);
    // What was written closes nobody either; too little that is unread neither.
    const parts = [5]quic.Connection.Beside{
        .{ .octets = 5 * mib, .unsent = 5 * mib },
        .{ .octets = 100_000, .unread = 100_000 },
        .{ .octets = 3 * mib, .unread = 3 * mib - 10 },
        .{ .octets = 2 * mib, .unread = 2 * mib },
        .{ .octets = 4095, .unread = 4095 },
    };
    var sum: usize = 0;
    for (e.slots[0..5], parts) |*s, x| {
        s.c.?.beside = x;
        sum += x.octets;
    }
    // Two MiB, the 100,000 and what the connections are above it: the most unread is enough.
    shared.octets.store(sum, .monotonic);
    // Not at once: it may go down by itself. If nothing happens, `next` is called for it.
    look(e, r.t.now + second);
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    while (e.next(r.t.now + second)) |_| {}
    for (1..10) |i| {
        try testing.expectEqual(@as(?u64, r.t.now + second + i * ms), e.nextTimeout());
        while (e.next(r.t.now + second + i * ms)) |_| {}
        try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    }
    look(e, r.t.now + second + 10 * ms);
    try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
    try testing.expect(e.slots[2].c.?.isOver());
    // Its owner has not come to give it back yet: that is known, and nobody else goes for it.
    look(e, r.t.now + 2 * second);
    try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
    // It has given it back, and others brought more meanwhile: all go that have what is worth it, and none else.
    e.slots[2].c.?.beside = .{};
    e.rearm(.{ .index = 2, .generation = e.slots[2].generation }, null);
    e.slots[0].c.?.beside.octets += 3 * mib;
    e.slots[0].c.?.beside.unsent += 3 * mib;
    // All that is unread together is not enough: then it is not they who are above the whole, and nobody goes.
    shared.octets.store(10 * mib + 144_000 - @as(usize, @intCast(e.inUse())), .monotonic);
    for (0..60) |i| look(e, r.t.now + 3 * second + i * ms);
    try testing.expect(shared.over.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
    // Now it is.
    _ = shared.octets.fetchSub(80_000, .monotonic); // two MiB and 64,000 above it
    try testing.expectEqual(@as(u64, 3), stays(e, r.t.now + 4 * second));
    try testing.expect(!e.slots[0].c.?.isOver() and !e.slots[4].c.?.isOver());
    shared.octets.store(0, .monotonic);
    for (e.slots[0..5]) |*s| if (s.c) |c| {
        c.beside = .{};
    };
    try r.t.run(5 * second);
    try testing.expectEqual(@as(u64, 0), e.going);
    try testing.expect(!e.crowded);
    try town.audit(e);
}

test "ceiling: nobody is closed for less than a 32nd of it, nor while it goes down by itself" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    for (0..2) |_| _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    // Half a MiB that nobody has read.
    e.slots[0].c.?.beside = .{ .octets = mib / 2, .unread = mib / 2 };
    const others = 8 * mib - e.inUse() - mib / 2;
    var now = r.t.now + second;
    const Look = struct {
        /// So many KiB above it. How many were closed for it.
        fn at(x: *endpoint.Endpoint, y: *Ceiling.Shared, rest: usize, when: *u64, kib: usize) !u64 {
            // The other one has written the rest.
            x.slots[1].c.?.beside = .{ .octets = rest + (kib << 10), .unsent = rest + (kib << 10) };
            y.octets.store(mib / 2 + rest + (kib << 10), .monotonic);
            when.* += 10 * ms;
            look(x, when.*);
            try testing.expect(y.over.load(.monotonic) == (kib != 0));
            return x.stats().memory_closed;
        }
    };
    // Ten seconds of a little less than a 32nd, which is 256 KiB.
    for (0..1000) |_| try testing.expectEqual(@as(u64, 0), try Look.at(e, &shared, others, &now, 255));
    try testing.expectEqual(@as(u64, 0), try Look.at(e, &shared, others, &now, 0));
    // From 3 MiB down, an eighth each time.
    var kib: usize = 3 << 10;
    while (kib > 100) : (kib -= kib / 8 + 1) try testing.expectEqual(@as(u64, 0), try Look.at(e, &shared, others, &now, kib));
    try testing.expectEqual(@as(u64, 0), try Look.at(e, &shared, others, &now, 0));
    // The same way, up again in between and down as fast: only what is less than ever counts, and that has an end.
    for ([_]usize{ 480, 400, 330 }) |x| try testing.expectEqual(@as(u64, 0), try Look.at(e, &shared, others, &now, x));
    for (0..9) |_| try testing.expectEqual(@as(u64, 0), try Look.at(e, &shared, others, &now, 450));
    now += 10 * ms;
    look(e, now);
    try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
    try testing.expect(e.slots[0].c.?.isOver());
    for (e.slots[0..2]) |*s| s.c.?.beside = .{};
    shared.octets.store(0, .monotonic);
    try r.t.run(5 * second);
    try town.audit(e);
}

test "ceiling: who can give something back has a turn for it before anybody is closed, and so has whoever has one anyway" {
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    for (0..4) |_| _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(second);
    var now = r.t.now + second;
    for ([_]bool{ true, false }) |enough| {
        // An upload nobody reads, two with requests that wait, and one with something to do.
        const parts = [3]quic.Connection.Beside{
            .{ .octets = 5 * mib, .unread = 5 * mib },
            .{ .octets = 2 * mib, .waiting = 2 * mib, .spare = 2 * mib - 1000 },
            .{ .octets = 2 * mib, .waiting = 2 * mib, .spare = 2 * mib - 1000 },
        };
        for (e.slots[0..3], parts) |*s, x| s.c.?.beside = x;
        e.wake(.{ .index = 3, .generation = e.slots[3].generation });
        shared.octets.store(9 * mib, .monotonic);
        for ([_]u32{ 3, 1, 2 }) |i| {
            // However long that takes.
            now += 50 * ms;
            try testing.expectEqual(i, (e.next(now) orelse return error.NoTurn).index);
            try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
            try testing.expect(shared.over.load(.monotonic));
            // Its streams know what waits: the credit they give is less for it.
            try testing.expectEqual(@min(e.slots[i].c.?.beside.waiting, 8192), e.slots[i].c.?.streams.waiting);
            if (!enough or i == 3) continue;
            e.slots[i].c.?.beside = .{ .octets = 1000, .waiting = 1000 };
            _ = shared.octets.fetchSub(if (i == 1) 300_000 else 2 * mib, .monotonic);
        }
        if (enough) {
            try testing.expectEqual(null, e.next(now));
            try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
            try testing.expect(!shared.over.load(.monotonic));
        } else {
            // They gave nothing back.
            _ = e.next(now);
            try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
            for (0..10) |_| {
                now += ms;
                _ = e.next(now);
            }
            try testing.expectEqual(@as(u64, 1), e.stats().memory_closed);
            try testing.expect(e.slots[0].c.?.isOver());
        }
        now += second;
    }
    shared.octets.store(0, .monotonic);
    for (e.slots[0..4]) |*s| if (s.c) |c| {
        c.beside = .{};
    };
    try r.t.run(5 * second);
    try town.audit(e);
}

test "ceiling: idle connections until new ones are refused, then each asks for a page and gets it whole" {
    const top = 4 * mib + 160 * extra;
    var r: Rig = try .init(.{ .server = wide(top), .client = many, .allocators = quick, .delay = 20 * ms });
    defer r.deinit();
    const e = r.server();
    var all: std.ArrayList(u32) = .empty;
    defer all.deinit(testing.allocator);
    while (e.stats().memory_refused == 0) {
        for (0..5) |_| try all.append(testing.allocator, try r.t.connect(0, .{ .streams = 6, .octets = 20_000, .rounds = 2, .pause = 1000 * second }));
        try r.t.run(100 * ms);
    }
    try r.t.run(3 * second);
    const idle = e.stats().connections;
    const each = e.inUse() / idle;
    // Now, all at once.
    const w = &r.t.hosts[1].workers[0];
    for (w.apps) |*a| if (a.used) {
        a.again_at = r.t.now;
        w.e.wake(a.handle);
    };
    const start = r.t.now;
    while (e.stats().connections != 0) {
        try r.t.run(100 * ms);
        try testing.expect(r.t.now - start < 60 * second);
    }
    say("idle: {d} of {d} octets each in {d}, then a page of 120,000 octets for each of them: whole {d}, {d} ms, at most {d} held, {d} closed", .{ idle, each, @as(usize, top), whole(&r, all.items), (r.t.now - start) / ms, r.t.server().peak, e.stats().memory_closed });
    try testing.expectEqual(@as(usize, idle), whole(&r, all.items));
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    try testing.expect(idle > 125 and r.t.server().peak <= top);
}

/// RESET_STREAM of a stream of which nothing was sent, with a final size of 250,000: some thirty octets on the way.
fn forge(c: *quic.Connection) void {
    if (c.isOver()) return;
    while (true) {
        const id = c.openStream(.uni) catch return;
        for (c.streams.kinds) |k| for (k.list.items) |st| {
            if (st.id == @backingInt(id)) {
                st.send.sent = @min(250_000, st.send_max, c.streams.send_max - c.streams.send_sent);
                st.send.end = st.send.sent;
                c.streams.send_sent += st.send.sent;
                c.streams.out += st.send.sent;
            }
        };
        c.reset(id, 0);
    }
}

test "ceiling: a client cannot have others closed by looking as if it took much" {
    for ([_]bool{ false, true }) |forging| {
        var r: Rig = try .init(.{ .server = wide(24 * mib), .client = many, .clients = 2, .allocators = quick });
        defer r.deinit();
        // Phones: they take 100 KB a second.
        var phones: [10]u32 = undefined;
        for (&phones) |*n| n.* = try r.t.connect(1, .{ .streams = 1, .octets = 1_000_000, .rate = 100_000, .stay = true });
        try r.t.run(3 * second);
        var bad: [20]u32 = undefined;
        var came: usize = 0;
        for (0..60) |i| {
            if (i >= 20 and i % 2 == 0 and came < bad.len) {
                bad[came] = try r.t.connect(0, slow(97, mib));
                came += 1;
            }
            try r.t.run(100 * ms);
            for (r.server().slots) |*s| if (s.c) |c| while (try c.acceptStream(.uni)) |_| {};
            if (forging) for (r.t.hosts[1].workers[0].apps) |*a| if (a.used and a.connected) {
                forge(r.t.hosts[1].workers[0].e.get(a.handle).?);
                r.t.hosts[1].workers[0].e.wake(a.handle);
            };
        }
        say("ten phones and twenty slow ones, forging {}: {d} phones closed, {d} slow ones, at most {d} held", .{ forging, closed(&r, &phones), closed(&r, bad[0..came]), r.t.server().peak });
        try testing.expectEqual(@as(usize, 0), closed(&r, &phones));
        try testing.expect(r.t.server().peak <= 24 * mib);
    }
}

test "ceiling: idle connections cannot have those closed that ask for a page" {
    const top = 16 * mib;
    var r: Rig = try .init(.{ .server = wide(top), .client = many, .clients = 2, .delay = 50 * ms, .allocators = quick });
    defer r.deinit();
    const e = r.server();
    var pages: [40]u32 = undefined;
    var came: usize = 0;
    var squeezed: u64 = 0;
    for (0..500) |tick| {
        // While pages are under way there is room for a sixteenth less than is held, for a while: more than the 32nd from which
        // on somebody is closed, and less than the pages hold. Closing is for what was received and not read, and neither the
        // idle ones nor the pages have any of that.
        if (tick == 400) {
            squeezed = e.inUse() - e.inUse() / 16;
            var holds: u64 = 0;
            for (e.slots) |*s| if (s.c) |c| {
                holds += c.streams.holds();
            };
            try testing.expect(holds > e.inUse() - squeezed);
            r.t.server().cfg.ceiling.?.octets = squeezed;
        }
        if (tick == 405) r.t.server().cfg.ceiling.?.octets = top;
        // They stop just before new ones are refused.
        if (e.pool.allowance > 300_000) for (0..4) |_| {
            _ = try r.t.connect(0, .{ .streams = 1, .octets = 10, .stay = true, .config = &lazy });
        };
        if (tick >= 300 and tick % 5 == 0 and came < pages.len) {
            pages[came] = try r.t.connect(1, .{ .streams = 20, .octets = 60_000 });
            came += 1;
        }
        try r.t.run(20 * ms);
    }
    try r.t.run(20 * second);
    var refused: usize = 0;
    for (pages[0..came]) |n| refused += @intFromBool(r.t.ends.items[n] == .refused);
    say("pages beside {d} idle ones: {d} came, {d} whole, {d} refused, {d} closed", .{ e.stats().connections, came, whole(&r, pages[0..came]), refused, closed(&r, pages[0..came]) });
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    try testing.expectEqual(came, whole(&r, pages[0..came]) + refused);
    try testing.expect(refused < came);
}

test "ceiling: with honest clients alone the new ones are refused, and none is closed" {
    var r: Rig = try .init(.{ .server = wide(3 * mib / 2), .client = many, .delay = 50 * ms, .allocators = quick });
    defer r.deinit();
    var all: [100]u32 = undefined;
    for (&all) |*n| {
        n.* = try r.t.connect(0, .{ .streams = 4, .octets = 250_000, .rate = 100_000, .stay = true });
        try r.t.run(50 * ms);
    }
    try r.t.run(8 * second);
    say("100 honest clients, 1.5 MiB: {d} refused, {d} closed, at most {d} held", .{ r.t.count(.refused), closed(&r, &all), r.t.server().peak });
    try testing.expect(r.server().stats().memory_refused != 0);
    try testing.expectEqual(@as(u64, 0), r.server().stats().memory_closed);
    try testing.expect(r.t.server().peak <= 3 * mib / 2);
}

/// How a client takes less than it asked for.
const Slowness = enum {
    /// It gives credit for next to nothing.
    no_credit,
    /// It gives credit for everything and acknowledges nothing.
    no_acks,
    /// It takes much as fast as it comes first, and then gives no more credit.
    stops_credit,
    /// The same, and then it acknowledges nothing any more.
    stops_acks,

    const generous: connection.Config = .{ .idle_timeout_ms = 600_000, .streams = .{ .max_data = 100 * mib, .max_data_window = 100 * mib, .stream_data_bidi_local = mib } };
    const limited: connection.Config = .{ .idle_timeout_ms = 600_000, .keep_alive_ms = 5000, .streams = .{ .max_data = 2 * mib, .max_data_window = 2 * mib, .stream_data_bidi_local = mib, .max_stream_window = mib } };

    fn job(s: Slowness, first: u32) town.Job {
        return switch (s) {
            .no_credit => slow(100, mib),
            .no_acks => .{ .streams = 100, .octets = mib, .deaf_after = 0, .config = &generous, .stay = true },
            .stops_credit => .{ .streams = 100, .octets = mib, .stops_after = first, .config = &limited, .stay = true },
            .stops_acks => .{ .streams = 100, .octets = mib, .deaf_after = first, .config = &generous, .stay = true },
        };
    }
};

const Beside = struct { times: [6]u64 = @splat(0), refused_from: usize = 0 };

/// Slow ones come one after another. How long a download of 10 MiB over 100 ms takes when there are so many of them, and from how
/// many on a new client is refused.
fn beside(top: usize, how: Slowness, first: u32, rows: []const usize) !Beside {
    var r: Rig = try .init(.{ .server = wide(top), .client = many, .clients = 2, .delay = 50 * ms, .allocators = quick, .server_connection = .{ .idle_timeout_ms = 600_000 } });
    defer r.deinit();
    const t = r.t;
    const e = r.server();
    var out: Beside = .{};
    var n: usize = 0;
    for (rows, 0..) |goal, row| {
        while (n < goal and e.stats().memory_refused == 0) {
            const some = @min(goal - n, if (n < 40) @as(usize, 1) else 4);
            for (0..some) |_| _ = try t.connect(0, how.job(first));
            n += some;
            try t.run(400 * ms);
        }
        try t.run(2 * second);
        const slows = e.stats().connections;
        const full = e.stats().memory_refused != 0;
        const pool = &e.pool;
        if (full) {
            out.refused_from = slows;
            say("{t}: refused from {d} on; in use {d}, laid aside {d}", .{ how, slows, e.inUse(), e.aside });
            break;
        }
        const allowance = pool.allowance;
        const used = e.inUse();
        const start = t.now;
        const x = try t.connect(1, .{ .octets = 10 * mib });
        while (t.ends.items[x] == .running) {
            try t.run(20 * ms);
            if (t.now - start > 200 * second) return error.TooSlow;
        }
        out.times[row] = if (t.ends.items[x] == .done) (t.now - start) / ms else 0;
        say("{t}: {d} slow ones: in use {d}, allowance {d}, pressed {}; 10 MiB over 100 ms: {t} in {d} ms", .{ how, slows, used, allowance, pool.pressed, t.ends.items[x], out.times[row] });
    }
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    say("{t}: at most {d} held of {d}", .{ how, t.server().peak, top });
    return out;
}

/// `QUIC_CEILING_FIRST=20971520`: all the numbers of SPEC, with so many octets taken first by those that take any. Without it as many
/// as keep the test short, a quarter or half of that ceiling with as much fewer of the slow ones.
fn long() !?u32 {
    return try std.fmt.parseInt(u32, testkit.getEnv("QUIC_CEILING_FIRST") orelse return null, 10);
}

/// The download beside slow ones takes no more than half as long again as alone. In the short run no more than twice as
/// long: there the slow ones leave 6 MiB of 16, the allowance is an eighth of that, and two congestion windows of that
/// path are more (the download alone holds them: `Streams.streamCap`).
fn notHeldUp(x: Beside, whole_run: bool) bool {
    return if (whole_run) x.times[3] * 2 <= x.times[0] * 3 else x.times[1] <= x.times[0] * 2;
}

test "ceiling: slow ones that give no credit" {
    const whole_run = try long() != null;
    const x = if (whole_run) try beside(64 * mib, .no_credit, 0, &.{ 0, 9, 36, 100, 300, 2500 }) else try beside(16 * mib, .no_credit, 0, &.{ 0, 25, 2500 });
    try testing.expect(notHeldUp(x, whole_run));
    try testing.expect(x.refused_from > @as(usize, if (whole_run) 300 else 75));
}

test "ceiling: slow ones that acknowledge nothing" {
    const whole_run = try long() != null;
    const x = if (whole_run) try beside(64 * mib, .no_acks, 0, &.{ 0, 9, 36, 100, 300, 2500 }) else try beside(16 * mib, .no_acks, 0, &.{ 0, 25, 2500 });
    try testing.expect(notHeldUp(x, whole_run));
    try testing.expect(x.refused_from > @as(usize, if (whole_run) 300 else 75));
}

test "ceiling: slow ones that take much, and then give no credit any more" {
    const x = if (try long()) |first| try beside(64 * mib, .stops_credit, first, &.{ 0, 9, 36, 100 }) else try beside(16 * mib, .stops_credit, 100_000, &.{ 0, 25 });
    try testing.expect(notHeldUp(x, try long() != null));
}

test "ceiling: gone deaf after they took much, clients keep what was in flight" {
    // Nothing takes that back: some forty of them fill the whole (SPEC, "The ceiling").
    const x = if (try long()) |first| try beside(64 * mib, .stops_acks, first, &.{ 0, 9, 36, 100 }) else try beside(32 * mib, .stops_acks, mib / 2, &.{ 0, 9, 2500 });
    try testing.expect(x.times[1] * 2 <= x.times[0] * 3);
}

test "ceiling: 1,000 slow clients ask for 100 MiB each, and honest ones beside them are served" {
    const top = 64 * mib;
    var r: Rig = try .init(.{ .server = wide(top), .client = many, .clients = 2, .allocators = quick });
    defer r.deinit();
    const t = r.t;
    const e = r.server();
    var honest: [20]u32 = undefined;
    for (&honest) |*n| n.* = try t.connect(1, .{ .streams = 3, .octets = 300_000, .rounds = 5, .pause = 500 * ms });
    try t.run(200 * ms);
    // They come within two seconds, and then those that were turned away come again.
    var came: usize = 0;
    for (0..100) |i| {
        var alive: usize = 0;
        for (t.hosts[1].workers[0].apps) |*a| alive += @intFromBool(a.used);
        for (0..@min(@as(usize, if (i < 20) 50 else 4), 1000 - alive)) |_| {
            _ = try t.connect(0, slow(100, mib));
            came += 1;
        }
        try t.run(100 * ms);
        if (i % 5 == 0) try town.audit(e);
        // Within a turn it may be above: each of the first octets of 100 requests has a chunk until they are read.
        try testing.expect(e.inUse() <= top);
    }
    const peak = t.server().peak;
    const s = e.stats();
    say("1,000 slow clients, {d} came: at most {d} octets in use of {d}; {d} refused, {d} closed, {d} connections at the end, {d} of 20 honest ones whole", .{ came, peak, @as(usize, top), s.memory_refused, s.memory_closed, s.connections, whole(&r, &honest) });
    try testing.expect(peak > top / 2 and peak <= top / 8 * 9);
    try testing.expectEqual(@as(u64, 0), s.memory_closed);
    try testing.expectEqual(honest.len, whole(&r, &honest));
    // They go, and everything is as before.
    for (t.hosts[1].workers[0].e.slots) |*x| if (x.c) |c| c.close(0, "");
    for (t.hosts[1].workers[0].e.slots, 0..) |*x, i| if (x.c != null) t.hosts[1].workers[0].e.wake(.{ .index = @intCast(i), .generation = x.generation });
    try t.run(5 * second);
    try testing.expectEqual(@as(u32, 0), e.stats().connections);
    try testing.expectEqual(@as(usize, 0), e.inUse());
    try testing.expect(!e.crowded);
    const last = try t.connect(1, .{ .streams = 3, .octets = 300_000 });
    try t.run(5 * second);
    try testing.expectEqual(town.End.done, t.ends.items[last]);
}

test "ceiling: no memory at any moment while it is reached" {
    for (0..30) |k| {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{});
        var r: Rig = try .init(.{ .server = under(.{ .octets = 4 * mib, .close_code = 7 }), .allocators = .{ failing.allocator(), null } });
        defer r.deinit();
        r.t.starving = true;
        for (0..8) |i| {
            _ = try r.t.connect(0, slow(50, 20_000));
            if (i == 5) failing.fail_index = failing.alloc_index + k * 80;
            try r.t.run(60 * ms);
            try town.audit(r.server());
        }
        failing.fail_index = std.math.maxInt(usize);
        const n = try r.t.connect(0, .{ .octets = 100_000 });
        try r.t.run(5 * second);
        try testing.expectEqual(town.End.done, r.t.ends.items[n]);
        try testing.expect(r.t.server().peak <= 5 * mib);
    }
}

test "ceiling: unread counts in lots of 4 KiB and more, and a 32nd of the ceiling is enough to close for" {
    const top = 2 * mib;
    for ([_]bool{ true, false }) |worth| {
        var shared: Ceiling.Shared = .{};
        var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
        defer r.deinit();
        const e = r.server();
        // Not all at once: handshakes together may have an eighth of it.
        for (0..6) |_| try connected(&r, 3);
        var parts: [17]quic.Connection.Beside = @splat(unread(4095));
        if (worth) {
            // Sixteen of 4 KiB are a 32nd, and the whole is that much above.
            @memset(parts[0..16], unread(4096));
            fill(e, &shared, top, parts[0..16], 0, top / Ceiling.closes_from);
        } else {
            // Sixteen that are too little each, and one that is not, but is too little for all of it.
            parts[16] = unread(8192);
            fill(e, &shared, top, &parts, 0, 70 << 10);
        }
        try testing.expectEqual(worth, stays(e, r.t.now) > 0);
    }
}

test "ceiling: what handlers hold is nobody's to give back, and no more are closed than it takes" {
    const top = 8 * mib;
    const parts: [6]quic.Connection.Beside = @splat(unread(200 << 10));
    for ([_]usize{ 750 << 10, 100 << 10 }) |excess| {
        var shared: Ceiling.Shared = .{};
        var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
        defer r.deinit();
        const e = r.server();
        try connected(&r, 7);
        fill(e, &shared, top, &parts, 500 << 10, excess);
        const n = stays(e, r.t.now);
        // Less than a 32nd of it is nobody closed for, however much is nobody's.
        if (excess < top / Ceiling.closes_from) {
            try testing.expectEqual(@as(u64, 0), n);
        } else try testing.expect(n == 3 or n == 4);
    }
}

test "ceiling: who has most unread is closed first, and then the next in the order of their places" {
    const top = 8 * mib;
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    try connected(&r, 4);
    fill(e, &shared, top, &.{ unread(200 << 10), unread(200 << 10), unread(1000 << 10) }, 0, 1100 << 10);
    try testing.expectEqual(@as(u64, 2), stays(e, r.t.now));
    try testing.expect(e.slots[0].c.?.isOver() and e.slots[2].c.?.isOver());
    try testing.expect(!e.slots[1].c.?.isOver());
}

test "ceiling: what stays above it is closed for in 10 ms, and in 3 ms if it grows beyond an eighth of it" {
    const top = 8 * mib;
    const parts: [2]quic.Connection.Beside = @splat(unread(600 << 10));
    for ([_]bool{ false, true }) |grows| {
        var shared: Ceiling.Shared = .{};
        var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
        defer r.deinit();
        const e = r.server();
        try connected(&r, 3);
        const now = r.t.now;
        fill(e, &shared, top, &parts, 0, 400 << 10);
        look(e, now);
        fill(e, &shared, top, &parts, 0, if (grows) 1100 << 10 else 1000 << 10);
        const due: u64 = if (grows) 3 * ms else 10 * ms;
        var t = now;
        while (t + ms < now + due) {
            t += ms;
            look(e, t);
            try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
        }
        look(e, now + due);
        try testing.expect(e.stats().memory_closed > 0);
    }
}

test "ceiling: a worker that is late closes nobody before all that waited had their turn, nor for the time it was not there" {
    const top = 8 * mib;
    // The time from one turn to the next: much to do for each, or a thread that did not run for a while.
    for ([_]u64{ 4, 10, 200 }) |gap| for ([_]bool{ true, false }) |gives| {
        var shared: Ceiling.Shared = .{};
        var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
        defer r.deinit();
        const e = r.server();
        try connected(&r, 22);
        const parts: [2]quic.Connection.Beside = @splat(unread(300 << 10));
        var now = r.t.now;
        fill(e, &shared, top, &parts, 0, 400 << 10);
        const rest = &e.slots[2].c.?.beside;
        look(e, now);
        for (2..22) |i| e.wake(.{ .index = @intCast(i), .generation = e.slots[i].generation });
        // It goes down once more, and from here on it is these twenty that are waited for.
        fill(e, &shared, top, &parts, 0, 340 << 10);
        for (2..22) |i| {
            now += gap * ms;
            const h = e.next(now) orelse return error.NoTurn;
            try testing.expectEqual(i, h.index);
            try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
            // Each has more to do. What it gives back is little: an eighth takes fifteen of them.
            e.wake(h);
            if (!gives) continue;
            rest.octets -= 3 << 10;
            rest.unsent -= 3 << 10;
            _ = shared.octets.fetchSub(3 << 10, .monotonic);
        }
        // Who asks again does not put it off, however late the worker is: a turn of each, and ten looks.
        var turns: usize = 0;
        while (!gives and e.stats().memory_closed == 0) : (turns += 1) {
            if (turns == 22) return error.PutOff;
            now += gap * ms;
            e.wake(e.next(now) orelse return error.NoTurn);
        }
        try testing.expectEqual(gives, e.stats().memory_closed == 0);
    };
}

test "ceiling: a worker that looks many times in a millisecond waits no longer than one that looks once" {
    const top = 8 * mib;
    const step = 200 * std.time.ns_per_us;
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    try connected(&r, 3);
    const parts: [2]quic.Connection.Beside = @splat(unread(300 << 10));
    fill(e, &shared, top, &parts, 0, 400 << 10);
    for (0..10 * ms / step) |i| {
        look(e, r.t.now + i * step);
        try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    }
    look(e, r.t.now + 10 * ms);
    try testing.expect(e.stats().memory_closed > 0);
}

test "ceiling: what comes while the worker is not there is taken in before anybody is closed" {
    const top = 8 * mib;
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    try connected(&r, 3);
    const parts: [2]quic.Connection.Beside = @splat(unread(300 << 10));
    fill(e, &shared, top, &parts, 0, 400 << 10);
    // Nobody has anything to do: it waits for what the peers answer.
    while (e.next(r.t.now)) |_| {}
    try testing.expectEqual(@as(?u64, r.t.now + ms), e.nextTimeout());
    while (e.next(r.t.now + 50 * ms)) |_| {}
    try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
    try testing.expect(stays(e, r.t.now + 50 * ms) > 0);
}

test "ceiling: what grows to more than an eighth above it is closed for in 3 ms, whoever waits for a turn" {
    const top = 8 * mib;
    for ([_]usize{ 1000 << 10, 1100 << 10 }) |excess| {
        var shared: Ceiling.Shared = .{};
        var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
        defer r.deinit();
        const e = r.server();
        try connected(&r, 12);
        const parts: [2]quic.Connection.Beside = @splat(unread(600 << 10));
        fill(e, &shared, top, &parts, 0, 400 << 10);
        const now = r.t.now;
        look(e, now);
        for (2..12) |i| e.wake(.{ .index = @intCast(i), .generation = e.slots[i].generation });
        look(e, now);
        fill(e, &shared, top, &parts, 0, excess);
        look(e, now + 2 * ms);
        try testing.expectEqual(@as(u64, 0), e.stats().memory_closed);
        look(e, now + 3 * ms);
        try testing.expectEqual(excess > top / 8, e.stats().memory_closed > 0);
    }
}

test "ceiling: after closing, what comes is closed for at once, and nobody twice" {
    const top = 8 * mib;
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    try connected(&r, 6);
    const now = r.t.now;
    const parts: [5]quic.Connection.Beside = @splat(unread(300 << 10));
    fill(e, &shared, top, &parts, 0, 600 << 10);
    try testing.expectEqual(@as(u64, 2), stays(e, now));
    // Nothing is laid aside for who is over.
    for (e.slots[0..5]) |*s| if (s.c.?.isOver()) try testing.expectEqual(@as(u32, 0), s.aside);
    // Their owners have given nothing back yet, and more comes: less than what was too much before, and nothing is waited for.
    const more = top + e.going + (400 << 10) - e.inUse() - shared.octets.load(.monotonic);
    e.slots[5].c.?.beside.octets += @intCast(more);
    e.slots[5].c.?.beside.unsent += @intCast(more);
    _ = shared.octets.fetchAdd(@intCast(more), .monotonic);
    look(e, now + 11 * ms);
    var over: u64 = 0;
    for (e.slots[0..6]) |*s| over += @intFromBool(s.c.?.isOver());
    try testing.expect(over > 2);
    try testing.expectEqual(over, e.stats().memory_closed);
}

test "ceiling: of two that hold nearly as much, the one that holds more goes first" {
    const top = mib;
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    try connected(&r, 3);
    // Both between 32 and 64 KiB, and one of them is enough.
    fill(e, &shared, top, &.{ unread(40_000), unread(56_000) }, 0, 40_000);
    try testing.expectEqual(@as(u64, 1), stays(e, r.t.now));
    try testing.expect(e.slots[1].c.?.isOver() and !e.slots[0].c.?.isOver());
}

test "ceiling: when those with the most are just enough, nobody with less goes before them" {
    const top = mib;
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    try connected(&r, 3);
    // What the two have unread is exactly what is too much. The one that has more goes first, and gives that much back.
    fill(e, &shared, top, &.{ unread(30_000), .{ .octets = 100_000, .unread = 40_000 } }, 0, 70_000);
    try testing.expectEqual(@as(u64, 1), stays(e, r.t.now));
    try testing.expect(e.slots[1].c.?.isOver() and !e.slots[0].c.?.isOver());
}

test "ceiling: nothing is laid aside for a connection that is over" {
    var r: Rig = try .init(.{ .server = under(.{ .octets = 8 * mib }) });
    defer r.deinit();
    const e = r.server();
    try connected(&r, 1);
    try testing.expectEqual(@as(u64, Ceiling.aside), e.aside);
    const h: endpoint.Handle = .{ .index = 0, .generation = e.slots[0].generation };
    e.get(h).?.close(0, "");
    e.rearm(h, null);
    try testing.expectEqual(@as(u64, 0), e.aside);
}

test "ceiling: a handshake that is closed for it is no longer counted with what it gave back" {
    const top = 2 * mib;
    var shared: Ceiling.Shared = .{};
    var r: Rig = try .init(.{ .server = under(.{ .octets = top, .shared = &shared }) });
    defer r.deinit();
    const e = r.server();
    const h = try e.accept(r.t.now, r.hit(e, api.address(77, 1), try r.initial(.{})).?.incoming, .{ .tls = &r.t.tls });
    // Packets of 1-RTT before the Finished wait for it.
    const cid = e.get(h).?.local_cid;
    var early: [1200]u8 = @splat(0);
    early[0] = 0x40;
    @memcpy(early[1..][0..cid.len], cid.slice());
    for (0..4) |_| _ = r.hit(e, api.address(77, 1), &early);
    const before = e.stats().half_open.octets;
    try testing.expect(e.get(h).?.kept_count == 4);
    e.slots[h.index].c.?.beside = unread(3 * mib);
    shared.octets.store(3 * mib, .monotonic);
    // First those with a turn have it, then it is seen whether what is too much goes down by itself.
    _ = stays(e, r.t.now);
    try testing.expectEqual(@as(u64, 1), stays(e, r.t.now + 10 * ms));
    try testing.expect(e.stats().half_open.octets + 4 * e.pool.chunk_size <= before);
}

test "ceiling: 0-RTT of a handshake is taken only while all of them stay under an eighth of it" {
    var r: Rig = try .init(.{ .early = true, .server = under(.{ .octets = 4 * mib }) });
    defer r.deinit();
    const e = r.server();
    const h = try e.accept(r.t.now, r.hit(e, api.address(77, 1), try r.initial(.{})).?.incoming, .{ .tls = &r.t.tls });
    const c = e.get(h).?;
    // What 1000 octets of STREAM frames may make it allocate is more than an eighth, and far less than `retry_from`.
    try testing.expect(e.earlyRoom(1000) > 4 * mib / 8 and e.earlyRoom(1100) < e.cfg.retry_from.octets);
    var made: [2048]u8 = undefined;
    const head = try packet.writeLong(&made, .{ .version = .v1, .type = .zero_rtt, .dcid = c.local_cid.slice(), .scid = c.remote_ids.cid().slice(), .pn = 1, .pn_len = 4 });
    const len = head.len + 1000;
    @memset(made[head.len..len], 0);
    try packet.setLength(&made, head, 1000);
    try testing.expect(r.hit(e, api.address(77, 1), made[0..len]) == null);
    try testing.expectEqual(@as(u64, 1), e.stats().dropped_early);
}
