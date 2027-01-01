// SPDX-License-Identifier: MIT

//! `client_pool.zig` without threads or sockets, over an engine that does nothing by itself: for orders of events that a
//! real one brings about only now and then.

const std = @import("std");
const testing = std.testing;
const exchange = @import("client_exchange.zig");
const pool = @import("client_pool.zig");
const SocketModel = @import("socket_model.zig").SocketModel;
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const Exchange = exchange.Exchange;

const gpa = testing.allocator;
const Pool = pool.Pool(Engine);

const Engine = struct {
    time: u64 = 1,
    early: @FieldType(SocketModel.Config, "early_data"),
    closing: bool = false,
    pairs: [4]SocketModel.Pair = undefined,
    places: [4]*Pool.Place = undefined,
    /// Where they went.
    ports: [4]u16 = undefined,
    /// `Pool.gone` was called.
    left: [4]bool = @splat(false),
    n: usize = 0,
    signs: u32 = 0,
    /// Of `Sign.up` and `Sign.useless`.
    serves: u16 = 0,
    useless: [4]u16 = undefined,
    fails: usize = 0,
    /// How often the pool asked for a turn of each connection.
    wakes: [4]u32 = @splat(0),
    /// Requests at once that the server of each connection takes.
    streams: u16 = 100,
    /// What every connection says its round trip is, and what the pool passed on: the last one, and how often.
    rtt: ?u64 = null,
    paced: ?u64 = null,
    paces: u32 = 0,
    /// How often the pool asked for a connection, and that it gets none.
    tries: u32 = 0,
    refuse: bool = false,

    pub const Carrier = SocketModel;

    /// The test itself decides whose turn it is: a wake is counted, and nothing else.
    pub const Link = struct {
        woken: ?*u32 = null,

        pub fn wake(l: *const Link) void {
            if (l.woken) |n| n.* += 1;
        }
    };

    pub fn connect(e: *Engine, place: *Pool.Place, address: exchange.Address) pool.ConnectError!void {
        if (e.closing) return error.Closing;
        e.tries += 1;
        if (e.refuse) return error.TooMany;
        const pair = &e.pairs[e.n];
        try pair.init(gpa, 0, .{ .early_data = e.early, .luck = false, .max_streams_bidi = e.streams });
        // The other end is never looked at, so a copy will do.
        place.carrier = pair.client;
        place.link = .{ .woken = &e.wakes[e.n] };
        e.places[e.n] = place;
        e.ports[e.n] = address.getPort();
        e.n += 1;
    }

    pub fn now(e: *Engine) u64 {
        return e.time;
    }

    pub fn roundTrip(e: *Engine, _: *const Pool.Place) ?u64 {
        return e.rtt;
    }

    /// The server of the connection `i` takes one more request.
    fn frees(e: *Engine, i: usize) void {
        const m = &e.places[i].carrier;
        m.limit[0] += 1;
        m.credit[0] = true;
    }

    fn sign(ctx: *anyopaque, _: *const exchange.Route, what: exchange.Sign) void {
        const e: *Engine = @ptrCast(@alignCast(ctx));
        switch (what) {
            .round_trip => |m| {
                e.paced = m.ns;
                e.paces += 1;
            },
            .up => |address| {
                e.signs += 1;
                if (address) |a| e.serves = a.getPort();
            },
            .answered => e.signs += 1,
            .useless => |a| {
                e.useless[e.fails] = a.getPort();
                e.fails += 1;
            },
        }
    }

    /// The handshake of the connection `i` is over, and it has its turn.
    fn up(e: *Engine, p: *Pool, i: usize) void {
        e.pairs[i].completeHandshake();
        p.connected(e.places[i], false, false);
        _ = p.drive(e.places[i], e.time);
    }

    fn gone(e: *Engine, p: *Pool, i: usize) void {
        e.left[i] = true;
        p.gone(e.places[i]);
    }

    /// The server of the connection `i` says `octets` on a stream of its own.
    fn says(e: *Engine, i: usize, octets: []const u8) !void {
        const pair = &e.pairs[i];
        pair.client = e.places[i].carrier;
        const id = try pair.server.openStream(.uni);
        try testing.expectEqual(octets.len, try pair.server.write(id, octets));
        e.places[i].carrier = pair.client;
    }

    fn end(e: *Engine, p: *Pool) void {
        e.closing = true;
        for (0..e.n) |i| {
            if (!e.left[i]) p.gone(e.places[i]);
            e.pairs[i].deinit();
        }
        p.finish();
    }
};

/// The caller has looked up the name: an address for each port.
fn located(p: anytype, x: *Exchange, ports: []const u16) !void {
    try testing.expect(x.wants_addresses);
    x.acquire();
    x.wants_addresses = false;
    for (x.addresses[0..ports.len], ports) |*a, port| a.* = .{ .ip4 = .loopback(port) };
    x.address_count = @intCast(ports.len);
    x.resolved = true;
    x.poke();
    x.release();
    p.look();
}

fn nothing(_: *anyopaque) void {}
fn deaf(_: *anyopaque, _: *const exchange.Route, _: exchange.Sign) void {}

/// A GET that is in the mailbox.
fn ask(p: *Pool, early_ok: bool) !*Exchange {
    return askAt(p, "a:443>a:443", early_ok);
}

fn askAt(p: *Pool, key: []const u8, early_ok: bool) !*Exchange {
    const fields = try gpa.dupe(@typeInfo(@FieldType(Exchange, "fields")).pointer.child, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "a" },
        .{ .name = ":path", .value = "/" },
    });
    errdefer gpa.free(fields);
    const x = try gpa.create(Exchange);
    x.* = .{
        .gpa = gpa,
        .io = testing.io,
        .route = .{ .key = key, .name_len = 1, .name_port = 443, .port = 443 },
        .fields = fields,
        .early_ok = early_ok,
    };
    try testing.expect(x.submit(&p.mailbox));
    return x;
}

test "a connection that comes up in the moment it is given up is no way for those who wait" {
    for ([_]@FieldType(Engine, "early"){ .accepted, .rejected }) |early| {
        errdefer std.debug.print("early data {t}\n", .{early});
        var e: Engine = .{ .early = early };
        var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 2, .idle = 1 << 40, .limits = .{} }, nothing, &e, deaf, &e);
        defer e.end(&p);
        const first = try ask(&p, true);
        defer first.drop();
        p.look();
        try located(&p, first, &.{ 443, 443, 443 });
        // It goes early to the first address. None answers in time, and for the third there is no room.
        _ = p.drive(e.places[0], e.time);
        try testing.expect(first.place != null);
        for (0..2) |i| {
            e.time += 250 * std.time.ns_per_ms;
            _ = p.drive(e.places[i], e.time);
        }
        try testing.expectEqual(2, e.n);
        try testing.expect(e.places[0].retired);

        e.pairs[0].completeHandshake();
        if (early == .rejected) e.places[0].carrier = e.pairs[0].client;
        p.connected(e.places[0], true, early == .accepted);
        _ = p.drive(e.places[0], e.time);
        // Who was not taken waits for a connection that is being made, with the clocks of that.
        try testing.expectEqual(if (early == .accepted) exchange.Stage.sent else .dialing, first.stage);
        const second = try ask(&p, false);
        defer second.drop();
        p.look();
        try testing.expectEqual(.dialing, second.stage);

        e.pairs[1].completeHandshake();
        if (early == .rejected) e.places[1].carrier = e.pairs[1].client;
        p.connected(e.places[1], true, early == .accepted);
        _ = p.drive(e.places[1], e.time);
        try testing.expectEqual(.sent, first.stage);
        try testing.expectEqual(.sent, second.stage);
    }
}

test "the first address that is up wins; the attempts at the others end, and are no word against anybody" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const first = try ask(&p, false);
    defer first.drop();
    p.look();
    try located(&p, first, &.{ 1, 2, 3, 4 });
    // In their order, the next one a quarter of a second after the last while that one goes on.
    try testing.expectEqual(1, e.n);
    for (0..2) |i| {
        e.time += 250 * std.time.ns_per_ms - 1;
        try testing.expect(p.drive(e.places[i], e.time) == .wait);
        try testing.expectEqual(i + 1, e.n);
        e.time += 1;
        try testing.expect(p.drive(e.places[i], e.time) == .wait);
        try testing.expectEqual(i + 2, e.n);
    }
    try testing.expectEqualSlices(u16, &.{ 1, 2, 3 }, e.ports[0..e.n]);

    e.up(&p, 1);
    try testing.expectEqual(.sent, first.stage);
    // One finds out in the same moment that it has somebody else in front of it.
    e.places[2].cause = .{ .transport = 0x100 + 42 };
    e.gone(&p, 2);
    try testing.expectEqual(.done, p.drive(e.places[0], e.time));
    e.gone(&p, 0);
    try testing.expectEqual(1, p.places.items.len);
    try testing.expectEqual(null, first.failure);
    try testing.expectEqual(1, e.signs);
    // The fourth address is not tried any more.
    e.time += std.time.ns_per_s;
    _ = p.drive(e.places[1], e.time);
    try testing.expectEqual(3, e.n);

    // Later: that one is lost, and nobody is there. What the others were is not the reason.
    e.places[1].cause = .lost;
    e.gone(&p, 1);
    try testing.expectEqual(error.ConnectionClosed, first.failure.?);
    const second = try ask(&p, false);
    defer second.drop();
    p.look();
    try located(&p, second, &.{1});
    try testing.expectEqual(4, e.n);
    e.places[3].cause = .unknown;
    e.gone(&p, 3);
    try testing.expectEqual(error.ConnectFailed, second.failure.?);
    try testing.expectEqual(1, e.signs);
}

test "two addresses that are up at once: one of them serves, the other one ends" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, deaf, &e);
    defer e.end(&p);
    const x = try ask(&p, false);
    defer x.drop();
    p.look();
    try located(&p, x, &.{ 1, 2 });
    e.time += 250 * std.time.ns_per_ms;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    e.up(&p, 0);
    // Before the turn in which it would have ended.
    e.pairs[1].completeHandshake();
    p.connected(e.places[1], false, false);
    try testing.expectEqual(.done, p.drive(e.places[1], e.time));
    e.gone(&p, 1);
    try testing.expectEqual(.sent, x.stage);
    try testing.expectEqual(null, x.failure);
    try testing.expectEqual(1, p.counts.open.load(.monotonic));
}

test "who asked has left: the other addresses are tried all the same, but not in the way of others" {
    for ([_]u32{ 8, 2 }) |room| {
        var e: Engine = .{ .early = .none };
        var p: Pool = .init(gpa, testing.io, &e, .{ .connections = room, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
        defer e.end(&p);
        const x = try ask(&p, false);
        p.look();
        try located(&p, x, &.{ 1, 2, 3 });
        x.drop();
        p.look();
        try testing.expectEqual(0, p.origins.items[0].waiting.items.len);
        // Silence at the first, and a refusal at the second.
        e.time += 250 * std.time.ns_per_ms;
        _ = p.drive(e.places[0], e.time);
        try testing.expectEqual(2, e.n);
        if (room == 2) {
            // There is no room for the third, so the clock behind these two brings nothing.
            e.time += 250 * std.time.ns_per_ms;
            _ = p.drive(e.places[1], e.time);
            try testing.expectEqual(2, e.n);
            try testing.expect(!e.places[0].retired and !e.places[1].retired);
            e.up(&p, 1);
            try testing.expectEqual(1, e.signs);
            continue;
        }
        e.places[1].cause = .unknown;
        e.gone(&p, 1);
        try testing.expectEqual(3, e.n);
        e.up(&p, 2);
        try testing.expectEqual(1, e.signs);
        try testing.expect(p.origins.items[0].current == e.places[2]);
    }
    // None is up in the end: nothing of it stays.
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const x = try ask(&p, false);
    p.look();
    try located(&p, x, &.{ 1, 2 });
    x.drop();
    p.look();
    for (0..2) |i| {
        e.places[i].cause = .unknown;
        e.gone(&p, i);
    }
    try testing.expectEqual(2, e.n);
    try testing.expectEqual(0, p.origins.items.len);
}

test "attempts nobody waits for make room for a request that waits, and take none back" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 2, .idle = 1 << 40, .limits = .{} }, nothing, &e, deaf, &e);
    defer e.end(&p);
    const left = try ask(&p, false);
    p.look();
    try located(&p, left, &.{ 1, 2, 3 });
    e.time += 250 * std.time.ns_per_ms;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    left.drop();
    p.look();

    const x = try askAt(&p, "b:443>b:443", false);
    defer x.drop();
    p.look();
    try located(&p, x, &.{9});
    // The one that has tried for longest, and that one alone.
    try testing.expect(e.places[0].retired and !e.places[1].retired);
    try testing.expectEqual(.done, p.drive(e.places[0], e.time));
    e.gone(&p, 0);
    // The place is not for the third address of the first origin.
    try testing.expectEqualSlices(u16, &.{ 1, 2, 9 }, e.ports[0..e.n]);
    try testing.expectEqual(.dialing, x.stage);
    e.up(&p, 2);
    try testing.expectEqual(.sent, x.stage);
}

test "an attempt for nobody that fails leaves its place to a request that waits" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 1, .idle = 1 << 40, .limits = .{} }, nothing, &e, deaf, &e);
    defer e.end(&p);
    const left = try ask(&p, false);
    p.look();
    try located(&p, left, &.{ 1, 2 });
    const x = try askAt(&p, "b:443>b:443", false);
    defer x.drop();
    p.look();
    // Somebody waits for both, so nobody has to go.
    try located(&p, x, &.{9});
    try testing.expectEqual(.held, x.stage);
    try testing.expect(!e.places[0].retired);
    left.drop();
    p.look();
    e.places[0].cause = .unknown;
    e.gone(&p, 0);
    try testing.expectEqualSlices(u16, &.{ 1, 9 }, e.ports[0..e.n]);
}

test "what is said of addresses: who failed, and who serves; nothing of those that were slower" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const x = try ask(&p, false);
    defer x.drop();
    p.look();
    try located(&p, x, &.{ 1, 2, 3, 4 });
    // The next one begins at once.
    e.places[0].cause = .unknown;
    e.gone(&p, 0);
    try testing.expectEqualSlices(u16, &.{1}, e.useless[0..e.fails]);
    for (1..3) |i| {
        e.time += 250 * std.time.ns_per_ms;
        _ = p.drive(e.places[i], e.time);
    }
    try testing.expectEqual(4, e.n);
    e.up(&p, 2);
    try testing.expectEqual(3, e.serves);
    // Given up, and up in the same moment; and one that never was.
    e.up(&p, 1);
    try testing.expectEqual(3, e.serves);
    e.gone(&p, 3);
    try testing.expectEqual(1, e.fails);
}

test "attempts in the way of a request that is held already go when the last one who waited for them leaves" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 2, .idle = 1 << 40, .limits = .{} }, nothing, &e, deaf, &e);
    defer e.end(&p);
    const left = try ask(&p, false);
    const stays = try ask(&p, false);
    p.look();
    try located(&p, left, &.{ 1, 2, 3 });
    e.time += 250 * std.time.ns_per_ms;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    const x = try askAt(&p, "b:443>b:443", false);
    defer x.drop();
    p.look();
    try located(&p, x, &.{9});
    try testing.expectEqual(.held, x.stage);
    left.drop();
    p.look();
    try testing.expect(!e.places[0].retired and !e.places[1].retired);
    stays.drop();
    p.look();
    try testing.expect(e.places[0].retired and !e.places[1].retired);
    try testing.expectEqual(.done, p.drive(e.places[0], e.time));
    e.gone(&p, 0);
    try testing.expectEqualSlices(u16, &.{ 1, 2, 9 }, e.ports[0..e.n]);
}

test "an address on trial has no ticket, and those behind it have" {
    for ([_]bool{ false, true }) |trial| {
        var e: Engine = .{ .early = .none };
        var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, deaf, &e);
        defer e.end(&p);
        const x = try ask(&p, false);
        defer x.drop();
        p.look();
        x.trial = trial;
        try located(&p, x, &.{ 1, 2 });
        e.time += 250 * std.time.ns_per_ms;
        _ = p.drive(e.places[0], e.time);
        try testing.expectEqual(2, e.n);
        try testing.expectEqual(trial, e.places[0].no_ticket);
        try testing.expect(!e.places[1].no_ticket);
    }
}

test "a connection that stayed at a move takes no more requests: the next one has a new connection, and nothing is said against the address" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const first = try ask(&p, false);
    defer first.drop();
    p.look();
    try located(&p, first, &.{1});
    e.up(&p, 0);
    try testing.expectEqual(.sent, first.stage);
    // One that the connection has not taken yet: it was told that there is a connection, and waits for its turn.
    const second = try ask(&p, false);
    defer second.drop();
    p.look();
    try testing.expectEqual(.connected, second.stage);
    try testing.expect(second.place == null);

    const woken = e.wakes[0];
    p.stayed(e.places[0]);
    // Twice is once: a second move tells it again.
    p.stayed(e.places[0]);
    try testing.expect(e.places[0].retired);
    try testing.expectEqual(woken + 1, e.wakes[0]);
    // What it has goes on, and it stays for that.
    try testing.expectEqual(.sent, first.stage);
    try testing.expectEqual(null, first.failure);
    try testing.expect(p.drive(e.places[0], e.time) == .wait);
    try testing.expect(second.place == null);

    // Who waited for it is handed on, and the addresses are asked for anew: the network is another one.
    try testing.expectEqual(.queued, second.stage);
    try located(&p, second, &.{1});
    try testing.expectEqual(2, e.n);
    e.up(&p, 1);
    try testing.expectEqual(.sent, second.stage);
    try testing.expect(second.place == @as(?*anyopaque, e.places[1]));
    try testing.expectEqual(0, e.fails);

    // One with nothing to do that stays ends in its next turn.
    const third = try askAt(&p, "b:443>b:443", false);
    p.look();
    try located(&p, third, &.{7});
    third.drop();
    p.look();
    e.up(&p, 2);
    try testing.expect(e.places[2].streams.items.len == 0 and !e.places[2].retired);
    const asleep = e.wakes[2];
    p.stayed(e.places[2]);
    // Nothing else would give it a turn: it has nothing to do, and no clock that runs out soon.
    try testing.expectEqual(asleep + 1, e.wakes[2]);
    try testing.expectEqual(.done, p.drive(e.places[2], e.time));
    e.gone(&p, 2);
    try testing.expectEqual(0, e.fails);

    // The network it was left on is gone, or the client moved once more: what it had fails, and that is no word
    // against the address, which serves the second request from where the client is now.
    e.places[0].cause = .lost;
    e.gone(&p, 0);
    try testing.expect(first.failure.? == error.ConnectionClosed);
    try testing.expectEqual(0, e.fails);
    try testing.expectEqual(null, second.failure);
    try testing.expectEqual(.sent, second.stage);
}

test "an attempt under way at a move ends, and its address is tried again with those behind it" {
    for ([_]@FieldType(Engine, "early"){ .none, .accepted }) |early| {
        errdefer std.debug.print("early data {t}\n", .{early});
        var e: Engine = .{ .early = early };
        var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
        defer e.end(&p);
        const x = try ask(&p, early != .none);
        defer x.drop();
        p.look();
        try located(&p, x, &.{ 1, 2 });
        _ = p.drive(e.places[0], e.time);
        try testing.expectEqual(early != .none, x.place != null);
        e.time += 250 * std.time.ns_per_ms;
        _ = p.drive(e.places[0], e.time);
        try testing.expectEqualSlices(u16, &.{ 1, 2 }, e.ports[0..e.n]);

        const woken = e.wakes;
        for (0..2) |i| p.stayed(e.places[i]);
        for (0..2) |i| try testing.expectEqual(woken[i] + 1, e.wakes[i]);
        // What went early waits again, as if nothing had been sent.
        try testing.expect(x.place == null);
        try testing.expectEqual(null, x.failure);
        // Each ends in its next turn, and the first to be gone begins with the first address again.
        for (0..2) |i| {
            try testing.expectEqual(.done, p.drive(e.places[i], e.time));
            e.gone(&p, i);
        }
        try testing.expectEqualSlices(u16, &.{ 1, 2, 1, 2 }, e.ports[0..e.n]);
        try testing.expectEqual(null, x.failure);
        try testing.expectEqual(0, e.fails);
        e.up(&p, 2);
        try testing.expectEqual(.sent, x.stage);
        try testing.expect(x.place == @as(?*anyopaque, e.places[2]));
    }
}

test "an attempt that stays at a move is begun again at its own address, and those before it are left alone" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const x = try ask(&p, false);
    defer x.drop();
    p.look();
    try located(&p, x, &.{ 1, 2, 3 });
    e.time += 250 * std.time.ns_per_ms;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqualSlices(u16, &.{ 1, 2 }, e.ports[0..e.n]);
    // Only the second one: the first is on a socket that came along, or its worker did not move.
    p.stayed(e.places[1]);
    try testing.expectEqual(.done, p.drive(e.places[1], e.time));
    e.gone(&p, 1);
    try testing.expectEqualSlices(u16, &.{ 1, 2, 2 }, e.ports[0..e.n]);
    try testing.expectEqual(0, e.fails);
    try testing.expectEqual(null, x.failure);
}

test "an end that was decided before the move is what it was: its address failed, and the next one is tried" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const x = try ask(&p, false);
    defer x.drop();
    p.look();
    try located(&p, x, &.{ 1, 2 });
    // The network said that nobody is there, and the move comes before the pool is told that the attempt is gone.
    e.places[0].cause = .refused;
    p.stayed(e.places[0]);
    e.gone(&p, 0);
    try testing.expectEqualSlices(u16, &.{1}, e.useless[0..e.fails]);
    try testing.expectEqualSlices(u16, &.{ 1, 2 }, e.ports[0..e.n]);

    // One that was up, and lost before the move with a request it never answered.
    e.up(&p, 1);
    try testing.expectEqual(.sent, x.stage);
    e.places[1].cause = .lost;
    p.stayed(e.places[1]);
    e.gone(&p, 1);
    try testing.expect(x.failure.? == error.ConnectionClosed);
    try testing.expectEqualSlices(u16, &.{ 1, 2 }, e.useless[0..e.fails]);
}

test "a connection the server had told to take no more requests stays at a move like any other: its loss is no word against the address" {
    var e: Engine = .{ .early = .none };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const first = try ask(&p, false);
    defer first.drop();
    p.look();
    try located(&p, first, &.{1});
    e.up(&p, 0);
    try testing.expectEqual(.sent, first.stage);
    // The server leaves in an orderly way: its control stream, SETTINGS, and a GOAWAY for every request after the first.
    try e.says(0, "\x00\x04\x00\x07\x01\x04");
    _ = p.drive(e.places[0], e.time);
    try testing.expect(e.places[0].retired);
    try testing.expectEqual(null, first.failure);

    // The client moves, the connection cannot come along, and the network it is left on is gone.
    const woken = e.wakes[0];
    p.stayed(e.places[0]);
    // It was told to go already: no turn is asked for that.
    try testing.expectEqual(woken, e.wakes[0]);
    e.places[0].cause = .lost;
    e.gone(&p, 0);
    try testing.expect(first.failure.? == error.ConnectionClosed);
    try testing.expectEqual(0, e.fails);
}

const more_after = 100 * std.time.ns_per_ms;

fn two(e: *Engine) Pool {
    return .init(gpa, testing.io, e, .{ .connections = 4, .idle = 1 << 40, .per_route = 2, .limits = .{} }, nothing, e, Engine.sign, e);
}

/// The first connection, whose server takes one request at once, with the request that has its stream.
fn fullOne(e: *Engine, p: *Pool) !*Exchange {
    const held = try ask(p, false);
    errdefer held.drop();
    p.look();
    try located(p, held, &.{443});
    e.up(p, 0);
    try testing.expectEqual(.sent, held.stage);
    return held;
}

/// One more that waits for a stream; the connection `i` has had its turn and found none.
fn waitsBehind(e: *Engine, p: *Pool, i: usize) !*Exchange {
    const x = try ask(p, false);
    errdefer x.drop();
    p.look();
    _ = p.drive(e.places[i], e.time);
    try testing.expectEqual(.connected, x.stage);
    return x;
}

fn isOn(x: *const Exchange, pl: *Pool.Place) bool {
    return x.place == @as(?*anyopaque, pl);
}

test "requests that wait for a stream for more_after have one more connection at the same address, and both take requests from then on" {
    var e: Engine = .{ .early = .none, .streams = 1, .rtt = 3 * std.time.ns_per_ms };
    var p = two(&e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    try testing.expectEqual(1, e.paces);
    const began = e.time;
    const second = try ask(&p, false);
    defer second.drop();
    p.look();
    // The turn in which it is found that no stream is there asks for one at the time at which more are made.
    const turn = p.drive(e.places[0], e.time);
    try testing.expectEqual(began + more_after, turn.wait.?);
    e.time = began + more_after - 1;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(1, e.n);
    e.time += 1;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    try testing.expectEqual(443, e.ports[1]);
    // Who waits has a connection as before, and nobody is asked where the server is.
    try testing.expectEqual(.connected, second.stage);
    try testing.expect(!second.wants_addresses);
    // One at a time.
    for (0..3) |_| {
        e.time += 10 * more_after;
        _ = p.drive(e.places[0], e.time);
    }
    try testing.expectEqual(2, e.n);

    const third = try ask(&p, false);
    defer third.drop();
    p.look();
    e.up(&p, 1);
    try testing.expectEqual(.sent, second.stage);
    try testing.expect(isOn(second, e.places[1]));
    try testing.expect(isOn(first, e.places[0]));
    try testing.expectEqual(.connected, third.stage);
    try testing.expectEqual(1, p.counts.beside.load(.monotonic));
    try testing.expectEqual(2, p.counts.open.load(.monotonic));
    try testing.expectEqual(0, e.fails);
    // It serves, so what it measured of the path counts like the first one's.
    try testing.expectEqual(2, e.paces);
    // Two are as many as may be, however long the third waits.
    e.time += 10 * more_after;
    for (0..2) |i| _ = p.drive(e.places[i], e.time);
    try testing.expectEqual(2, e.n);

    // Whichever has a stream takes who waits, and both are asked when somebody comes.
    e.frees(1);
    _ = p.drive(e.places[1], e.time);
    try testing.expectEqual(.sent, third.stage);
    try testing.expect(isOn(third, e.places[1]));
    const woken = e.wakes;
    const fourth = try ask(&p, false);
    defer fourth.drop();
    p.look();
    for (0..2) |i| try testing.expectEqual(woken[i] + 1, e.wakes[i]);
    _ = p.drive(e.places[1], e.time);
    try testing.expectEqual(.connected, fourth.stage);
    e.frees(0);
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(.sent, fourth.stage);
    try testing.expect(isOn(fourth, e.places[0]));
}

test "the connection that takes requests ends: the one beside it is that now, and who waits is not sent to look for another" {
    var e: Engine = .{ .early = .none, .streams = 1 };
    var p = two(&e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    const second = try waitsBehind(&e, &p, 0);
    defer second.drop();
    e.time += more_after;
    _ = p.drive(e.places[0], e.time);
    e.up(&p, 1);
    try testing.expectEqual(.sent, second.stage);
    const third = try waitsBehind(&e, &p, 1);
    defer third.drop();

    e.places[0].cause = .lost;
    try testing.expectEqual(.done, p.drive(e.places[0], e.time));
    e.gone(&p, 0);
    try testing.expectEqual(error.ConnectionClosed, first.failure.?);
    // What the server did with it nobody knows, and nothing had been answered there.
    try testing.expect(first.cut and first.barren);
    try testing.expectEqual(null, second.failure);
    try testing.expectEqual(.connected, third.stage);
    try testing.expect(!third.wants_addresses);
    try testing.expectEqual(2, e.n);
    e.frees(1);
    _ = p.drive(e.places[1], e.time);
    try testing.expect(isOn(third, e.places[1]));
    // Of three such ends in a row none counts against who waits while another connection serves.
    try testing.expectEqual(0, p.origins.items[0].fruitless);

    // It is the only one now, and has one made beside it like any other.
    const fourth = try waitsBehind(&e, &p, 1);
    defer fourth.drop();
    e.time += more_after;
    _ = p.drive(e.places[1], e.time);
    try testing.expectEqual(3, e.n);
    e.up(&p, 2);
    try testing.expect(isOn(fourth, e.places[2]));
    try testing.expectEqual(2, p.counts.beside.load(.monotonic));
}

test "one that does not come up beside the others is no word against the address, and none is tried again until another connection takes the requests" {
    var e: Engine = .{ .early = .none, .streams = 1 };
    var p = two(&e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    const second = try waitsBehind(&e, &p, 0);
    defer second.drop();
    e.time += more_after;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    e.places[1].cause = .unknown;
    e.gone(&p, 1);
    try testing.expectEqual(0, e.fails);
    try testing.expectEqual(null, second.failure);
    try testing.expectEqual(.connected, second.stage);
    try testing.expectEqual(0, p.counts.beside.load(.monotonic));
    // The first turn would begin a wait, and the next one end it.
    for (0..3) |_| {
        e.time += 10 * more_after;
        _ = p.drive(e.places[0], e.time);
    }
    try testing.expectEqual(2, e.n);

    // The connection is gone without a turn in which it could have said so: its request is told all the same.
    e.places[0].cause = .lost;
    e.gone(&p, 0);
    try testing.expectEqual(error.ConnectionClosed, first.failure.?);
    try testing.expect(first.cut);
    try located(&p, second, &.{443});
    try testing.expectEqual(3, e.n);
    e.up(&p, 2);
    try testing.expectEqual(.sent, second.stage);
    const third = try waitsBehind(&e, &p, 2);
    defer third.drop();
    e.time += more_after;
    _ = p.drive(e.places[2], e.time);
    try testing.expectEqual(4, e.n);
}

test "no connection beside another: with per_route 1, where the pool has no room, and for a server that has taken no request" {
    const Case = struct { per_route: u8 = 2, connections: u32 = 4, streams: u16 = 1, leaves: bool = false };
    for ([_]Case{ .{ .per_route = 1 }, .{ .connections = 1 }, .{ .streams = 0 }, .{ .leaves = true } }) |case| {
        var e: Engine = .{ .early = .none, .streams = case.streams };
        var p: Pool = .init(gpa, testing.io, &e, .{ .connections = case.connections, .idle = 1 << 40, .per_route = case.per_route, .limits = .{} }, nothing, &e, Engine.sign, &e);
        defer e.end(&p);
        const first = try ask(&p, false);
        defer first.drop();
        p.look();
        try located(&p, first, &.{443});
        e.up(&p, 0);
        try testing.expectEqual(if (case.streams == 0) exchange.Stage.connected else .sent, first.stage);
        const second = try waitsBehind(&e, &p, 0);
        var waits = true;
        defer if (waits) second.drop();
        // The last case: the connection is full, and nobody waits for it any more.
        if (case.leaves) {
            waits = false;
            second.drop();
            p.look();
        }
        for (0..3) |_| {
            e.time += 10 * more_after;
            _ = p.drive(e.places[0], e.time);
        }
        try testing.expectEqual(1, e.n);
        // Nothing was closed for it, and nobody was told to wait for room.
        try testing.expect(!p.stalled and !e.places[0].retired);
        if (case.leaves) continue;
        try testing.expectEqual(.connected, second.stage);
        try testing.expectEqual(null, second.failure);
    }
}

test "a tunnel that waits for the server's SETTINGS does not wait for a stream: no connection is made for it" {
    var e: Engine = .{ .early = .none };
    var p = two(&e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    const tunnel = try ask(&p, false);
    defer tunnel.drop();
    tunnel.tunnel = true;
    p.look();
    for (0..3) |_| {
        e.time += 10 * more_after;
        _ = p.drive(e.places[0], e.time);
    }
    try testing.expectEqual(.connected, tunnel.stage);
    try testing.expectEqual(1, e.n);
}

test "a request goes to the connection beside the full one when that has a stream, and no third connection is made for it" {
    var e: Engine = .{ .early = .none, .streams = 1 };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 4, .idle = 1 << 40, .per_route = 3, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    const second = try waitsBehind(&e, &p, 0);
    defer second.drop();
    e.time += more_after;
    _ = p.drive(e.places[0], e.time);
    e.up(&p, 1);
    try testing.expect(isOn(second, e.places[1]));
    e.frees(1);
    _ = p.drive(e.places[1], e.time);
    const third = try ask(&p, false);
    defer third.drop();
    p.look();
    // The full one has its turns first, and as far apart as a wait for a stream may last.
    _ = p.drive(e.places[0], e.time);
    e.time += more_after;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    _ = p.drive(e.places[1], e.time);
    try testing.expect(isOn(third, e.places[1]));
}

test "one that was told to go while it was being made beside another serves nobody when it comes up" {
    var e: Engine = .{ .early = .none, .streams = 1 };
    var p = two(&e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    const second = try waitsBehind(&e, &p, 0);
    defer second.drop();
    e.time += more_after;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    // The client has moved, and the attempt could not come along.
    p.stayed(e.places[1]);
    e.pairs[1].completeHandshake();
    p.connected(e.places[1], false, false);
    try testing.expect(!e.places[1].beside);
    try testing.expectEqual(0, p.origins.items[0].beside);
    try testing.expectEqual(0, p.counts.beside.load(.monotonic));
    try testing.expectEqual(.done, p.drive(e.places[1], e.time));
    e.gone(&p, 1);
    try testing.expectEqual(.connected, second.stage);
    try testing.expectEqual(null, second.failure);
}

test "one more connection at an address on trial has a ticket, and one the engine cannot make is not asked for again" {
    {
        var e: Engine = .{ .early = .none, .streams = 1 };
        var p = two(&e);
        defer e.end(&p);
        const first = try ask(&p, false);
        defer first.drop();
        p.look();
        first.trial = true;
        try located(&p, first, &.{ 1, 2 });
        try testing.expect(e.places[0].no_ticket);
        e.up(&p, 0);
        const second = try waitsBehind(&e, &p, 0);
        defer second.drop();
        e.time += more_after;
        _ = p.drive(e.places[0], e.time);
        try testing.expectEqual(2, e.n);
        // Where the first one answers: that address has passed its trial.
        try testing.expectEqual(1, e.ports[1]);
        try testing.expect(e.places[1].extra and !e.places[1].no_ticket);
    }
    {
        var e: Engine = .{ .early = .none, .streams = 1 };
        var p = two(&e);
        defer e.end(&p);
        const first = try fullOne(&e, &p);
        defer first.drop();
        const second = try waitsBehind(&e, &p, 0);
        defer second.drop();
        e.refuse = true;
        for (0..4) |_| {
            e.time += more_after;
            _ = p.drive(e.places[0], e.time);
        }
        try testing.expectEqual(2, e.tries);
        try testing.expectEqual(1, e.n);
        try testing.expectEqual(.connected, second.stage);
        try testing.expectEqual(null, second.failure);
    }
}

test "the wait for a stream counts from when requests last found none: after a moment in which nobody waited it begins anew" {
    var e: Engine = .{ .early = .none, .streams = 1 };
    var p = two(&e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    const second = try waitsBehind(&e, &p, 0);
    // It leaves, and no connection has a turn for that.
    e.time += more_after / 2;
    second.drop();
    p.look();
    e.time += more_after;
    const third = try waitsBehind(&e, &p, 0);
    defer third.drop();
    try testing.expectEqual(1, e.n);
    // A stream comes free and takes it, half the time later: nobody waits.
    e.time += more_after / 2;
    e.frees(0);
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(.sent, third.stage);
    e.time += more_after;
    const fourth = try waitsBehind(&e, &p, 0);
    defer fourth.drop();
    try testing.expectEqual(1, e.n);
    e.time += more_after - 1;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(1, e.n);
    e.time += 1;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
}

test "a wait for a stream ends with what it asked for: a third connection, and the one after a connection that went, have a wait of their own" {
    {
        var e: Engine = .{ .early = .none, .streams = 1 };
        var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 4, .idle = 1 << 40, .per_route = 3, .limits = .{} }, nothing, &e, Engine.sign, &e);
        defer e.end(&p);
        const first = try fullOne(&e, &p);
        defer first.drop();
        const second = try waitsBehind(&e, &p, 0);
        defer second.drop();
        e.time += more_after;
        _ = p.drive(e.places[0], e.time);
        try testing.expectEqual(2, e.n);
        // The second is up before the first has had another turn, and is full with its first request.
        e.time += more_after;
        e.up(&p, 1);
        const third = try waitsBehind(&e, &p, 1);
        defer third.drop();
        _ = p.drive(e.places[0], e.time);
        try testing.expectEqual(2, e.n);
        e.time += more_after - 1;
        for (0..2) |i| _ = p.drive(e.places[i], e.time);
        try testing.expectEqual(2, e.n);
        // Either of the two that are full sees that the time has come.
        e.time += 1;
        _ = p.drive(e.places[1], e.time);
        try testing.expectEqual(3, e.n);
        // The first one ends: one of the two beside it has its part, and the other stays where it is.
        e.up(&p, 2);
        try testing.expectEqual(2, p.origins.items[0].beside);
        e.places[0].cause = .lost;
        try testing.expectEqual(.done, p.drive(e.places[0], e.time));
        e.gone(&p, 0);
        try testing.expectEqual(1, p.origins.items[0].beside);
        // Which one of them is the pool's business.
        for (e.places[1..3]) |pl| try testing.expect(pl.beside == (p.origins.items[0].current != pl));
    }
    {
        var e: Engine = .{ .early = .none, .streams = 1 };
        var p = two(&e);
        defer e.end(&p);
        const first = try fullOne(&e, &p);
        defer first.drop();
        const second = try waitsBehind(&e, &p, 0);
        defer second.drop();
        // The connection is lost before more were due, and the next one is up long after.
        e.time += more_after / 2;
        e.places[0].cause = .lost;
        try testing.expectEqual(.done, p.drive(e.places[0], e.time));
        e.gone(&p, 0);
        try located(&p, second, &.{443});
        e.time += 10 * more_after;
        e.up(&p, 1);
        try testing.expectEqual(.sent, second.stage);
        const third = try waitsBehind(&e, &p, 1);
        defer third.drop();
        try testing.expectEqual(2, e.n);
        e.time += more_after - 1;
        _ = p.drive(e.places[1], e.time);
        try testing.expectEqual(2, e.n);
        e.time += 1;
        _ = p.drive(e.places[1], e.time);
        try testing.expectEqual(3, e.n);
    }
}

test "the connections to another server are nobody's here: one beside with a free stream there is none for who waits, and none that takes over" {
    var e: Engine = .{ .early = .none, .streams = 1 };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 4, .idle = 1 << 40, .per_route = 3, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    // Two connections for each of two servers, and a request on each. The other server's come first in the pool.
    var held: [4]*Exchange = undefined;
    var n: usize = 0;
    defer for (held[0..n]) |x| x.drop();
    for ([_][]const u8{ "b:443>b:443", "a:443>a:443" }) |key| {
        const i = n;
        held[n] = try askAt(&p, key, false);
        n += 1;
        p.look();
        try located(&p, held[i], &.{443});
        e.up(&p, i);
        held[n] = try askAt(&p, key, false);
        n += 1;
        p.look();
        _ = p.drive(e.places[i], e.time);
        e.time += more_after;
        _ = p.drive(e.places[i], e.time);
        e.up(&p, i + 1);
        try testing.expect(isOn(held[i + 1], e.places[i + 1]));
    }
    try testing.expectEqual(4, e.n);
    const b = e.places[0].origin;
    const a = e.places[2].origin;
    try testing.expect(a != b and a.beside == 1 and b.beside == 1);

    // The other server has a stream free; those who wait here are not helped by that.
    e.frees(1);
    _ = p.drive(e.places[1], e.time);
    const waits = try waitsBehind(&e, &p, 2);
    defer waits.drop();
    _ = p.drive(e.places[3], e.time);
    try testing.expectEqual(.connected, waits.stage);
    try testing.expectEqual(e.time + more_after, p.drive(e.places[2], e.time).wait.?);

    e.places[2].cause = .lost;
    try testing.expectEqual(.done, p.drive(e.places[2], e.time));
    e.gone(&p, 2);
    try testing.expect(a.current == e.places[3] and a.beside == 0);
    try testing.expect(b.current == e.places[0] and b.beside == 1 and e.places[1].beside);
}

test "the connection ends while one is being made beside it: who waits is told that one is being made, and that one takes the requests" {
    var e: Engine = .{ .early = .none, .streams = 1 };
    var p = two(&e);
    defer e.end(&p);
    const first = try fullOne(&e, &p);
    defer first.drop();
    const second = try waitsBehind(&e, &p, 0);
    defer second.drop();
    e.time += more_after;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    e.places[0].cause = .lost;
    try testing.expectEqual(.done, p.drive(e.places[0], e.time));
    e.gone(&p, 0);
    try testing.expectEqual(.dialing, second.stage);
    try testing.expectEqual(2, e.n);
    e.serves = 0;
    e.up(&p, 1);
    try testing.expectEqual(.sent, second.stage);
    // It is the connection of that place like any first one, and says where it is.
    try testing.expectEqual(443, e.serves);
    try testing.expectEqual(0, p.counts.beside.load(.monotonic));
    try testing.expect(p.origins.items[0].current == e.places[1]);
}

test "two that take requests stay at a move: the first leaves them to the other, and after both the next request has a new connection" {
    for ([_][2]usize{ .{ 0, 1 }, .{ 1, 0 } }) |order| {
        var e: Engine = .{ .early = .none, .streams = 1 };
        var p = two(&e);
        defer e.end(&p);
        const first = try fullOne(&e, &p);
        defer first.drop();
        const second = try waitsBehind(&e, &p, 0);
        defer second.drop();
        e.time += more_after;
        _ = p.drive(e.places[0], e.time);
        e.up(&p, 1);
        const third = try waitsBehind(&e, &p, 1);
        defer third.drop();

        const woken = e.wakes[1];
        p.stayed(e.places[order[0]]);
        // The one that takes the requests from now on is asked for a turn.
        if (order[0] == 0) try testing.expectEqual(woken + 1, e.wakes[1]);
        try testing.expectEqual(.connected, third.stage);
        try testing.expect(p.origins.items[0].current == e.places[order[1]]);
        try testing.expectEqual(0, p.origins.items[0].beside);
        p.stayed(e.places[order[1]]);
        try testing.expectEqual(.queued, third.stage);
        try located(&p, third, &.{443});
        try testing.expectEqual(3, e.n);
        // What they had goes on where they are.
        try testing.expectEqual(null, first.failure);
        try testing.expectEqual(null, second.failure);
    }
}

test "what a round trip takes is said when a connection that serves comes up, and at the end of one that answered and did not stay behind" {
    const ms = std.time.ns_per_ms;
    var e: Engine = .{ .early = .none, .rtt = 5 * ms };
    var p: Pool = .init(gpa, testing.io, &e, .{ .connections = 8, .idle = 1 << 40, .limits = .{} }, nothing, &e, Engine.sign, &e);
    defer e.end(&p);
    const first = try ask(&p, false);
    defer first.drop();
    p.look();
    try located(&p, first, &.{ 1, 2 });
    e.time += 250 * ms;
    _ = p.drive(e.places[0], e.time);
    try testing.expectEqual(2, e.n);
    e.up(&p, 0);
    try testing.expectEqual(1, e.paces);
    try testing.expectEqual(5 * ms, e.paced.?);
    // One that came second serves nobody, and one that ends without an answer has measured nothing worth more.
    e.rtt = 6 * ms;
    e.pairs[1].completeHandshake();
    p.connected(e.places[1], false, false);
    try testing.expectEqual(.done, p.drive(e.places[1], e.time));
    e.gone(&p, 1);
    e.places[0].cause = .lost;
    try testing.expectEqual(.done, p.drive(e.places[0], e.time));
    e.gone(&p, 0);
    try testing.expectEqual(1, e.paces);

    const second = try ask(&p, false);
    defer second.drop();
    p.look();
    try located(&p, second, &.{1});
    e.up(&p, 2);
    try testing.expectEqual(2, e.paces);
    e.places[2].answered = true;
    e.rtt = 7 * ms;
    e.places[2].cause = .lost;
    try testing.expectEqual(.done, p.drive(e.places[2], e.time));
    try testing.expectEqual(3, e.paces);
    try testing.expectEqual(7 * ms, e.paced.?);
    e.gone(&p, 2);

    // On a network the client has left the past is no measure, and a path nothing was measured on has none.
    const third = try ask(&p, false);
    defer third.drop();
    p.look();
    try located(&p, third, &.{1});
    e.rtt = null;
    e.up(&p, 3);
    try testing.expectEqual(3, e.paces);
    e.rtt = 8 * ms;
    e.places[3].answered = true;
    p.stayed(e.places[3]);
    e.places[3].cause = .lost;
    try testing.expectEqual(.done, p.drive(e.places[3], e.time));
    try testing.expectEqual(3, e.paces);
}

/// One connection over a transport that has datagrams.
const Lone = struct {
    pair: StreamsTransport.Pair = undefined,
    place: *Wide.Place = undefined,

    const Wide = pool.Pool(Lone);
    pub const Carrier = StreamsTransport;
    pub const Link = Engine.Link;

    pub fn connect(e: *Lone, place: *Wide.Place, _: exchange.Address) pool.ConnectError!void {
        place.carrier = e.pair.client;
        place.carrier.datagram_max = 100;
        place.link = .{};
        e.place = place;
    }

    pub fn now(_: *Lone) u64 {
        return 1;
    }

    pub fn roundTrip(_: *Lone, _: *const Wide.Place) ?u64 {
        return null;
    }

    /// Moves what is on its way between the two ends.
    fn cross(e: *Lone) void {
        e.pair.client = e.place.carrier;
        while (e.pair.step()) {}
        e.place.carrier = e.pair.client;
    }
};

/// A tunnel with datagrams over `Lone`: its request is sent, and the server has said that it takes them.
const Tunnel = struct {
    e: Lone = .{},
    p: Lone.Wide = undefined,
    x: *Exchange = undefined,

    /// In place: the pool keeps the address of the engine.
    fn init(t: *Tunnel, bounds: @import("datagram.zig").Options) !void {
        const e = &t.e;
        try e.pair.init(gpa, 0, .{});
        errdefer e.pair.deinit();
        t.p = .init(gpa, testing.io, e, .{ .connections = 1, .idle = 1 << 40, .limits = .{ .datagrams = true } }, nothing, e, deaf, e);
        errdefer t.p.finish();
        const fields = try gpa.dupe(@typeInfo(@FieldType(Exchange, "fields")).pointer.child, &.{
            .{ .name = ":method", .value = "CONNECT" },
            .{ .name = ":protocol", .value = "chat" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = "a" },
            .{ .name = ":path", .value = "/" },
        });
        const x = try gpa.create(Exchange);
        x.* = .{
            .gpa = gpa,
            .io = testing.io,
            .route = .{ .key = "a:443>a:443", .name_len = 1, .name_port = 443, .port = 443 },
            .fields = fields,
            .early_ok = false,
            .tunnel = true,
            .has_body = true,
            .datagrams = bounds,
        };
        t.x = x;
        try testing.expect(x.submit(&t.p.mailbox));
        errdefer x.drop();
        t.p.look();
        try located(&t.p, x, &.{443});
        errdefer {
            e.pair.client = e.place.carrier;
            t.p.gone(e.place);
        }
        t.p.connected(e.place, false, false);
        // The server takes extended CONNECT and datagrams.
        const control = try e.pair.server.openStream(.uni);
        _ = try e.pair.server.write(control, "\x00\x04\x04\x08\x01\x33\x01");
        e.cross();
        _ = t.p.drive(e.place, 1);
        try testing.expectEqual(.sent, x.stage);
    }

    fn deinit(t: *Tunnel) void {
        t.x.drop();
        t.e.pair.client = t.e.place.carrier;
        t.p.gone(t.e.place);
        t.p.finish();
        t.e.pair.deinit();
    }
};

test "datagrams the transport has no room for go in the next turn, in their order" {
    var t: Tunnel = .{};
    try t.init(.{});
    defer t.deinit();
    const e = &t.e;
    const p = &t.p;
    const x = t.x;

    const d = x.datagramHandle().?;
    const q = &e.place.carrier;
    q.datagram_room = 1;
    for ([_][]const u8{ "1st", "2nd", "3rd" }) |m| try d.send(m);
    p.look();
    for (1..4) |n| {
        _ = p.drive(e.place, 1);
        try testing.expectEqual(n, q.datagrams_sent);
        try testing.expectEqualStrings(([_][]const u8{ "\x001st", "\x002nd", "\x003rd" })[n - 1], q.datagram_out[0..q.datagram_out_len]);
        q.datagram_room = 1;
    }
    _ = p.drive(e.place, 1);
    try testing.expectEqual(3, q.datagrams_sent);
}

const Heard = struct {
    log: [32]u8 = undefined,
    len: usize = 0,

    fn call(ctx: ?*anyopaque, payload: []const u8) void {
        const h: *Heard = @ptrCast(@alignCast(ctx.?));
        @memcpy(h.log[h.len..][0..payload.len], payload);
        h.log[h.len + payload.len] = '|';
        h.len += payload.len + 1;
    }
};

test "a caller that listens is told what was queued inside the call and what comes after it by the owner; a datagram before the response is kept like any other" {
    var t: Tunnel = .{};
    try t.init(.{});
    defer t.deinit();
    const x = t.x;
    const d = x.datagramHandle().?;
    const q = &t.e.place.carrier;
    // The server has not answered yet: its datagrams may overtake the head of its response.
    try testing.expectEqual(.sent, x.stage);
    q.datagrams_in = &.{ "\x00a", "\x00bc" };
    _ = t.p.drive(t.e.place, 1);
    try testing.expectEqual(2, x.datagrams_in.len());
    var heard: Heard = .{};
    d.listen(.{ .ctx = &heard, .call = Heard.call });
    try testing.expectEqualStrings("a|bc|", heard.log[0..heard.len]);
    try testing.expectEqual(0, x.datagrams_in.len());
    q.datagrams_in = &.{"\x00d"};
    _ = t.p.drive(t.e.place, 1);
    try testing.expectEqualStrings("a|bc|d|", heard.log[0..heard.len]);
    try testing.expectEqual(0, x.datagrams_in.len());
    // Nobody listens: the queue has what comes.
    d.listen(null);
    q.datagrams_in = &.{"\x00ef"};
    _ = t.p.drive(t.e.place, 1);
    try testing.expectEqualStrings("a|bc|d|", heard.log[0..heard.len]);
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("ef", (try d.tryReceive(&buf)).?);
}

fn sendWaiting(x: *Exchange, result: *?anyerror) void {
    result.* = if (x.datagramHandle().?.sendBy("2nd", 60_000)) |_| null else |err| err;
}

test "a caller that waits for room in a full queue is woken when the owner has taken a datagram out" {
    var t: Tunnel = .{};
    try t.init(.{ .queue = 1 });
    defer t.deinit();
    const x = t.x;
    const q = &t.e.place.carrier;
    // The transport takes none: the first stays where it is, turn after turn.
    q.datagram_room = 0;
    try x.datagramHandle().?.send("1st");
    t.p.look();
    _ = t.p.drive(t.e.place, 1);
    try testing.expectEqual(0, q.datagrams_sent);
    try testing.expectEqual(1, x.datagrams_out.len());

    var result: ?anyerror = error.NotRun;
    const caller = try std.Thread.spawn(.{}, sendWaiting, .{ x, &result });
    // Until it sleeps, with its wish noted.
    while (true) {
        x.acquire();
        const asleep = x.parked and x.datagrams_full;
        x.release();
        if (asleep) break;
        std.Thread.yield() catch {};
    }
    // A turn without room changes nothing for it.
    _ = t.p.drive(t.e.place, 1);
    x.acquire();
    try testing.expect(x.parked and x.datagrams_full);
    x.release();
    // With room the first goes, and the caller has its place: no minute passes.
    q.datagram_room = 1;
    _ = t.p.drive(t.e.place, 1);
    caller.join();
    try testing.expectEqual(null, result);
    try testing.expectEqualStrings("\x001st", q.datagram_out[0..q.datagram_out_len]);
    try testing.expect(!x.datagrams_full);
    try testing.expectEqual(1, x.datagrams_out.len());
    q.datagram_room = 1;
    t.p.look();
    _ = t.p.drive(t.e.place, 1);
    try testing.expectEqualStrings("\x002nd", q.datagram_out[0..q.datagram_out_len]);
    try testing.expectEqual(2, q.datagrams_sent);
}
