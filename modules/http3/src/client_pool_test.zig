// SPDX-License-Identifier: MIT

//! `client_pool.zig` without threads or sockets, over an engine that does nothing by itself: for orders of events that a
//! real one brings about only now and then.

const std = @import("std");
const testing = std.testing;
const exchange = @import("client_exchange.zig");
const pool = @import("client_pool.zig");
const SocketModel = @import("socket_model.zig").SocketModel;
const Exchange = exchange.Exchange;

const gpa = testing.allocator;
const Pool = pool.Pool(Engine);

const Engine = struct {
    time: u64 = 1,
    early: @FieldType(SocketModel.Config, "early_data"),
    closing: bool = false,
    pairs: [4]SocketModel.Pair = undefined,
    places: [4]*Pool.Place = undefined,
    n: usize = 0,

    pub const Carrier = SocketModel;

    /// The test itself decides whose turn it is.
    pub const Link = struct {
        pub fn wake(_: *const Link) void {}
    };

    pub fn connect(e: *Engine, place: *Pool.Place, _: exchange.Address) pool.ConnectError!void {
        if (e.closing) return error.Closing;
        const pair = &e.pairs[e.n];
        try pair.init(gpa, 0, .{ .early_data = e.early, .luck = false });
        // The other end is never looked at, so a copy will do.
        place.carrier = pair.client;
        place.link = .{};
        e.places[e.n] = place;
        e.n += 1;
    }

    pub fn now(e: *Engine) u64 {
        return e.time;
    }
};

fn nothing(_: *anyopaque) void {}
fn deaf(_: *anyopaque, _: *const exchange.Route, _: exchange.Sign) void {}

/// A GET that is in the mailbox.
fn ask(p: *Pool, early_ok: bool) !*Exchange {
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
        .route = .{ .key = "a:443>a:443", .name_len = 1, .name_port = 443, .port = 443 },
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
        defer {
            e.closing = true;
            for (e.places[0..e.n], e.pairs[0..e.n]) |pl, *pair| {
                p.gone(pl);
                pair.deinit();
            }
            p.finish();
        }
        const first = try ask(&p, true);
        defer first.drop();
        p.look();
        try testing.expect(first.wants_addresses);
        first.acquire();
        first.addresses[0..3].* = @splat(.{ .ip4 = .loopback(443) });
        first.address_count = 3;
        first.resolved = true;
        first.poke();
        first.release();
        p.look();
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
