// SPDX-License-Identifier: MIT

//! `sessions.zig`, which is compiled only with DNS over TLS or DNS over QUIC. Its tests are here so that a build
//! without both still counts them: skipped, not absent.

const std = @import("std");
const testing = std.testing;
const Resolver = @import("Resolver.zig");

const enabled = Resolver.dot_enabled or Resolver.doq_enabled;
const sessions = if (enabled) @import("sessions.zig") else void;
const net = std.Io.net;

test "Sessions: ready says whether a ticket waits, for the kind it was made for, and each kind drops only its own" {
    if (!enabled) return error.SkipZigTest;
    const Sessions = sessions.Sessions;
    const Kind = sessions.Kind;
    const io = testing.io;
    const s = try testing.allocator.create(Sessions);
    defer testing.allocator.destroy(s);
    inline for (.{ Kind.tcp, Kind.quic }) |kind| {
        const other: Kind = if (kind == .tcp) .quic else .tcp;
        s.init(io, kind);
        defer s.deinit();
        try testing.expect(s.cache.offer_once);
        try testing.expect(!s.ready("a"));
        // Reserved by a handshake: not yet a ticket.
        const e = s.cache.reserveKind(kind, "a").?;
        try testing.expect(!s.ready("a"));
        e.usable = true;
        try testing.expect(s.ready("a"));
        try testing.expect(!s.ready("b"));
        // A session of the other kind under the same name is not this transport's.
        const x = s.cache.reserveKind(other, "c").?;
        x.usable = true;
        try testing.expect(!s.ready("c"));

        // A server not seen before: the name's session of this kind goes, the other kind's stays.
        const remote: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 853 } };
        _ = s.cache.reserveKind(kind, "c").?;
        s.sameWay(io, &remote, "c");
        try testing.expect(s.cache.findKind(kind, "c") == null);
        try testing.expect(s.cache.findKind(other, "c") != null);
        try testing.expect(s.ready("a"));
    }
}

test "Sessions: a session stays while its server is reached from the address it was last reached from, and four servers are remembered" {
    if (!enabled) return error.SkipZigTest;
    const Sessions = sessions.Sessions;
    const capacity_plus = Sessions.capacity + 1;
    const io = testing.io;
    const s = try testing.allocator.create(Sessions);
    defer testing.allocator.destroy(s);
    s.init(io, .quic);
    defer s.deinit();
    try testing.expect(s.cache.offer_once);

    var remotes: [capacity_plus]net.IpAddress = undefined;
    for (&remotes, 1..) |*r, i| r.* = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, @intCast(i) }, .port = 853 } };
    // Where no local address can be told (no loopback in a sandbox), nothing here can be either.
    const here = sessions.localFor(io, &remotes[0]) orelse return error.SkipZigTest;
    try testing.expectEqual(@as(u16, 0), here.getPort());

    const there: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 0 } };
    try testing.expect(Sessions.sameLocal(here, here));
    try testing.expect(!Sessions.sameLocal(here, there));
    try testing.expect(!Sessions.sameLocal(here, null));
    try testing.expect(!Sessions.sameLocal(null, here));
    try testing.expect(!Sessions.sameLocal(null, null));

    const Held = struct {
        fn hold(x: *Sessions, name: []const u8) void {
            _ = x.cache.reserveKind(.quic, name).?;
        }
        fn held(x: *Sessions, name: []const u8) bool {
            return x.cache.findKind(.quic, name) != null;
        }
    };
    // A server seen for the first time: a session under its name came some other way.
    Held.hold(s, "a");
    s.sameWay(io, &remotes[0], "a");
    try testing.expect(!Held.held(s, "a"));
    // Seen before, from here: it stays, and so does one of another name.
    Held.hold(s, "a");
    Held.hold(s, "b");
    s.sameWay(io, &remotes[0], "a");
    try testing.expect(Held.held(s, "a"));
    try testing.expect(Held.held(s, "b"));
    // The same address under another port is another server.
    var other_port = remotes[0];
    other_port.setPort(8853);
    s.sameWay(io, &other_port, "a");
    try testing.expect(!Held.held(s, "a"));
    try testing.expect(Held.held(s, "b"));
    s.ways[1] = null;
    s.ways_next = 1;

    // Last reached from elsewhere, or from nowhere that could be told: dropped, and here is what is remembered.
    const elsewhere: [2]?net.IpAddress = .{ .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 0 } }, null };
    for (elsewhere) |local| {
        Held.hold(s, "a");
        s.ways[0].?.local = local;
        s.sameWay(io, &remotes[0], "a");
        try testing.expect(!Held.held(s, "a"));
        try testing.expect(s.ways[0].?.local.?.eql(&here));
        Held.hold(s, "a");
        s.sameWay(io, &remotes[0], "a");
        try testing.expect(Held.held(s, "a"));
    }

    // Three more servers fill the table; the fifth takes the place of the first, and only of the first.
    for (remotes[1..capacity_plus]) |*r| s.sameWay(io, r, "a");
    try testing.expect(!s.ways[0].?.remote.eql(&remotes[0]));
    try testing.expect(s.ways[0].?.remote.eql(&remotes[Sessions.capacity]));
    for (1..Sessions.capacity) |i| try testing.expect(s.ways[i].?.remote.eql(&remotes[i]));
    Held.hold(s, "a");
    s.sameWay(io, &remotes[1], "a");
    try testing.expect(Held.held(s, "a"));
    s.sameWay(io, &remotes[0], "a");
    try testing.expect(!Held.held(s, "a"));
    // Which took the place of the second.
    try testing.expect(s.ways[1].?.remote.eql(&remotes[0]));
}
