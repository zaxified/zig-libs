// SPDX-License-Identifier: MIT

//! qlog between two real ends: what is told, that the file parses, and that no content gets in.

const std = @import("std");
const testing = std.testing;
const quic = @import("root.zig");
const real = @import("sim/real.zig");
const duo = @import("sim/duo.zig");
const qlog = @import("qlog.zig");
const Duo = duo.Duo;
const ms = duo.ms;
const Setup = real.Setup;
const World = real.World;

/// Both ends write to one file each.
const Files = struct {
    buf: [2][256 * 1024]u8 = undefined,
    out: [2]std.Io.Writer = undefined,
    writers: [2]qlog.Writer = undefined,

    fn init(f: *Files) void {
        for (&f.out, &f.buf, &f.writers) |*o, *b, *w| {
            o.* = .fixed(b);
            w.* = .init(o);
        }
    }

    fn text(f: *const Files, side: u1) []const u8 {
        return f.out[side].buffered();
    }
};

/// Every record is one JSON value, and the records of one name can be counted.
fn parse(gpa: std.mem.Allocator, file: []const u8, name: []const u8) !usize {
    var records = std.mem.splitScalar(u8, file, 0x1e);
    try testing.expectEqualStrings("", records.first());
    var header = true;
    var found: usize = 0;
    while (records.next()) |r| {
        try testing.expect(std.mem.endsWith(u8, r, "\n"));
        var v = try std.json.parseFromSlice(std.json.Value, gpa, r, .{});
        defer v.deinit();
        const top = v.value.object;
        if (header) {
            header = false;
            try testing.expectEqualStrings("0.3", top.get("qlog_version").?.string);
            try testing.expectEqualStrings("JSON-SEQ", top.get("qlog_format").?.string);
            continue;
        }
        try testing.expect(top.get("group_id") != null and top.get("time") != null and top.get("data").?.object.count() != 0);
        if (std.mem.eql(u8, top.get("name").?.string, name)) found += 1;
    }
    return found;
}

test "qlog: both ends tell the handshake, packets, parameters, metrics and the close, and no content" {
    const gpa = testing.allocator;
    const w: *World = try .create(gpa);
    defer w.destroy();
    const files = try gpa.create(Files);
    defer gpa.destroy(files);
    files.init();
    var client: Setup = .{ .world = w, .config = .{ .max_datagram = 1200, .datagrams = .{ .max_frame_size = 1200 } } };
    var server = client;
    client.config.qlog = files.writers[0].sink();
    server.config.qlog = files.writers[1].sink();
    const d = try gpa.create(Duo);
    defer gpa.destroy(d);
    try d.init(gpa, .{ .client = client, .server = server });
    defer d.deinit();
    try d.connect();
    try d.server().sendNewToken("a token");
    const id = try d.client().openStream(.bidi);
    const secret = "stream-octets-nobody-may-log";
    _ = try d.client().write(id, secret);
    try d.client().sendDatagram("datagram-octets-nobody-may-log");
    try d.settle();
    // A lost packet with data.
    _ = try d.client().write(id, secret);
    _ = try d.send(0);
    d.lose(1);
    try d.wait(2_000 * ms);
    d.client().close(7, "bye \"now\"\x01\xff");
    try d.wait(2_000 * ms);

    for ([_]u1{ 0, 1 }) |side| {
        const file = files.text(side);
        try testing.expect(!files.writers[side].failed);
        try testing.expectEqual(@as(usize, 1), try parse(gpa, file, "transport:connection_started"));
        try testing.expectEqual(@as(usize, 2), try parse(gpa, file, "transport:parameters_set"));
        try testing.expectEqual(@as(usize, 1), try parse(gpa, file, "transport:connection_closed"));
        for ([_][]const u8{ "transport:packet_sent", "transport:packet_received", "recovery:metrics_updated", "connectivity:connection_state_updated" }) |name|
            try testing.expect(try parse(gpa, file, name) > 1);
        try testing.expect(std.mem.find(u8, file, "nobody-may-log") == null);
        try testing.expect(std.mem.find(u8, file, "stateless_reset_token") == null);
        for ([_][]const u8{ "\"frame_type\":\"stream\"", "\"frame_type\":\"datagram\"", "\"frame_type\":\"crypto\"", "\"frame_type\":\"ack\"", "\"frame_type\":\"connection_close\"", "\"new\":\"handshake_confirmed\"", "\"packet_type\":\"initial\"", "\"packet_type\":\"1RTT\"" }) |s|
            try testing.expect(std.mem.find(u8, file, s) != null);
        // The reason is the peer's to choose: escaped, never raw.
        try testing.expect(std.mem.find(u8, file, "bye \\\"now\\\"\\u0001\\u00ff") != null);
    }
    try testing.expect(try parse(gpa, files.text(0), "recovery:packet_lost") >= 1);
    // The server's NEW_TOKEN is there as a length, its octets are not.
    try testing.expect(std.mem.find(u8, files.text(1), "\"frame_type\":\"new_token\",\"token\":{\"raw\":{\"length\":7}}") != null);
    try testing.expect(std.mem.find(u8, files.text(1), "a token") == null);
}

test "qlog: every end of a connection is told, with whose code it was" {
    const Closes = struct {
        n: usize = 0,
        space: qlog.Closing = undefined,
        fn take(ctx: ?*anyopaque, _: *const qlog.Origin, ev: *const qlog.Event) void {
            const x: *@This() = @ptrCast(@alignCast(ctx.?));
            if (ev.* == .connection_closed) {
                x.n += 1;
                x.space = ev.connection_closed;
            }
        }
    };
    const gpa = testing.allocator;
    const w: *World = try .create(gpa);
    defer w.destroy();
    const d = try gpa.create(Duo);
    defer gpa.destroy(d);
    for ([_]bool{ true, false }) |by_application| {
        var seen: Closes = .{};
        var client: Setup = .{ .world = w };
        client.config.qlog = .{ .ctx = &seen, .event = Closes.take };
        try d.init(gpa, .{ .client = client, .server = .{ .world = w } });
        defer d.deinit();
        try d.connect();
        if (by_application) {
            d.client().close(7, "");
        } else {
            // Nothing is heard until the idle timeout.
            d.client().handleTimeout(d.now + 100_000 * ms);
        }
        try testing.expectEqual(@as(usize, 1), seen.n);
        if (by_application) {
            try testing.expectEqual(.application, seen.space.space);
            try testing.expectEqual(@as(u64, 7), seen.space.code);
            try testing.expect(seen.space.initiator.? == .local);
        } else {
            try testing.expectEqual(.idle_timeout, seen.space.trigger);
            try testing.expect(seen.space.initiator == null);
        }
    }
    // What the network said about a client that has heard nothing: no code, and neither end chose it.
    var seen: Closes = .{};
    var client: Setup = .{ .world = w };
    client.config.qlog = .{ .ctx = &seen, .event = Closes.take };
    try d.init(gpa, .{ .client = client, .server = .{ .world = w } });
    defer d.deinit();
    try testing.expect(d.client().peerUnreachable());
    try testing.expectEqual(@as(usize, 1), seen.n);
    try testing.expectEqual(.peer_unreachable, seen.space.trigger);
    try testing.expect(seen.space.initiator == null);
}

test "qlog: a sink that cannot write stops, and the connection goes on" {
    const gpa = testing.allocator;
    const w: *World = try .create(gpa);
    defer w.destroy();
    var small: [100]u8 = undefined;
    var out: std.Io.Writer = .fixed(&small);
    var writer: qlog.Writer = .init(&out);
    var client: Setup = .{ .world = w };
    client.config.qlog = writer.sink();
    const d = try gpa.create(Duo);
    defer gpa.destroy(d);
    try d.init(gpa, .{ .client = client, .server = .{ .world = w } });
    defer d.deinit();
    try d.connect();
    try testing.expect(writer.failed);
}

test "qlog: a packet with more frames than are told says how many are left out" {
    const Count = struct {
        frames: usize = 0,
        omitted: usize = 0,
        fn take(ctx: ?*anyopaque, _: *const qlog.Origin, ev: *const qlog.Event) void {
            const c: *@This() = @ptrCast(@alignCast(ctx.?));
            c.frames = ev.packet_received.frames.len;
            c.omitted = ev.packet_received.frames_omitted;
        }
    };
    var count: Count = .{};
    const sink: qlog.Sink = .{ .ctx = &count, .event = Count.take };
    const pings: [100]u8 = @splat(0x01);
    qlog.tellPacket(&sink, &.{ .odcid = .{}, .side = .client, .now = 0 }, false, .one_rtt, 1, 120, &pings);
    try testing.expectEqual(@as(usize, qlog.max_frames), count.frames);
    try testing.expectEqual(@as(usize, 100 - qlog.max_frames), count.omitted);
}

test "qlog: a sink never sees a stateless reset token" {
    const Seen = struct {
        parameters: usize = 0,
        tokens: usize = 0,
        fn take(ctx: ?*anyopaque, _: *const qlog.Origin, ev: *const qlog.Event) void {
            const x: *@This() = @ptrCast(@alignCast(ctx.?));
            if (ev.* != .parameters_set) return;
            x.parameters += 1;
            const p = ev.parameters_set.parameters;
            if (p.stateless_reset_token != null or p.preferred_address != null) x.tokens += 1;
        }
    };
    var seen: [2]Seen = .{ .{}, .{} };
    const gpa = testing.allocator;
    const w: *World = try .create(gpa);
    defer w.destroy();
    var client: Setup = .{ .world = w };
    var server = client;
    client.config.qlog = .{ .ctx = &seen[0], .event = Seen.take };
    server.config.qlog = .{ .ctx = &seen[1], .event = Seen.take };
    const d = try gpa.create(Duo);
    defer gpa.destroy(d);
    try d.init(gpa, .{ .client = client, .server = server });
    defer d.deinit();
    try d.connect();
    // The server has a token (the client's copy of its parameters holds it), and neither sink is told.
    try testing.expect(d.client().remote_ids.first().?.token != null);
    for (seen) |x| {
        try testing.expectEqual(@as(usize, 2), x.parameters);
        try testing.expectEqual(@as(usize, 0), x.tokens);
    }
}
