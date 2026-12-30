// SPDX-License-Identifier: MIT

//! Transport parameters: defaults, limits of §18.2 and RFC 9368, duplicates, who may send what,
//! greasing.

const std = @import("std");
const testing = std.testing;
const tp = @import("transport_params.zig");
const types = @import("types.zig");
const Parameters = tp.Parameters;

fn refuses(err: tp.Error, bytes: []const u8, sender: types.Side) !void {
    try testing.expectError(err, tp.parse(bytes, sender));
}

test "an empty extension is all defaults, and all defaults write nothing" {
    const p = try tp.parse("", .client);
    try testing.expectEqualDeep(Parameters{}, p);
    try testing.expectEqual(@as(u62, 65527), p.max_udp_payload_size);
    try testing.expectEqual(@as(u62, 3), p.ack_delay_exponent);
    try testing.expectEqual(@as(u62, 25), p.max_ack_delay_ms);
    try testing.expectEqual(@as(u62, 2), p.active_connection_id_limit);
    var out: [8]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), try tp.write(&out, &p, .server, null));
    try testing.expectEqual(@as(usize, 0), tp.encodedLen(&p, null));
}

test "limits, on both sides of each" {
    // max_udp_payload_size 1200, ack_delay_exponent 20, max_ack_delay 2^14-1, cid limit 2.
    _ = try tp.parse(&.{ 0x03, 2, 0x44, 0xb0 }, .client);
    try refuses(error.BadValue, &.{ 0x03, 2, 0x44, 0xaf }, .client);
    _ = try tp.parse(&.{ 0x0a, 1, 20 }, .client);
    try refuses(error.BadValue, &.{ 0x0a, 1, 21 }, .client);
    _ = try tp.parse(&.{ 0x0b, 2, 0x7f, 0xff }, .client);
    try refuses(error.BadValue, &.{ 0x0b, 4, 0x80, 0, 0x40, 0 }, .client);
    _ = try tp.parse(&.{ 0x0e, 1, 2 }, .client);
    try refuses(error.BadValue, &.{ 0x0e, 1, 1 }, .client);
    for ([_]u8{ 0x08, 0x09 }) |id| {
        _ = try tp.parse(&.{ id, 8, 0xd0, 0, 0, 0, 0, 0, 0, 0 }, .client);
        try refuses(error.BadValue, &.{ id, 8, 0xd0, 0, 0, 0, 0, 0, 0, 1 }, .client);
    }
    // An integer that is not exactly the value, or empty.
    try refuses(error.BadValue, &.{ 0x04, 2, 0, 0 }, .client);
    try refuses(error.Truncated, &.{ 0x04, 0 }, .client);
    try refuses(error.Truncated, &.{ 0x04, 1, 0x40 }, .client);
    try refuses(error.Truncated, &.{ 0x04, 2, 1 }, .client);
    try refuses(error.Truncated, &.{0x04}, .client);
    // Flags carry no value.
    try refuses(error.BadValue, &.{ 0x0c, 1, 0 }, .client);
    try refuses(error.BadValue, &.{ 0x6a, 0xb2, 1, 0 }, .client);
    try testing.expect((try tp.parse(&.{ 0x6a, 0xb2, 0 }, .client)).grease_quic_bit);
    // Connection IDs of 0 to 20 octets.
    var cid: [23]u8 = @splat(0);
    cid[0] = 0x0f;
    cid[1] = 20;
    _ = try tp.parse(cid[0..22], .client);
    cid[1] = 21;
    try refuses(error.BadValue, cid[0..23], .client);
    cid[0] = 0x00;
    try refuses(error.BadValue, cid[0..23], .server);
    cid[0] = 0x10;
    try refuses(error.BadValue, cid[0..23], .server);
    // The stateless reset token is 16 octets.
    var token: [19]u8 = @splat(0);
    token[0] = 0x02;
    token[1] = 16;
    _ = try tp.parse(token[0..18], .server);
    token[1] = 17;
    try refuses(error.BadValue, token[0..19], .server);
    token[1] = 15;
    try refuses(error.BadValue, token[0..17], .server);
    try testing.expectEqual(.transport_parameter_error, tp.code(error.BadValue));
}

test "server-only parameters are refused from a client, written or read" {
    const server_only = [_]Parameters{
        .{ .original_destination_connection_id = .{} },
        .{ .stateless_reset_token = @splat(1) },
        .{ .preferred_address = .{ .cid = try types.Cid.init("x"), .reset_token = @splat(2) } },
        .{ .retry_source_connection_id = .{} },
    };
    for (server_only) |p| {
        var out: [128]u8 = undefined;
        try testing.expectError(error.Unencodable, tp.write(&out, &p, .client, null));
        const n = try tp.write(&out, &p, .server, null);
        _ = try tp.parse(out[0..n], .server);
        try refuses(error.ForbiddenFromClient, out[0..n], .client);
    }
}

test "a server-only parameter from a client is named as such, whatever its value holds" {
    // Each of the four with a value a server could not send either.
    var cid: [23]u8 = @splat(0);
    cid[1] = 21;
    for ([_]u8{ 0x00, 0x10 }) |id| {
        cid[0] = id;
        try refuses(error.ForbiddenFromClient, &cid, .client);
    }
    try refuses(error.ForbiddenFromClient, &.{ 0x02, 1, 0 }, .client);
    try refuses(error.ForbiddenFromClient, &.{ 0x0d, 0 }, .client);
}

test "preferred_address: a zero-length or 21-octet connection ID, or a spare octet, is refused" {
    var buf: [128]u8 = @splat(0);
    buf[0] = 0x0d;
    for ([_]struct { cid: u8, extra: u8, ok: bool }{
        .{ .cid = 0, .extra = 0, .ok = false },
        .{ .cid = 1, .extra = 0, .ok = true },
        .{ .cid = 20, .extra = 0, .ok = true },
        .{ .cid = 21, .extra = 0, .ok = false },
        .{ .cid = 1, .extra = 1, .ok = false },
    }) |c| {
        const len: u8 = 24 + 1 + c.cid + 16 + c.extra;
        buf[1] = 0x40;
        buf[2] = len;
        buf[3 + 24] = c.cid;
        const octets = buf[0 .. 3 + @as(usize, len)];
        if (c.ok) {
            _ = try tp.parse(octets, .server);
        } else try refuses(error.BadValue, octets, .server);
    }
    var p: Parameters = .{ .preferred_address = .{ .cid = .{}, .reset_token = @splat(0) } };
    var out: [128]u8 = undefined;
    try testing.expectError(error.Unencodable, tp.write(&out, &p, .server, null));
    p.preferred_address.?.cid.len = 21;
    try testing.expectError(error.Unencodable, tp.write(&out, &p, .server, null));
}

test "version_information (RFC 9368)" {
    var list: [8]u8 = undefined;
    const both = try tp.encodeVersions(&list, &.{ 0x6b3343cf, 1 });
    try testing.expectError(error.BufferTooShort, tp.encodeVersions(list[0..7], &.{ 1, 2 }));
    var out: [64]u8 = undefined;
    var p: Parameters = .{ .version_information = .{ .chosen = 1, .available = both } };
    const n = try tp.write(&out, &p, .client, null);
    try testing.expectEqualSlices(u8, &.{ 0x11, 12, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1 }, out[0..n]);
    const got = (try tp.parse(out[0..n], .client)).version_information.?;
    try testing.expectEqual(@as(u32, 1), got.chosen);
    try testing.expectEqualSlices(u8, both, got.available);
    // A client's chosen version is one of its available ones; a server's need not be.
    p.version_information = .{ .chosen = 2, .available = both };
    try testing.expectError(error.Unencodable, tp.write(&out, &p, .client, null));
    _ = try tp.write(&out, &p, .server, null);
    try refuses(error.BadValue, &.{ 0x11, 8, 0, 0, 0, 2, 0, 0, 0, 1 }, .client);
    _ = try tp.parse(&.{ 0x11, 8, 0, 0, 0, 2, 0, 0, 0, 1 }, .server);
    // Version 0, chosen or listed, a list that is not whole, no chosen version.
    try refuses(error.BadValue, &.{ 0x11, 4, 0, 0, 0, 0 }, .server);
    try refuses(error.BadValue, &.{ 0x11, 8, 0, 0, 0, 1, 0, 0, 0, 0 }, .server);
    try refuses(error.BadValue, &.{ 0x11, 5, 0, 0, 0, 1, 0 }, .server);
    try refuses(error.Truncated, &.{ 0x11, 3, 0, 0, 1 }, .server);
    p.version_information = .{ .chosen = 1, .available = list[0..5] };
    try testing.expectError(error.Unencodable, tp.write(&out, &p, .server, null));
}

test "duplicates are refused, known or not; the unknown ones are limited" {
    try refuses(error.Duplicate, &.{ 0x04, 1, 1, 0x04, 1, 1 }, .client);
    try refuses(error.Duplicate, &.{ 0x00, 0, 0x00, 0 }, .server);
    try refuses(error.Duplicate, &.{ 0x11, 4, 0, 0, 0, 1, 0x11, 4, 0, 0, 0, 1 }, .server);
    try refuses(error.Duplicate, &.{ 0x6a, 0xb2, 0, 0x6a, 0xb2, 0 }, .client);
    try refuses(error.Duplicate, &.{ 27, 0, 27, 1, 0 }, .client);
    // 0x12 is not ours and does not collide with the slot of grease_quic_bit.
    _ = try tp.parse(&.{ 0x12, 0, 0x6a, 0xb2, 0 }, .client);
    var buf: [(tp.max_unknown + 1) * 3 + 3]u8 = undefined;
    for (0..tp.max_unknown + 1) |i| buf[i * 3 ..][0..3].* = .{ 0x40, @intCast(64 + i), 0 };
    _ = try tp.parse(buf[0 .. tp.max_unknown * 3], .client);
    try refuses(error.TooManyParameters, buf[0 .. (tp.max_unknown + 1) * 3], .client);
}

test "grease: identifier 31 * n + 27, ignored by the reader" {
    var out: [64]u8 = undefined;
    const g: tp.Grease = .{ .n = 2, .value = "zz" };
    try testing.expectEqual(@as(u62, 89), g.id());
    try testing.expectEqual(@as(u62, 27), (tp.Grease{ .n = 0 }).id());
    const p: Parameters = .{ .initial_max_data = 1 };
    const n = try tp.write(&out, &p, .client, g);
    try testing.expectEqualSlices(u8, &.{ 0x04, 1, 1, 0x40, 89, 2, 'z', 'z' }, out[0..n]);
    try testing.expectEqual(n, tp.encodedLen(&p, g));
    try testing.expectEqualDeep(p, try tp.parse(out[0..n], .client));
    try testing.expectError(error.BufferTooShort, tp.write(out[0 .. n - 1], &p, .client, g));
    const top: tp.Grease = .{ .n = std.math.maxInt(u32) };
    _ = try tp.write(&out, &p, .client, top);
}

test "preferred_address from a server whose own connection ID is empty is refused" {
    var p: Parameters = .{
        .initial_source_connection_id = .{},
        .preferred_address = .{ .cid = try types.Cid.init("x"), .reset_token = @splat(2) },
    };
    var buf: [128]u8 = undefined;
    try testing.expectError(error.Unencodable, tp.write(&buf, &p, .server, null));
    p.initial_source_connection_id = try types.Cid.init("y");
    const n = try tp.write(&buf, &p, .server, null);
    // The same octets with that identifier emptied: parameter 0x0f, its length, its one octet.
    const at = std.mem.find(u8, buf[0..n], &.{ 0x0f, 1, 'y' }).?;
    buf[at + 1] = 0;
    std.mem.copyForwards(u8, buf[at + 2 .. n - 1], buf[at + 3 .. n]);
    try testing.expectError(error.BadValue, tp.parse(buf[0 .. n - 1], .server));
    // Without the address it may be empty.
    p.preferred_address = null;
    p.initial_source_connection_id = .{};
    _ = try tp.parse(buf[0..try tp.write(&buf, &p, .server, null)], .server);
}

test "version_information: the list is walked" {
    var list: [8]u8 = undefined;
    const v: tp.VersionInformation = .{ .chosen = 1, .available = try tp.encodeVersions(&list, &.{ 0x6b3343cf, 1 }) };
    var it = v.iterator();
    try testing.expectEqual(@as(?u32, 0x6b3343cf), it.next());
    try testing.expectEqual(@as(?u32, 1), it.next());
    try testing.expectEqual(@as(?u32, null), it.next());
}

test "max_datagram_frame_size (RFC 9221 §3): absent is 0, and it is written only when set" {
    var buf: [32]u8 = undefined;
    const none = try tp.parse(buf[0..try tp.write(&buf, &.{}, .client, null)], .client);
    try testing.expectEqual(@as(u62, 0), none.max_datagram_frame_size);
    const n = try tp.write(&buf, &.{ .max_datagram_frame_size = 65535 }, .client, null);
    try testing.expectEqualSlices(u8, &.{ 0x20, 4, 0x80, 0, 0xff, 0xff }, buf[0..n]);
    try testing.expectEqual(@as(u62, 65535), (try tp.parse(buf[0..n], .client)).max_datagram_frame_size);
    try testing.expectError(error.Duplicate, tp.parse(&.{ 0x20, 1, 5, 0x20, 1, 5 }, .client));
    try testing.expectError(error.BadValue, tp.parse(&.{ 0x20, 2, 5, 0 }, .client));
}

test "min_ack_delay (draft-ietf-quic-ack-frequency-14 §3): absent is null, microseconds, and not above max_ack_delay" {
    var buf: [32]u8 = undefined;
    const none = try tp.parse(buf[0..try tp.write(&buf, &.{}, .client, null)], .client);
    try testing.expectEqual(@as(?u62, null), none.min_ack_delay_us);
    // The identifier takes the eight-octet form of a varint.
    const id = [_]u8{ 0xc0, 0, 0, 0, 0xff, 0x04, 0xde, 0x1b };
    const n = try tp.write(&buf, &.{ .min_ack_delay_us = 1000 }, .server, null);
    try testing.expectEqualSlices(u8, &(id ++ [_]u8{ 2, 0x43, 0xe8 }), buf[0..n]);
    try testing.expectEqual(n, tp.encodedLen(&.{ .min_ack_delay_us = 1000 }, null));
    try testing.expectEqual(@as(?u62, 1000), (try tp.parse(buf[0..n], .server)).min_ack_delay_us);
    // 0 is a value, and is written.
    try testing.expectEqualSlices(u8, &(id ++ [_]u8{ 1, 0 }), buf[0..try tp.write(&buf, &.{ .min_ack_delay_us = 0 }, .client, null)]);
    try testing.expectEqual(@as(?u62, 0), (try tp.parse(&(id ++ [_]u8{ 1, 0 }), .client)).min_ack_delay_us);

    // The default max_ack_delay is 25 ms: exactly that is the most, one microsecond more is refused, read or written.
    _ = try tp.parse(&(id ++ [_]u8{ 4, 0x80, 0x00, 0x61, 0xa8 }), .client);
    try refuses(error.BadValue, &(id ++ [_]u8{ 4, 0x80, 0x00, 0x61, 0xa9 }), .client);
    try testing.expectError(error.Unencodable, tp.write(&buf, &.{ .min_ack_delay_us = 25_001 }, .client, null));
    // With a max_ack_delay of 1 ms, whichever of the two comes first.
    _ = try tp.parse(&(id ++ [_]u8{ 2, 0x43, 0xe8, 0x0b, 1, 1 }), .client);
    try refuses(error.BadValue, &(id ++ [_]u8{ 2, 0x43, 0xe9, 0x0b, 1, 1 }), .client);
    try refuses(error.BadValue, &([_]u8{ 0x0b, 1, 1 } ++ id ++ [_]u8{ 2, 0x43, 0xe9 }), .client);
    try refuses(error.BadValue, &([_]u8{ 0x0b, 1, 0 } ++ id ++ [_]u8{ 1, 1 }), .client);
    _ = try tp.parse(&([_]u8{ 0x0b, 1, 0 } ++ id ++ [_]u8{ 1, 0 }), .client);

    try refuses(error.Duplicate, &(id ++ [_]u8{ 1, 0 } ++ id ++ [_]u8{ 1, 0 }), .client);
    try refuses(error.BadValue, &(id ++ [_]u8{ 2, 5, 0 }), .client);
    try refuses(error.Truncated, &(id ++ [_]u8{0}), .client);
}
