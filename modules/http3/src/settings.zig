// SPDX-License-Identifier: MIT

//! The SETTINGS frame (RFC 9114 section 7.2.4, RFC 9204 section 5).

const std = @import("std");
const quic = @import("quic");
const varint = quic.varint;

const id_qpack_max_table_capacity: u62 = 0x01;
const id_max_field_section_size: u62 = 0x06;
const id_qpack_blocked_streams: u62 = 0x07;
/// RFC 9220 section 5.
const id_enable_connect_protocol: u62 = 0x08;
/// RFC 9297 section 5.1.
const id_h3_datagram: u62 = 0x33;
/// A reserved identifier, sent so that peers keep skipping what they do not know.
const id_grease: u62 = 0x21;

/// More entries than this in one frame are refused.
pub const max_entries = 64;

pub const Settings = struct {
    /// The default is no limit.
    max_field_section_size: u64 = std.math.maxInt(u62),
    qpack_max_table_capacity: u64 = 0,
    qpack_blocked_streams: u64 = 0,
    /// A server's: it takes a CONNECT with `:protocol` (RFC 9220).
    enable_connect_protocol: bool = false,
    /// It takes HTTP datagrams in QUIC DATAGRAM frames (RFC 9297 section 2.1.1).
    h3_datagram: bool = false,
};

pub const Error = error{
    /// H3_FRAME_ERROR: the frame stops inside a parameter.
    Truncated,
    /// H3_SETTINGS_ERROR: a setting of HTTP/2, one twice, or a value it cannot have.
    Invalid,
    /// H3_EXCESSIVE_LOAD.
    TooMany,
};

pub fn parse(payload: []const u8) Error!Settings {
    var out: Settings = .{};
    var seen: [max_entries]u62 = undefined;
    var n: usize = 0;
    var at: usize = 0;
    while (at < payload.len) {
        const id = varint.read(payload[at..]) catch return error.Truncated;
        at += id.len;
        const value = varint.read(payload[at..]) catch return error.Truncated;
        at += value.len;
        // Identifiers of HTTP/2 with no counterpart (section 7.2.4.1).
        switch (id.value) {
            0x00, 0x02, 0x03, 0x04, 0x05 => return error.Invalid,
            else => {},
        }
        for (seen[0..n]) |s| if (s == id.value) return error.Invalid;
        if (n == max_entries) return error.TooMany;
        seen[n] = id.value;
        n += 1;
        switch (id.value) {
            id_max_field_section_size => out.max_field_section_size = value.value,
            id_qpack_max_table_capacity => out.qpack_max_table_capacity = value.value,
            id_qpack_blocked_streams => out.qpack_blocked_streams = value.value,
            id_enable_connect_protocol => out.enable_connect_protocol = switch (value.value) {
                0 => false,
                1 => true,
                else => return error.Invalid,
            },
            id_h3_datagram => out.h3_datagram = switch (value.value) {
                0 => false,
                1 => true,
                else => return error.Invalid,
            },
            else => {},
        }
    }
    return out;
}

/// The longest payload `write` produces.
pub const max_written_len = 6 * 16;

/// Writes our own settings. Defaults are left out, except the field section size, which is always a
/// limit here.
pub fn write(out: *[max_written_len]u8, s: Settings) []const u8 {
    var at: usize = 0;
    const entries = [_]struct { u62, u64, bool }{
        .{ id_max_field_section_size, s.max_field_section_size, true },
        .{ id_qpack_max_table_capacity, s.qpack_max_table_capacity, s.qpack_max_table_capacity != 0 },
        .{ id_qpack_blocked_streams, s.qpack_blocked_streams, s.qpack_blocked_streams != 0 },
        .{ id_enable_connect_protocol, 1, s.enable_connect_protocol },
        .{ id_h3_datagram, 1, s.h3_datagram },
        .{ id_grease, 0, true },
    };
    for (entries) |e| {
        if (!e[2]) continue;
        at += varint.write(out[at..], e[0]) catch unreachable; // 96 octets hold six pairs
        at += varint.write(out[at..], @intCast(@min(e[1], std.math.maxInt(u62)))) catch unreachable;
    }
    return out[0..at];
}

test "what is written reads back, and what HTTP/2 had is refused" {
    const t = std.testing;
    var buf: [max_written_len]u8 = undefined;
    const s: Settings = .{ .max_field_section_size = 65536, .qpack_max_table_capacity = 4096, .qpack_blocked_streams = 16, .enable_connect_protocol = true, .h3_datagram = true };
    try t.expectEqual(s, try parse(write(&buf, s)));
    try t.expectEqual(Settings{ .max_field_section_size = 100 }, try parse(write(&buf, .{ .max_field_section_size = 100 })));
    try t.expectEqual(Settings{}, try parse(""));
    try t.expectError(error.Truncated, parse("\x01"));
    try t.expectError(error.Truncated, parse("\x06\x40"));
    for ([_]u8{ 0, 2, 3, 4, 5 }) |id| try t.expectError(error.Invalid, parse(&.{ id, 0 }));
    try t.expectError(error.Invalid, parse("\x21\x00\x02\x00"));
    try t.expectEqual(Settings{}, try parse("\x08\x00"));
    try t.expectError(error.Invalid, parse("\x08\x02"));
    try t.expectEqual(Settings{ .h3_datagram = true }, try parse("\x33\x01"));
    try t.expectEqual(Settings{}, try parse("\x33\x00"));
    try t.expectError(error.Invalid, parse("\x33\x02"));
    try t.expectError(error.Invalid, parse("\x08\x01\x08\x00"));
    try t.expectError(error.Invalid, parse("\x40\x40\x00\x40\x40\x00"));
    // Identifiers of two octets each, all different.
    var wide: [3 * (max_entries + 1)]u8 = undefined;
    for (0..max_entries + 1) |i| wide[3 * i ..][0..3].* = .{ 0x41, @intCast(i), 0 };
    try t.expectError(error.TooMany, parse(&wide));
    _ = try parse(wide[0 .. 3 * max_entries]);
}

test "a setting at its default is left out, and a greased one is sent" {
    var out: [max_written_len]u8 = undefined;
    // MAX_FIELD_SECTION_SIZE 100 and one reserved identifier with 0; nothing about a table.
    const written = write(&out, .{ .max_field_section_size = 100, .qpack_max_table_capacity = 0, .qpack_blocked_streams = 0 });
    var at: usize = 0;
    var pairs: usize = 0;
    while (at < written.len) : (pairs += 1) {
        const id = try quic.varint.read(written[at..]);
        at += id.len;
        try std.testing.expect(id.value != id_qpack_max_table_capacity and id.value != id_qpack_blocked_streams and id.value != id_enable_connect_protocol and id.value != id_h3_datagram);
        at += (try quic.varint.read(written[at..])).len;
    }
    try std.testing.expectEqual(@as(usize, 2), pairs);
}
