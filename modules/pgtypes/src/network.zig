// SPDX-License-Identifier: MIT

//! inet, cidr, macaddr, macaddr8.
//!
//! inet/cidr binary: family (u8: 2 IPv4, 3 IPv6), bits (u8, the netmask
//! length), is_cidr (u8), the address length (u8: 4 or 16), the address.
//! Text: the address (IPv4 dotted quad, IPv6 in RFC 5952 form via
//! `netaddr`), then `/bits`; inet leaves out a full-length mask, cidr never
//! does.

const std = @import("std");
const Writer = std.Io.Writer;
const netaddr = @import("netaddr");
const scalar = @import("scalar.zig");
const Error = scalar.Error;

pub const Inet = struct {
    addr: netaddr.Ip,
    bits: u8,
    /// The value is of type cidr (the binary form's flag; set by the
    /// decoder from the type, not from the bytes).
    is_cidr: bool,

    fn maxBits(i: Inet) u8 {
        return if (i.addr == .v4) 32 else 128;
    }
};

const pgsql_af_inet: u8 = 2;
const pgsql_af_inet6: u8 = 3;

fn Codec(comptime is_cidr: bool) type {
    return struct {
        pub fn decodeBinary(b: []const u8) Error!Inet {
            if (b.len < 4) return error.InvalidBinary;
            const family = b[0];
            const bits = b[1];
            const nb = b[3];
            // The is_cidr byte is not read: the type decides (any value is
            // accepted by both inet and cidr, observed).
            const len: u8 = switch (family) {
                pgsql_af_inet => 4,
                pgsql_af_inet6 => 16,
                else => return error.InvalidBinary,
            };
            if (nb != len or b.len != 4 + @as(usize, len)) return error.InvalidBinary;
            if (bits > len * 8) return error.InvalidBinary;
            const addr: netaddr.Ip = if (len == 4) .{ .v4 = b[4..8].* } else .{ .v6 = b[4..20].* };
            const v: Inet = .{ .addr = addr, .bits = bits, .is_cidr = is_cidr };
            if (is_cidr and hasHostBits(v)) return error.InvalidBinary;
            return v;
        }

        pub fn decodeText(s: []const u8) Error!Inet {
            const slash = std.mem.indexOfScalar(u8, s, '/');
            const addr_text = s[0 .. slash orelse s.len];
            const addr = netaddr.parseIp(addr_text) orelse return error.InvalidText;
            const max: u8 = if (addr == .v4) 32 else 128;
            var bits = max;
            if (slash) |i| {
                bits = scalar.parseDecimal(u8, s[i + 1 ..]) orelse return error.InvalidText;
                if (bits > max) return error.InvalidText;
                // inet prints no full-length mask.
                if (!is_cidr and bits == max) return error.InvalidText;
            } else if (is_cidr) return error.InvalidText;
            const v: Inet = .{ .addr = addr, .bits = bits, .is_cidr = is_cidr };
            // The canonical text only (a re-format must give it back).
            var buf: [64]u8 = undefined;
            var w: Writer = .fixed(&buf);
            formatText(&w, v) catch return error.InvalidText;
            if (!std.mem.eql(u8, w.buffered(), s)) return error.InvalidText;
            if (is_cidr and hasHostBits(v)) return error.InvalidText;
            return v;
        }
    };
}

fn hasHostBits(v: Inet) bool {
    const bytes: []const u8 = switch (v.addr) {
        .v4 => |*q| q,
        .v6 => |*q| q,
    };
    for (bytes, 0..) |byte, i| {
        const first_bit = i * 8;
        if (first_bit + 8 <= v.bits) continue;
        const keep: u4 = if (first_bit >= v.bits) 0 else @intCast(v.bits - first_bit);
        const mask: u8 = if (keep == 0) 0xff else @as(u8, 0xff) >> @intCast(keep);
        if (byte & mask != 0) return true;
    }
    return false;
}

pub fn encodeBinary(w: *Writer, v: Inet) Writer.Error!void {
    switch (v.addr) {
        .v4 => |q| {
            try w.writeAll(&.{ pgsql_af_inet, v.bits, @intFromBool(v.is_cidr), 4 });
            try w.writeAll(&q);
        },
        .v6 => |q| {
            try w.writeAll(&.{ pgsql_af_inet6, v.bits, @intFromBool(v.is_cidr), 16 });
            try w.writeAll(&q);
        },
    }
}

pub fn formatText(w: *Writer, v: Inet) Writer.Error!void {
    var buf: [netaddr.max_ip_text_len]u8 = undefined;
    switch (v.addr) {
        // The server also writes an IPv4-compatible address (`::a.b.c.d`,
        // the first 96 bits zero and the seventh group not) with a dotted
        // quad, where RFC 5952 writes hex groups.
        .v6 => |q| if (std.mem.allEqual(u8, q[0..12], 0) and (q[12] | q[13]) != 0) {
            try w.print("::{d}.{d}.{d}.{d}", .{ q[12], q[13], q[14], q[15] });
        } else try w.writeAll(netaddr.formatIp(v.addr, &buf)),
        .v4 => try w.writeAll(netaddr.formatIp(v.addr, &buf)),
    }
    if (v.is_cidr or v.bits != v.maxBits()) try w.print("/{d}", .{v.bits});
}

pub const inet = struct {
    pub const decodeBinary = Codec(false).decodeBinary;
    pub const decodeText = Codec(false).decodeText;
    pub const encodeBinary = network_encode;
    pub const formatText = network_format;
};

pub const cidr = struct {
    pub const decodeBinary = Codec(true).decodeBinary;
    pub const decodeText = Codec(true).decodeText;
    pub const encodeBinary = network_encode;
    pub const formatText = network_format;
};

const network_encode = encodeBinary;
const network_format = formatText;

/// macaddr (6 bytes) and macaddr8 (8 bytes); text lower-case hex pairs
/// separated by `:`.
pub fn Mac(comptime n: usize) type {
    return struct {
        pub fn decodeBinary(b: []const u8) Error![n]u8 {
            if (b.len != n) return error.InvalidBinary;
            return b[0..n].*;
        }

        pub fn decodeText(s: []const u8) Error![n]u8 {
            if (s.len != n * 3 - 1) return error.InvalidText;
            var out: [n]u8 = undefined;
            for (&out, 0..) |*o, i| {
                if (i > 0 and s[i * 3 - 1] != ':') return error.InvalidText;
                const hi = lowerHex(s[i * 3]) orelse return error.InvalidText;
                const lo = lowerHex(s[i * 3 + 1]) orelse return error.InvalidText;
                o.* = hi << 4 | lo;
            }
            return out;
        }

        pub fn encodeBinary(w: *Writer, v: [n]u8) Writer.Error!void {
            try w.writeAll(&v);
        }

        pub fn formatText(w: *Writer, v: [n]u8) Writer.Error!void {
            for (v, 0..) |b, i| {
                if (i > 0) try w.writeByte(':');
                try w.print("{x:0>2}", .{b});
            }
        }
    };
}

pub const macaddr = Mac(6);
pub const macaddr8 = struct {
    const M = Mac(8);
    /// 8 bytes, or 6 (an EUI-48) that the server widens to EUI-64 by
    /// putting ff:fe in the middle (observed).
    pub fn decodeBinary(b: []const u8) Error![8]u8 {
        if (b.len == 6) return .{ b[0], b[1], b[2], 0xff, 0xfe, b[3], b[4], b[5] };
        return M.decodeBinary(b);
    }
    pub const decodeText = M.decodeText;
    pub const encodeBinary = M.encodeBinary;
    pub const formatText = M.formatText;
};

fn lowerHex(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "inet/cidr: the server's binary and text forms (observed with inet_send/cidr_send)" {
    const cases = [_]struct { bool, []const u8, []const u8 }{
        .{ false, "192.168.1.5/24", "\x02\x18\x00\x04\xc0\xa8\x01\x05" },
        .{ false, "192.168.1.5", "\x02\x20\x00\x04\xc0\xa8\x01\x05" },
        .{ true, "10.0.0.0/8", "\x02\x08\x01\x04\x0a\x00\x00\x00" },
        .{ false, "2001:db8::1/64", "\x03\x40\x00\x10\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01" },
    };
    for (cases) |c| {
        const v = if (c[0]) try cidr.decodeBinary(c[2]) else try inet.decodeBinary(c[2]);
        var aw: Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        try formatText(&aw.writer, v);
        try testing.expectEqualStrings(c[1], aw.written());
        const t = if (c[0]) try cidr.decodeText(c[1]) else try inet.decodeText(c[1]);
        var bw: Writer.Allocating = .init(testing.allocator);
        defer bw.deinit();
        try encodeBinary(&bw.writer, t);
        try testing.expectEqualSlices(u8, c[2], bw.written());
    }
}

test "inet/cidr: refusals" {
    try testing.expectError(error.InvalidBinary, inet.decodeBinary("\x04\x20\x00\x04\x01\x02\x03\x04")); // family
    try testing.expectError(error.InvalidBinary, inet.decodeBinary("\x02\x21\x00\x04\x01\x02\x03\x04")); // bits
    try testing.expectError(error.InvalidBinary, inet.decodeBinary("\x02\x20\x00\x10\x01\x02\x03\x04")); // nb
    try testing.expectError(error.InvalidBinary, cidr.decodeBinary("\x02\x08\x01\x04\x0a\x00\x00\x01")); // host bits
    for ([_][]const u8{ "1.2.3.4/32", "1.2.3.4/33", "01.2.3.4", "1.2.3.4/", "2001:DB8::1" }) |s|
        try testing.expectError(error.InvalidText, inet.decodeText(s));
    try testing.expectError(error.InvalidText, cidr.decodeText("10.0.0.1/8"));
    try testing.expectError(error.InvalidText, cidr.decodeText("10.0.0.0"));
}

test "macaddr, macaddr8" {
    const m = try macaddr.decodeText("08:00:2b:01:02:03");
    try testing.expectEqualSlices(u8, "\x08\x00\x2b\x01\x02\x03", &m);
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try macaddr8.formatText(&aw.writer, "\x08\x00\x2b\x01\x02\x03\x04\x05".*);
    try testing.expectEqualStrings("08:00:2b:01:02:03:04:05", aw.written());
    try testing.expectError(error.InvalidText, macaddr.decodeText("08-00-2b-01-02-03"));
    try testing.expectEqualSlices(u8, "\x08\x00\x2b\xff\xfe\x01\x02\x03", &try macaddr8.decodeBinary("\x08\x00\x2b\x01\x02\x03"));
    try testing.expectError(error.InvalidBinary, macaddr8.decodeBinary(&@as([7]u8, @splat(0))));
}
