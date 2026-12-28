// SPDX-License-Identifier: MIT

//! Variable-length integers (RFC 9000 §16): 1, 2, 4 or 8 octets, the two top bits of the first octet
//! giving the width. Writing uses the shortest form; reading accepts every form.

const std = @import("std");

/// The largest value a varint holds, 2^62 - 1.
pub const max: u62 = std.math.maxInt(u62);

pub const Error = error{
    /// The buffer ends inside the integer.
    Truncated,
};

pub const WriteError = error{BufferTooShort};

/// Octets the shortest encoding of `v` takes: 1, 2, 4 or 8.
pub fn len(v: u62) usize {
    if (v < 1 << 6) return 1;
    if (v < 1 << 14) return 2;
    if (v < 1 << 30) return 4;
    return 8;
}

pub const Read = struct { value: u62, len: usize };

/// Reads one integer from the start of `buf`.
pub fn read(buf: []const u8) Error!Read {
    if (buf.len == 0) return error.Truncated;
    // One load for each width: this is run several times for every packet.
    switch (@as(u2, @intCast(buf[0] >> 6))) {
        0 => return .{ .value = buf[0], .len = 1 },
        1 => {
            if (buf.len < 2) return error.Truncated;
            return .{ .value = std.mem.readInt(u16, buf[0..2], .big) & 0x3fff, .len = 2 };
        },
        2 => {
            if (buf.len < 4) return error.Truncated;
            return .{ .value = std.mem.readInt(u32, buf[0..4], .big) & 0x3fff_ffff, .len = 4 };
        },
        3 => {
            if (buf.len < 8) return error.Truncated;
            return .{ .value = @truncate(std.mem.readInt(u64, buf[0..8], .big)), .len = 8 };
        },
    }
}

/// Writes the shortest form of `v`; returns its length.
pub fn write(out: []u8, v: u62) WriteError!usize {
    const n = len(v);
    if (out.len < n) return error.BufferTooShort;
    put(out[0..n], v);
    return n;
}

/// Writes `v` in exactly `width` octets (1, 2, 4 or 8), for a field whose size was fixed before its
/// value was known, such as the Length of a long header. `Unencodable` when `v` does not fit or
/// `width` is none of the four.
pub fn writeWidth(out: []u8, v: u62, width: usize) (WriteError || error{Unencodable})!usize {
    switch (width) {
        1, 2, 4, 8 => {},
        else => return error.Unencodable,
    }
    if (len(v) > width) return error.Unencodable;
    if (out.len < width) return error.BufferTooShort;
    put(out[0..width], v);
    return width;
}

/// `out.len` is 1, 2, 4 or 8 and `v` fits.
fn put(out: []u8, v: u62) void {
    switch (out.len) {
        1 => out[0] = @intCast(v),
        2 => std.mem.writeInt(u16, out[0..2], 0x4000 | @as(u16, @intCast(v)), .big),
        4 => std.mem.writeInt(u32, out[0..4], 0x8000_0000 | @as(u32, @intCast(v)), .big),
        8 => std.mem.writeInt(u64, out[0..8], 0xc000_0000_0000_0000 | @as(u64, v), .big),
        else => unreachable, // unreachable: `write` and `writeWidth` pass no other width
    }
}

const testing = std.testing;

test "RFC 9000 appendix A.1 samples" {
    const cases = [_]struct { bytes: []const u8, value: u62 }{
        .{ .bytes = &.{ 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c }, .value = 151_288_809_941_952_652 },
        .{ .bytes = &.{ 0x9d, 0x7f, 0x3e, 0x7d }, .value = 494_878_333 },
        .{ .bytes = &.{ 0x7b, 0xbd }, .value = 15_293 },
        .{ .bytes = &.{0x25}, .value = 37 },
    };
    for (cases) |c| {
        const r = try read(c.bytes);
        try testing.expectEqual(c.value, r.value);
        try testing.expectEqual(c.bytes.len, r.len);
        var out: [8]u8 = undefined;
        const n = try write(&out, c.value);
        try testing.expectEqualSlices(u8, c.bytes, out[0..n]);
    }
    // The two-octet form of 37, which a reader must accept.
    try testing.expectEqual(Read{ .value = 37, .len = 2 }, try read(&.{ 0x40, 0x25 }));
}

test "widths change exactly at 2^6, 2^14, 2^30" {
    const edges = [_]struct { v: u62, n: usize }{
        .{ .v = 0, .n = 1 },          .{ .v = 63, .n = 1 },
        .{ .v = 64, .n = 2 },         .{ .v = 16383, .n = 2 },
        .{ .v = 16384, .n = 4 },      .{ .v = 1073741823, .n = 4 },
        .{ .v = 1073741824, .n = 8 }, .{ .v = max, .n = 8 },
    };
    for (edges) |e| {
        var out: [8]u8 = undefined;
        try testing.expectEqual(e.n, len(e.v));
        try testing.expectEqual(e.n, try write(&out, e.v));
        try testing.expectEqual(e.v, (try read(out[0..e.n])).value);
        try testing.expectError(error.Truncated, read(out[0 .. e.n - 1]));
        try testing.expectError(error.BufferTooShort, write(out[0 .. e.n - 1], e.v));
    }
}

test "writeWidth pads, refuses a value that does not fit and a width that does not exist" {
    var out: [8]u8 = undefined;
    for ([_]usize{ 2, 4, 8 }) |w| {
        try testing.expectEqual(w, try writeWidth(&out, 37, w));
        try testing.expectEqual(Read{ .value = 37, .len = w }, try read(out[0..w]));
    }
    try testing.expectError(error.Unencodable, writeWidth(&out, 64, 1));
    try testing.expectError(error.Unencodable, writeWidth(&out, 0, 3));
    try testing.expectError(error.Unencodable, writeWidth(&out, 0, 0));
    try testing.expectError(error.BufferTooShort, writeWidth(out[0..3], 0, 4));
}
