// SPDX-License-Identifier: MIT

//! Prefix integers (RFC 7541 5.1, RFC 9204 4.1.1) and string literals
//! (RFC 9204 4.1.2). A QPACK implementation must take integers of up to 62
//! bits; anything longer is refused.

const std = @import("std");
const huffman = @import("huffman.zig");

pub const max_int: u64 = (1 << 62) - 1;

pub const IntError = error{
    /// The input ends inside the integer.
    Truncated,
    /// Above 2^62-1, or an encoding longer than 62 bits need.
    IntegerOverflow,
};

/// An integer read from the front of a buffer.
pub const Int = struct { value: u64, len: usize };

/// Decode the integer whose first octet is `buf[0]`, `prefix_bits` (1-8) of it
/// belonging to the integer. Trailing octets are ignored.
pub fn decodeInt(buf: []const u8, prefix_bits: u4) IntError!Int {
    if (buf.len == 0) return error.Truncated;
    const mask: u64 = (@as(u64, 1) << @intCast(prefix_bits)) - 1;
    var value: u64 = buf[0] & mask;
    if (value < mask) return .{ .value = value, .len = 1 };
    var shift: u6 = 0;
    var i: usize = 1;
    while (true) {
        if (i >= buf.len) return error.Truncated;
        const b = buf[i];
        i += 1;
        // `value` is at most `max_int` here and a group is below 2^63.
        value += @as(u64, b & 0x7f) << shift;
        if (value > max_int) return error.IntegerOverflow;
        if (b & 0x80 == 0) return .{ .value = value, .len = i };
        // 62 bits are at most 9 groups of 7; a tenth is refused even when zero.
        if (shift == 56) return error.IntegerOverflow;
        shift += 7;
    }
}

/// Longest encoding: the prefix octet and nine groups.
pub const max_int_len = 10;

/// Encode `value` (<= `max_int`) with `flags` in the bits above the prefix.
pub fn encodeInt(out: *[max_int_len]u8, flags: u8, prefix_bits: u4, value: u64) usize {
    const mask: u64 = (@as(u64, 1) << @intCast(prefix_bits)) - 1;
    if (value < mask) {
        out[0] = flags | @as(u8, @intCast(value));
        return 1;
    }
    out[0] = flags | @as(u8, @intCast(mask));
    var v = value - mask;
    var n: usize = 1;
    while (v >= 0x80) : (n += 1) {
        out[n] = @as(u8, @intCast(v & 0x7f)) | 0x80;
        v >>= 7;
    }
    out[n] = @intCast(v);
    return n + 1;
}

pub fn appendInt(
    gpa: std.mem.Allocator,
    out: *std.ArrayList(u8),
    flags: u8,
    prefix_bits: u4,
    value: u64,
) std.mem.Allocator.Error!void {
    var tmp: [max_int_len]u8 = undefined;
    const n = encodeInt(&tmp, flags, prefix_bits, value);
    try out.appendSlice(gpa, tmp[0..n]);
}

pub const HuffmanMode = enum {
    /// Huffman-code a string when that is no longer than the raw octets (ties
    /// go to Huffman, as in the RFC 7541 Appendix C examples).
    auto,
    never,
};

/// Append an N-bit prefix string literal (N = `prefix_bits` + 1): the H bit is
/// `1 << prefix_bits`, the length has `prefix_bits` bits, `flags` sit above.
pub fn appendString(
    gpa: std.mem.Allocator,
    out: *std.ArrayList(u8),
    flags: u8,
    prefix_bits: u4,
    s: []const u8,
    mode: HuffmanMode,
) std.mem.Allocator.Error!void {
    const h: u8 = @as(u8, 1) << @intCast(prefix_bits);
    if (mode == .auto) {
        const hlen = huffman.encodedLen(s);
        if (hlen <= s.len) {
            try appendInt(gpa, out, flags | h, prefix_bits, hlen);
            try out.ensureUnusedCapacity(gpa, hlen);
            huffman.encode(out.unusedCapacitySlice()[0..hlen], s);
            out.items.len += hlen;
            return;
        }
    }
    try appendInt(gpa, out, flags, prefix_bits, s.len);
    try out.appendSlice(gpa, s);
}

/// A string literal's head, before its octets are touched.
pub const StringHead = struct {
    huffman: bool,
    /// Coded length.
    len: u64,
    /// Octets the head took.
    head_len: usize,
};

pub fn decodeStringHead(buf: []const u8, prefix_bits: u4) IntError!StringHead {
    const int = try decodeInt(buf, prefix_bits);
    const h: u8 = @as(u8, 1) << @intCast(prefix_bits);
    return .{ .huffman = buf[0] & h != 0, .len = int.value, .head_len = int.len };
}

const testing = std.testing;

test "prefix integers: RFC 7541 C.1 and every boundary" {
    var b: [max_int_len]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), encodeInt(&b, 0, 5, 10));
    try testing.expectEqual(@as(u8, 0x0a), b[0]);
    try testing.expectEqual(@as(usize, 3), encodeInt(&b, 0, 5, 1337));
    try testing.expectEqualSlices(u8, &.{ 0x1f, 0x9a, 0x0a }, b[0..3]);
    try testing.expectEqual(@as(usize, 1), encodeInt(&b, 0, 8, 42));

    var prefix: u4 = 1;
    while (prefix <= 8) : (prefix += 1) {
        const mask: u64 = (@as(u64, 1) << @intCast(prefix)) - 1;
        for ([_]u64{ 0, 1, mask - 1, mask, mask + 1, mask + 127, mask + 128, mask + 16383, mask + 16384, max_int - 1, max_int }) |v| {
            const n = encodeInt(&b, 0, prefix, v);
            const d = try decodeInt(b[0..n], prefix);
            try testing.expectEqual(v, d.value);
            try testing.expectEqual(n, d.len);
            for (0..n) |cut| try testing.expectError(error.Truncated, decodeInt(b[0..cut], prefix));
        }
    }
}

test "prefix integers: overflow is refused" {
    var b: [max_int_len]u8 = undefined;
    const n = encodeInt(&b, 0, 8, max_int);
    b[n - 1] += 1; // one past 2^62-1
    try testing.expectError(error.IntegerOverflow, decodeInt(b[0..n], 8));
    // Nine continuation octets and a tenth octet: longer than any 62-bit value.
    const long = [_]u8{0xff} ++ @as([9]u8, @splat(0x80)) ++ [_]u8{0x00};
    try testing.expectError(error.IntegerOverflow, decodeInt(&long, 8));
    try testing.expectError(error.IntegerOverflow, decodeInt(&([_]u8{0xff} ++ @as([9]u8, @splat(0xff))), 8));
}
