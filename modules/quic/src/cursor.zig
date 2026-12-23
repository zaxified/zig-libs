// SPDX-License-Identifier: MIT

//! Reading and writing octets with every length checked against what is there. Internal.

const std = @import("std");
const varint = @import("varint.zig");

pub const In = struct {
    buf: []const u8,
    pos: usize = 0,

    pub const Error = varint.Error;

    pub fn left(c: *const In) usize {
        return c.buf.len - c.pos;
    }

    pub fn byte(c: *In) Error!u8 {
        if (c.left() < 1) return error.Truncated;
        defer c.pos += 1;
        return c.buf[c.pos];
    }

    pub fn int(c: *In) Error!u62 {
        const r = try varint.read(c.buf[c.pos..]);
        c.pos += r.len;
        return r.value;
    }

    /// `n` may be a number read from the wire: it is compared before it is used.
    pub fn bytes(c: *In, n: u64) Error![]const u8 {
        if (n > c.left()) return error.Truncated;
        const len: usize = @intCast(n);
        defer c.pos += len;
        return c.buf[c.pos..][0..len];
    }

    pub fn array(c: *In, comptime n: usize) Error!*const [n]u8 {
        return (try c.bytes(n))[0..n];
    }

    pub fn rest(c: *In) []const u8 {
        defer c.pos = c.buf.len;
        return c.buf[c.pos..];
    }
};

/// Writes into `buf`, or with a null `buf` only counts, so that a length and the octets come from one
/// piece of code.
pub const Out = struct {
    buf: ?[]u8,
    pos: usize = 0,

    pub const Error = error{BufferTooShort};

    pub fn bytes(c: *Out, b: []const u8) Error!void {
        if (c.buf) |out| {
            if (b.len > out.len - c.pos) return error.BufferTooShort;
            @memcpy(out[c.pos..][0..b.len], b);
        }
        c.pos += b.len;
    }

    pub fn byte(c: *Out, b: u8) Error!void {
        try c.bytes(&.{b});
    }

    pub fn zeros(c: *Out, n: usize) Error!void {
        if (c.buf) |out| {
            if (n > out.len - c.pos) return error.BufferTooShort;
            @memset(out[c.pos..][0..n], 0);
        }
        c.pos += n;
    }

    pub fn int(c: *Out, v: u62) Error!void {
        var tmp: [8]u8 = undefined;
        // Eight octets hold every u62, so this write cannot fail.
        const n = varint.write(&tmp, v) catch unreachable; // unreachable: tmp has 8 octets
        try c.bytes(tmp[0..n]);
    }
};
