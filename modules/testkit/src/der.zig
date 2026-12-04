// SPDX-License-Identifier: MIT
//! DER TLV builders for test fixtures: `tag, length, content`, bottom-up.
//!
//! Ten test files (acme, tlsclient, keycodec, ocsp, x509, tlsserver,
//! ocspcache ...) each hand-wrote the same "tag + short/long length +
//! parts" function. This is the one copy. Lengths are the MINIMAL DER form
//! (`0x00-0x7f` one octet, `0x81 xx`, `0x82 xx xx`, `0x83 xx xx xx`); a fixture
//! that needs a NON-minimal or indefinite length builds that header by hand.
//! Test fixtures only: a content longer than 16 MiB - 1 is a panic.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// The longest content `writeHeader` supports.
pub const max_len: usize = 0xff_ffff;

/// Octets of the header (`tag` + length) of an element with `len` content.
pub fn headerLen(len: usize) usize {
    std.debug.assert(len <= max_len);
    if (len < 0x80) return 2;
    if (len < 0x100) return 3;
    if (len < 0x1_0000) return 4;
    return 5;
}

/// Write `tag` and the minimal DER length of `len` into `out`; returns the
/// header length (`headerLen(len)`).
pub fn writeHeader(out: []u8, tag: u8, len: usize) usize {
    const h = headerLen(len);
    out[0] = tag;
    switch (h) {
        2 => out[1] = @intCast(len),
        3 => {
            out[1] = 0x81;
            out[2] = @intCast(len);
        },
        4 => {
            out[1] = 0x82;
            std.mem.writeInt(u16, out[2..4], @intCast(len), .big);
        },
        else => {
            out[1] = 0x83;
            std.mem.writeInt(u24, out[2..5], @intCast(len), .big);
        },
    }
    return h;
}

fn partsLen(parts: []const []const u8) usize {
    var n: usize = 0;
    for (parts) |p| n += p.len;
    return n;
}

/// `tag len parts...` in memory from `a`; the caller frees it (usually an
/// arena, so every element of a fixture dies together).
pub fn tlv(a: Allocator, tag: u8, parts: []const []const u8) Allocator.Error![]u8 {
    const n = partsLen(parts);
    const out = try a.alloc(u8, headerLen(n) + n);
    var at = writeHeader(out, tag, n);
    for (parts) |p| {
        @memcpy(out[at..][0..p.len], p);
        at += p.len;
    }
    return out;
}

/// `tag len parts...` into the front of `out`; returns the used prefix.
/// `out` must not overlap `parts`. Panics (bounds) when `out` is too small.
pub fn tlvInto(out: []u8, tag: u8, parts: []const []const u8) []u8 {
    const n = partsLen(parts);
    var at = writeHeader(out, tag, n);
    for (parts) |p| {
        @memcpy(out[at..][0..p.len], p);
        at += p.len;
    }
    return out[0..at];
}

/// DER built bottom-up into one fixed buffer of `cap` octets: each `tlv`
/// appends its element and returns it; the parts it wraps are earlier,
/// disjoint slices of the same buffer (or any other memory). The returned
/// slices stay valid for the life of the `Buf`.
pub fn Buf(comptime cap: usize) type {
    return struct {
        const Self = @This();

        buf: [cap]u8 = undefined,
        n: usize = 0,

        pub fn tlv(d: *Self, tag: u8, parts: []const []const u8) []const u8 {
            const start = d.n;
            d.n += tlvInto(d.buf[d.n..], tag, parts).len;
            return d.buf[start..d.n];
        }
    };
}

const testing = std.testing;

test "header: the boundaries of each length form, and no other" {
    const cases = [_]struct { len: usize, hdr: []const u8 }{
        .{ .len = 0, .hdr = &.{ 0x04, 0x00 } },
        .{ .len = 0x7f, .hdr = &.{ 0x04, 0x7f } },
        .{ .len = 0x80, .hdr = &.{ 0x04, 0x81, 0x80 } },
        .{ .len = 0xff, .hdr = &.{ 0x04, 0x81, 0xff } },
        .{ .len = 0x100, .hdr = &.{ 0x04, 0x82, 0x01, 0x00 } },
        .{ .len = 0xffff, .hdr = &.{ 0x04, 0x82, 0xff, 0xff } },
        .{ .len = 0x1_0000, .hdr = &.{ 0x04, 0x83, 0x01, 0x00, 0x00 } },
        .{ .len = max_len, .hdr = &.{ 0x04, 0x83, 0xff, 0xff, 0xff } },
    };
    for (cases) |c| {
        var out: [5]u8 = undefined;
        const h = writeHeader(&out, 0x04, c.len);
        try testing.expectEqual(c.hdr.len, h);
        try testing.expectEqual(c.hdr.len, headerLen(c.len));
        try testing.expectEqualSlices(u8, c.hdr, out[0..h]);
    }
}

test "tlv: parts are concatenated under one header; nesting; a long content" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const e = try tlv(a, 0x30, &.{ try tlv(a, 0x02, &.{&.{0x05}}), try tlv(a, 0x04, &.{ "ab", "cd" }) });
    try testing.expectEqualSlices(u8, &.{ 0x30, 0x09, 0x02, 0x01, 0x05, 0x04, 0x04, 'a', 'b', 'c', 'd' }, e);
    const empty = try tlv(a, 0x05, &.{});
    try testing.expectEqualSlices(u8, &.{ 0x05, 0x00 }, empty);

    const big = try a.alloc(u8, 300);
    @memset(big, 0x5a);
    const l = try tlv(a, 0x04, &.{ big[0..100], big[100..] });
    try testing.expectEqual(@as(usize, 304), l.len);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x82, 0x01, 0x2c }, l[0..4]);
    try testing.expect(std.mem.allEqual(u8, l[4..], 0x5a));
}

test "tlv: an allocation failure is an error and leaks nothing" {
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, tlv(fa.allocator(), 0x04, &.{"x"}));
}

test "tlvInto: the used prefix, the same bytes as tlv" {
    var out: [400]u8 = undefined;
    const e = tlvInto(&out, 0x04, &.{ "hel", "lo" });
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x05, 'h', 'e', 'l', 'l', 'o' }, e);
    var body: [300]u8 = undefined;
    @memset(&body, 1);
    const long = tlvInto(&out, 0x04, &.{&body});
    try testing.expectEqual(@as(usize, 304), long.len);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x82, 0x01, 0x2c, 1 }, long[0..5]);
}

test "Buf: elements stack up, the parts of a later one are the earlier slices" {
    var d: Buf(64) = .{};
    const i = d.tlv(0x02, &.{&.{0x01}});
    const s = d.tlv(0x04, &.{"xy"});
    const seq = d.tlv(0x30, &.{ i, s });
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x01, 0x01 }, i);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x02, 'x', 'y' }, s);
    try testing.expectEqualSlices(u8, &.{ 0x30, 0x07, 0x02, 0x01, 0x01, 0x04, 0x02, 'x', 'y' }, seq);
    try testing.expectEqual(@as(usize, 3 + 4 + 9), d.n);
}
