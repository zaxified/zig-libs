// SPDX-License-Identifier: MIT

//! The Capsule Protocol (RFC 9297 section 3): what an extended CONNECT may carry on the octets of its stream, and the
//! way for HTTP datagrams where QUIC has none (the DATAGRAM capsule, section 3.5). It is a form of the data stream,
//! so it works over every version of HTTP: over `Request.upgraded` of a handler and `Response.upgraded` of a client.
//! Nothing here keeps state or allocates.
//!
//! A sender says that it uses the protocol with `Capsule-Protocol: ?1` (`header_name`, `header_value`); the status of
//! a response that carries it is 2xx, and it has no `Content-Length` (section 3.2).

const std = @import("std");
const quic = @import("quic");
const varint = quic.varint;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

pub const header_name = "capsule-protocol";
pub const header_value = "?1";

/// The DATAGRAM capsule (section 3.5).
pub const datagram: u62 = 0x00;

/// The most a header of a capsule takes: two integers.
pub const max_header_len = 16;

pub const Header = struct {
    type: u62,
    /// Octets of the value that follow. The caller reads or discards all of them before the next `next`.
    len: u62,
};

pub const Error = error{
    /// The stream ended inside a capsule: a malformed message (section 3.3).
    Truncated,
    ReadFailed,
};

/// The type and the length of a capsule, in front of `value_len` octets that the caller writes behind it.
pub fn writeHeader(out: *[max_header_len]u8, capsule_type: u62, value_len: u62) []const u8 {
    const a = varint.write(out, capsule_type) catch unreachable; // 16 octets hold two integers of 8
    const b = varint.write(out[a..], value_len) catch unreachable;
    return out[0 .. a + b];
}

/// One DATAGRAM capsule with `payload`. The caller flushes.
pub fn writeDatagram(w: *Writer, payload: []const u8) Writer.Error!void {
    var header: [max_header_len]u8 = undefined;
    // A slice of this address space has less than 2^62 octets.
    try w.writeAll(writeHeader(&header, datagram, @intCast(payload.len)));
    try w.writeAll(payload);
}

fn integer(r: *Reader, first: bool) (error{EndOfStream} || Error)!u62 {
    const b = r.takeByte() catch |err| return switch (err) {
        error.EndOfStream => if (first) error.EndOfStream else error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
    var v: u64 = b & 0x3f;
    for (1..@as(usize, 1) << @intCast(b >> 6)) |_| {
        v = v << 8 | (r.takeByte() catch |err| return switch (err) {
            error.EndOfStream => error.Truncated,
            error.ReadFailed => error.ReadFailed,
        });
    }
    return @intCast(v);
}

/// The header of the next capsule; null at the end of the stream, between capsules.
pub fn next(r: *Reader) Error!?Header {
    const capsule_type = integer(r, true) catch |err| return switch (err) {
        error.EndOfStream => null,
        error.Truncated => error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
    const len = integer(r, false) catch |err| return switch (err) {
        error.EndOfStream, error.Truncated => error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
    return .{ .type = capsule_type, .len = len };
}

/// Throws away `len` octets of a value.
pub fn skip(r: *Reader, len: u62) Error!void {
    r.discardAll64(len) catch |err| return switch (err) {
        error.EndOfStream => error.Truncated,
        error.ReadFailed => error.ReadFailed,
    };
}

/// The payload of the next DATAGRAM capsule, in `buf`; null at the end of the stream. Capsules of other types are
/// skipped (section 3.2), and so is a DATAGRAM one that is longer than `buf`, which is read through and not kept
/// (section 3.5): a datagram may be lost anyway.
pub fn nextDatagram(r: *Reader, buf: []u8) Error!?[]u8 {
    while (try next(r)) |h| {
        if (h.type != datagram or h.len > buf.len) {
            try skip(r, h.len);
            continue;
        }
        const out = buf[0..@intCast(h.len)];
        r.readSliceAll(out) catch |err| return switch (err) {
            error.EndOfStream => error.Truncated,
            error.ReadFailed => error.ReadFailed,
        };
        return out;
    }
    return null;
}

const testing = std.testing;

test "capsules read back: datagrams, others skipped, an oversize one dropped, cut ones refused" {
    var out: [256]u8 = undefined;
    var w: Writer = .fixed(&out);
    try writeDatagram(&w, "one");
    var header: [max_header_len]u8 = undefined;
    // An unknown type of two octets, and one with nothing in it.
    try w.writeAll(writeHeader(&header, 0x1234, 4));
    try w.writeAll("skip");
    try writeDatagram(&w, "");
    try writeDatagram(&w, "too long for the buffer");
    try writeDatagram(&w, "two");
    var r: Reader = .fixed(w.buffered());
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("one", (try nextDatagram(&r, &buf)).?);
    try testing.expectEqualStrings("", (try nextDatagram(&r, &buf)).?);
    try testing.expectEqualStrings("two", (try nextDatagram(&r, &buf)).?);
    try testing.expectEqual(@as(?[]u8, null), try nextDatagram(&r, &buf));
    // Every place a stream can end in: between capsules it is the end, inside one it is cut.
    const all = w.buffered();
    for (0..all.len) |n| {
        var cut: Reader = .fixed(all[0..n]);
        var got: usize = 0;
        while (nextDatagram(&cut, &buf) catch |err| {
            try testing.expectEqual(error.Truncated, err);
            continue;
        }) |_| got += 1;
        try testing.expect(got <= 3);
    }
}

test "a header of a capsule takes every length of integer, and the largest" {
    const big = std.math.maxInt(u62);
    for ([_]u62{ 0, 63, 64, 16383, 16384, 1 << 30, big }) |n| {
        var header: [max_header_len]u8 = undefined;
        var r: Reader = .fixed(writeHeader(&header, n, n));
        const h = (try next(&r)).?;
        try testing.expectEqual(n, h.type);
        try testing.expectEqual(n, h.len);
    }
    var header: [max_header_len]u8 = undefined;
    var r: Reader = .fixed(writeHeader(&header, datagram, big));
    var buf: [4]u8 = undefined;
    try testing.expectError(error.Truncated, nextDatagram(&r, &buf));
}
