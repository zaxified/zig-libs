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

/// Reads capsules out of octets that are brought, for who cannot wait for them in a `Reader`
/// (`http.Server.LeftTunnel.on_data`). It keeps what is there of a capsule until the rest comes.
pub const Assembler = struct {
    /// Room for the longest value that is given whole. The caller's, and it stays.
    buf: []u8,
    head: [max_header_len]u8 = undefined,
    head_len: u8 = 0,
    header: ?Header = null,
    have: usize = 0,
    /// Octets of a value too long for `buf` that are still to be thrown away.
    skip: u62 = 0,

    pub const Capsule = struct {
        type: u62,
        /// What the header says. More than `value` has for one that does not fit `Assembler.buf`: then `value` is its
        /// first eight octets (or as many as `buf` has room for), which hold a Context ID of any length, given as
        /// soon as they are here; the rest is thrown away as it comes.
        len: u62,
        /// Until the next `take`, and for as long as the octets that were brought.
        value: []const u8,
    };

    /// The next capsule, and `bytes` cut by what it took; null once all of `bytes` are taken.
    pub fn take(a: *Assembler, bytes: *[]const u8) ?Capsule {
        const gone: usize = @intCast(@min(a.skip, bytes.len));
        bytes.* = bytes.*[gone..];
        a.skip -= @intCast(gone);
        if (a.skip != 0) return null;
        while (a.header == null) {
            if (bytes.len == 0) return null;
            a.head[a.head_len] = bytes.*[0];
            a.head_len += 1;
            bytes.* = bytes.*[1..];
            var r: Reader = .fixed(a.head[0..a.head_len]);
            a.header = next(&r) catch continue; // two integers have `max_header_len` octets at the most
        }
        const h = a.header.?;
        const want: usize = if (h.len <= a.buf.len) @intCast(h.len) else @min(8, a.buf.len);
        const value = if (a.have == 0 and bytes.len >= want) whole: {
            defer bytes.* = bytes.*[want..];
            break :whole bytes.*[0..want];
        } else parts: {
            const n = @min(want - a.have, bytes.len);
            @memcpy(a.buf[a.have..][0..n], bytes.*[0..n]);
            a.have += n;
            bytes.* = bytes.*[n..];
            if (a.have != want) return null;
            break :parts a.buf[0..want];
        };
        a.skip = h.len - @as(u62, @intCast(want));
        a.header = null;
        a.head_len = 0;
        a.have = 0;
        return .{ .type = h.type, .len = h.len, .value = value };
    }

    /// Nothing of a capsule is here without its rest: a stream that ends now is whole (section 3.3).
    pub fn between(a: *const Assembler) bool {
        return a.head_len == 0 and a.skip == 0;
    }
};

const testing = std.testing;

test "Assembler: the capsules of a stream come out the same however it is cut, and the ends are told apart" {
    var out: [256]u8 = undefined;
    var w: Writer = .fixed(&out);
    var header: [max_header_len]u8 = undefined;
    try writeDatagram(&w, "one");
    try writeDatagram(&w, "");
    try w.writeAll(writeHeader(&header, 0x1234, 4));
    try w.writeAll("type");
    try writeDatagram(&w, "longer than the room");
    try writeDatagram(&w, "the room");
    const all = w.buffered();
    const expected = [_]struct { type: u62, len: u62, value: []const u8, ends: usize }{
        .{ .type = 0, .len = 3, .value = "one", .ends = 5 },
        .{ .type = 0, .len = 0, .value = "", .ends = 7 },
        .{ .type = 0x1234, .len = 4, .value = "type", .ends = 14 },
        .{ .type = 0, .len = 20, .value = "longer t", .ends = 36 },
        .{ .type = 0, .len = 8, .value = "the room", .ends = 46 },
    };
    try testing.expectEqual(expected[4].ends, all.len);
    for (1..all.len + 1) |piece| {
        var buf: [8]u8 = undefined;
        var a: Assembler = .{ .buf = &buf };
        var got: usize = 0;
        var at: usize = 0;
        while (at < all.len) : (at += piece) {
            const end = @min(at + piece, all.len);
            var bytes: []const u8 = all[at..end];
            while (a.take(&bytes)) |c| : (got += 1) {
                try testing.expectEqual(expected[got].type, c.type);
                try testing.expectEqual(expected[got].len, c.len);
                try testing.expectEqualStrings(expected[got].value, c.value);
            }
            try testing.expectEqual(0, bytes.len);
            const whole = for (expected) |e| {
                if (e.ends == end) break true;
            } else false;
            try testing.expectEqual(whole, a.between());
        }
        try testing.expectEqual(expected.len, got);
    }
}

test "Assembler: a header of eight-octet integers, and a value that never ends is told of at its start" {
    var buf: [16]u8 = undefined;
    // Room for more than is given of it, and for less.
    for ([_]usize{ 16, 4 }, [_][]const u8{ "abcdefgh", "abcd" }) |room, first| {
        var a: Assembler = .{ .buf = buf[0..room] };
        var header: [max_header_len]u8 = undefined;
        const big = std.math.maxInt(u62);
        var bytes: []const u8 = writeHeader(&header, big, big);
        try testing.expectEqual(@as(?Assembler.Capsule, null), a.take(&bytes));
        bytes = "abcdefghij";
        const c = a.take(&bytes).?;
        try testing.expectEqual(big, c.type);
        try testing.expectEqual(big, c.len);
        try testing.expectEqualStrings(first, c.value);
        for (0..3) |_| {
            try testing.expectEqual(@as(?Assembler.Capsule, null), a.take(&bytes));
            try testing.expectEqual(0, bytes.len);
            bytes = "\x00\x00\x00\x00";
        }
        try testing.expect(!a.between());
    }
    // As long as the room is the last that is given whole.
    for ([_][]const u8{ "sixteen octets..", "seventeen octets." }, [_][]const u8{ "sixteen octets..", "seventee" }) |said, given| {
        var a: Assembler = .{ .buf = &buf };
        var out: [32]u8 = undefined;
        var w: Writer = .fixed(&out);
        try writeDatagram(&w, said);
        var bytes: []const u8 = w.buffered();
        const c = a.take(&bytes).?;
        try testing.expectEqual(said.len, c.len);
        try testing.expectEqualStrings(given, c.value);
    }
}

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
