// SPDX-License-Identifier: MIT

//! HTTP/3 frames (RFC 9114 section 7): their types, a header reader that takes its octets as they
//! come, and the one table of which frame may stand on which stream. A reader holds at most the two
//! integers of a header, whatever length the header declares.

const std = @import("std");
const quic = @import("quic");
const varint = quic.varint;

pub const Side = quic.Side;

pub const data: u62 = 0x00;
pub const headers: u62 = 0x01;
pub const cancel_push: u62 = 0x03;
pub const settings: u62 = 0x04;
pub const push_promise: u62 = 0x05;
pub const goaway: u62 = 0x07;
pub const max_push_id: u62 = 0x0d;
pub const priority_update_request: u62 = 0xf0700;
pub const priority_update_push: u62 = 0xf0701;

/// The kind of stream a frame arrived on.
pub const Where = enum { control, request };

pub const Verdict = enum {
    /// Allowed here.
    ok,
    /// Unknown or reserved for padding: skipped (RFC 9114 section 9).
    ignore,
    /// H3_FRAME_UNEXPECTED.
    unexpected,
    /// A push promise to a client that allowed none: H3_ID_ERROR.
    no_push,
};

/// What a frame of `frame_type` is to the side `receiver` on a stream of kind `where`. The order of
/// frames (SETTINGS first, HEADERS before DATA) is the stream's business, not the table's.
pub fn verdict(frame_type: u62, where: Where, receiver: Side) Verdict {
    return switch (frame_type) {
        data, headers => if (where == .request) .ok else .unexpected,
        cancel_push, settings, goaway => if (where == .control) .ok else .unexpected,
        push_promise => if (where == .request and receiver == .client) .no_push else .unexpected,
        max_push_id, priority_update_request, priority_update_push => if (where == .control and receiver == .server) .ok else .unexpected,
        // Frame types of HTTP/2 with no counterpart (section 7.2.8).
        0x02, 0x06, 0x08, 0x09 => .unexpected,
        else => .ignore,
    };
}

/// One variable-length integer whose octets arrive in any pieces.
pub const Varint = struct {
    buf: [8]u8 = undefined,
    have: u4 = 0,

    pub const Fed = struct { used: usize, value: ?u62 };

    pub fn feed(v: *Varint, bytes: []const u8) Fed {
        var used: usize = 0;
        while (used < bytes.len) {
            v.buf[v.have] = bytes[used];
            v.have += 1;
            used += 1;
            const need = @as(u4, 1) << @intCast(v.buf[0] >> 6);
            if (v.have == need) {
                const r = varint.read(v.buf[0..v.have]) catch unreachable; // the length is complete
                v.have = 0;
                return .{ .used = used, .value = r.value };
            }
        }
        return .{ .used = used, .value = null };
    }
};

pub const Header = struct { type: u62, len: u62 };

/// The type and length in front of a frame.
pub const Reader = struct {
    int: Varint = .{},
    type: ?u62 = null,

    pub const Fed = struct { used: usize, header: ?Header };

    /// Takes octets up to the end of one header at most.
    pub fn feed(r: *Reader, bytes: []const u8) Fed {
        var used: usize = 0;
        while (used < bytes.len) {
            const got = r.int.feed(bytes[used..]);
            used += got.used;
            const value = got.value orelse break;
            if (r.type) |t| {
                r.type = null;
                return .{ .used = used, .header = .{ .type = t, .len = value } };
            }
            r.type = value;
        }
        return .{ .used = used, .header = null };
    }

    /// True inside a header: a stream that ends now is cut.
    pub fn partial(r: *const Reader) bool {
        return r.type != null or r.int.have != 0;
    }
};

/// The most a header takes.
pub const max_header_len = 16;

/// Writes the header of a frame of `len` octets and returns it.
pub fn writeHeader(out: *[max_header_len]u8, frame_type: u62, len: usize) []const u8 {
    const a = varint.write(out, frame_type) catch unreachable; // 16 octets hold two integers
    const b = varint.write(out[a..], @intCast(len)) catch unreachable;
    return out[0 .. a + b];
}

test "a header cut everywhere reads the same" {
    var buf: [max_header_len]u8 = undefined;
    const bytes = writeHeader(&buf, priority_update_request, 16384);
    for (1..bytes.len) |cut| {
        var r: Reader = .{};
        const a = r.feed(bytes[0..cut]);
        try std.testing.expectEqual(cut, a.used);
        try std.testing.expectEqual(null, a.header);
        try std.testing.expect(r.partial());
        const b = r.feed(bytes[cut..]);
        try std.testing.expectEqual(bytes.len - cut, b.used);
        try std.testing.expectEqual(Header{ .type = priority_update_request, .len = 16384 }, b.header.?);
        try std.testing.expect(!r.partial());
    }
}

test "the table of frames and streams" {
    const t = std.testing;
    try t.expectEqual(Verdict.ok, verdict(data, .request, .server));
    try t.expectEqual(Verdict.unexpected, verdict(data, .control, .server));
    try t.expectEqual(Verdict.unexpected, verdict(headers, .control, .client));
    try t.expectEqual(Verdict.ok, verdict(headers, .request, .client));
    for ([_]u62{ cancel_push, settings, goaway }) |f| {
        try t.expectEqual(Verdict.ok, verdict(f, .control, .server));
        try t.expectEqual(Verdict.ok, verdict(f, .control, .client));
        try t.expectEqual(Verdict.unexpected, verdict(f, .request, .server));
        try t.expectEqual(Verdict.unexpected, verdict(f, .request, .client));
    }
    for ([_]u62{ max_push_id, priority_update_request, priority_update_push }) |f| {
        try t.expectEqual(Verdict.ok, verdict(f, .control, .server));
        try t.expectEqual(Verdict.unexpected, verdict(f, .control, .client));
        try t.expectEqual(Verdict.unexpected, verdict(f, .request, .server));
    }
    try t.expectEqual(Verdict.no_push, verdict(push_promise, .request, .client));
    try t.expectEqual(Verdict.unexpected, verdict(push_promise, .request, .server));
    try t.expectEqual(Verdict.unexpected, verdict(push_promise, .control, .client));
    for ([_]u62{ 0x02, 0x06, 0x08, 0x09 }) |f| {
        try t.expectEqual(Verdict.unexpected, verdict(f, .control, .server));
        try t.expectEqual(Verdict.unexpected, verdict(f, .request, .client));
    }
    for ([_]u62{ 0x21, 0x0a, 0x0b, 0x0c, 0x0e, 0x40, std.math.maxInt(u62) }) |f| {
        try t.expectEqual(Verdict.ignore, verdict(f, .control, .server));
        try t.expectEqual(Verdict.ignore, verdict(f, .request, .client));
    }
}
