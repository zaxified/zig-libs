// SPDX-License-Identifier: MIT

//! GSSAPI session encryption (`gssencmode`), as PostgreSQL's protocol documents it
//! ("GSSAPI Session Encryption") and libpq does it: after the server's 'G' answer to
//! GSSENCRequest, the context is established over tokens sent as a 4-byte big-endian
//! length and the token; then every byte both ways travels in packets of the same
//! shape holding a `gss_wrap`ped token, at most 16384 bytes with the length
//! (libpq's PQ_GSS_MAX_PACKET_SIZE). The plaintext per packet is what the
//! provider's `max_plain` allows for 16380 bytes of token. A packet whose token does
//! not unwrap with confidentiality (the provider's `unwrap` refuses it) breaks the
//! connection, as an oversized one does.
//!
//! `Stream` is the transport over the connection's reader and writer, as TLS's is.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const gss = @import("gss.zig");

/// A packet, its 4-byte length included (PQ_GSS_MAX_PACKET_SIZE).
pub const max_packet = 16384;
/// A packet of the context establishment (PQ_GSS_AUTH_BUFFER_SIZE).
pub const max_handshake_packet = 65536;

pub const HandshakeError = gss.Error || error{
    /// The connection failed or closed during the exchange.
    ConnectionLost,
    /// The server answered with an ErrorResponse instead of a token (not
    /// read: the server is not authenticated).
    GssHandshakeRefused,
    /// A token longer than a handshake packet holds.
    GssPacketTooLarge,
};

/// Establishes `ctx` over `r` / `w`, right after the server's 'G'.
pub fn handshake(gpa: Allocator, ctx: gss.Context, r: *Reader, w: *Writer) HandshakeError!void {
    var server: ?[]u8 = null;
    defer if (server) |sv| gpa.free(sv);
    while (true) {
        const st = try ctx.step(gpa, server);
        defer gpa.free(st.token);
        if (server) |sv| gpa.free(sv);
        server = null;
        if (st.token.len > 0) {
            if (st.token.len > max_handshake_packet - 4) return error.GssPacketTooLarge;
            w.writeInt(u32, @intCast(st.token.len), .big) catch return error.ConnectionLost;
            w.writeAll(st.token) catch return error.ConnectionLost;
            w.flush() catch return error.ConnectionLost;
        }
        if (st.complete) return;
        // An ErrorResponse instead of a length: libpq looks at the first byte.
        const first = r.peekByte() catch return error.ConnectionLost;
        if (first == 'E') return error.GssHandshakeRefused;
        const len = r.takeInt(u32, .big) catch return error.ConnectionLost;
        if (len > max_handshake_packet - 4) return error.GssPacketTooLarge;
        const tok = try gpa.alloc(u8, len);
        server = tok;
        r.readSliceAll(tok) catch return error.ConnectionLost;
    }
}

pub const StreamError = gss.Error || error{
    /// A packet longer than PQ_GSS_MAX_PACKET_SIZE, or a token the
    /// provider wrapped past it.
    GssPacketTooLarge,
};

/// The connection's protocol stream, wrapped: `reader` and `writer` carry the
/// plaintext, `inner_r` / `inner_w` the packets.
pub const Stream = struct {
    gpa: Allocator,
    ctx: gss.Context,
    inner_r: *Reader,
    inner_w: *Writer,
    reader: Reader,
    writer: Writer,
    /// The plaintext of the last packet not yet handed to `reader`.
    pending: []u8 = &.{},
    pending_pos: usize = 0,
    /// Why the last read or write failed (`error.ReadFailed` / `WriteFailed`
    /// is all the interfaces say).
    err: ?StreamError = null,

    /// `write_buffer` bounds the plaintext of one packet too (with the
    /// provider's `max_plain`); `read_buffer` holds plaintext read ahead.
    pub fn init(s: *Stream, gpa: Allocator, ctx: gss.Context, inner_r: *Reader, inner_w: *Writer, read_buffer: []u8, write_buffer: []u8) void {
        const plain = @max(1, @min(ctx.maxPlain(max_packet - 4), write_buffer.len));
        s.* = .{
            .gpa = gpa,
            .ctx = ctx,
            .inner_r = inner_r,
            .inner_w = inner_w,
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = read_buffer, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = write_buffer[0..plain] },
        };
    }

    pub fn deinit(s: *Stream) void {
        s.gpa.free(s.pending);
        s.ctx.deinit();
        s.* = undefined;
    }

    fn sendPacket(s: *Stream, plain: []const u8) Writer.Error!void {
        const tok = s.ctx.wrap(s.gpa, plain) catch |e| {
            s.err = e;
            return error.WriteFailed;
        };
        defer s.gpa.free(tok);
        if (tok.len > max_packet - 4) {
            s.err = error.GssPacketTooLarge;
            return error.WriteFailed;
        }
        try s.inner_w.writeInt(u32, @intCast(tok.len), .big);
        try s.inner_w.writeAll(tok);
    }

    fn sendAll(s: *Stream, bytes: []const u8) Writer.Error!void {
        var rest = bytes;
        while (rest.len > 0) {
            const k = @min(rest.len, s.writer.buffer.len);
            try s.sendPacket(rest[0..k]);
            rest = rest[k..];
        }
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const s: *Stream = @fieldParentPtr("writer", w);
        try s.sendAll(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try s.sendAll(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try s.sendAll(last);
        return n + last.len * splat;
    }

    fn flush(w: *Writer) Writer.Error!void {
        const s: *Stream = @fieldParentPtr("writer", w);
        try s.sendAll(w.buffered());
        w.end = 0;
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const s: *Stream = @fieldParentPtr("reader", r);
        while (s.pending_pos == s.pending.len) try s.nextPacket();
        const n = try w.write(limit.sliceConst(s.pending[s.pending_pos..]));
        s.pending_pos += n;
        return n;
    }

    /// Reads and unwraps the next packet into `pending`.
    fn nextPacket(s: *Stream) Reader.StreamError!void {
        s.gpa.free(s.pending);
        s.pending = &.{};
        s.pending_pos = 0;
        const len = s.inner_r.takeInt(u32, .big) catch |e| return e;
        if (len > max_packet - 4) {
            s.err = error.GssPacketTooLarge;
            return error.ReadFailed;
        }
        const tok = s.inner_r.take(len) catch |e| return e;
        s.pending = s.ctx.unwrap(s.gpa, tok) catch |e| {
            s.err = e;
            return error.ReadFailed;
        };
    }

    /// The packets received whole in the inner reader are unwrapped into
    /// `reader` while it has room for the largest one (so that the messages
    /// in them count as buffered).
    pub fn unwrapBuffered(s: *Stream) Reader.StreamError!void {
        while (true) {
            const b = s.inner_r.buffered();
            if (b.len < 4) return;
            const len = std.mem.readInt(u32, b[0..4], .big);
            if (len > max_packet - 4 or b.len < 4 + len) return;
            if (s.reader.buffer.len - s.reader.bufferedLen() < max_packet) return;
            try s.reader.fillMore();
        }
    }
};

const testing = std.testing;

/// A stand-in context: "W" in front of the plaintext is its wrap; a token
/// without it does not unwrap (no confidentiality).
const Mock = struct {
    max: usize = max_packet,
    steps: usize = 0,
    deinits: usize = 0,
    /// The first step's token has this many bytes (0: "tok1").
    big: usize = 0,
    /// Any server token completes the context.
    accept_any: bool = false,
    fail_wrap: bool = false,

    fn context(m: *Mock) gss.Context {
        return .{ .ptr = m, .vtable = &vt };
    }
    const vt: gss.Context.VTable = .{ .step = step, .wrap = wrap, .unwrap = unwrap, .max_plain = maxPlain, .deinit = deinit };
    fn step(ptr: *anyopaque, gpa: Allocator, server: ?[]const u8) gss.Error!gss.Step {
        const m: *Mock = @ptrCast(@alignCast(ptr));
        m.steps += 1;
        if (server) |sv| {
            if (!m.accept_any and !std.mem.eql(u8, sv, "srv1")) return error.GssFailed;
            return .{ .complete = true };
        }
        if (m.big != 0) {
            const t = try gpa.alloc(u8, m.big);
            @memset(t, 't');
            return .{ .token = t, .complete = false };
        }
        return .{ .token = try gpa.dupe(u8, "tok1"), .complete = false };
    }
    fn wrap(ptr: *anyopaque, gpa: Allocator, plain: []const u8) gss.Error![]u8 {
        const m: *Mock = @ptrCast(@alignCast(ptr));
        if (m.fail_wrap) return error.GssFailed;
        const out = try gpa.alloc(u8, plain.len + 1);
        out[0] = 'W';
        @memcpy(out[1..], plain);
        return out;
    }
    fn unwrap(_: *anyopaque, gpa: Allocator, tok: []const u8) gss.Error![]u8 {
        if (tok.len == 0 or tok[0] != 'W') return error.GssFailed;
        return gpa.dupe(u8, tok[1..]);
    }
    fn maxPlain(ptr: *anyopaque, max_token: usize) usize {
        const m: *Mock = @ptrCast(@alignCast(ptr));
        return @min(m.max, max_token - 1);
    }
    fn deinit(ptr: *anyopaque) void {
        const m: *Mock = @ptrCast(@alignCast(ptr));
        m.deinits += 1;
    }
};

fn packet(comptime tok: []const u8) []const u8 {
    const out = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, tok.len, .big);
        break :blk len ++ tok[0..tok.len].*;
    };
    return &out;
}

test "handshake: tokens out and in as length-prefixed packets until the context is established" {
    var m: Mock = .{};
    var r: Reader = .fixed(packet("srv1"));
    var buf: [64]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try handshake(testing.allocator, m.context(), &r, &w);
    try testing.expectEqualSlices(u8, packet("tok1"), w.buffered());
    try testing.expectEqual(@as(usize, 2), m.steps);
}

test "handshake: the server's ErrorResponse, an oversized token, a closed connection, a token that does not verify" {
    var buf: [64]u8 = undefined;
    {
        var m: Mock = .{};
        var r: Reader = .fixed("E\x00\x00\x00\x10SFATAL\x00");
        var w: Writer = .fixed(&buf);
        try testing.expectError(error.GssHandshakeRefused, handshake(testing.allocator, m.context(), &r, &w));
    }
    {
        var m: Mock = .{};
        var r: Reader = .fixed("\x00\x01\x00\x00");
        var w: Writer = .fixed(&buf);
        try testing.expectError(error.GssPacketTooLarge, handshake(testing.allocator, m.context(), &r, &w));
    }
    {
        var m: Mock = .{};
        var r: Reader = .fixed("\x00\x00\x00\x08srv");
        var w: Writer = .fixed(&buf);
        try testing.expectError(error.ConnectionLost, handshake(testing.allocator, m.context(), &r, &w));
    }
    {
        var m: Mock = .{};
        var r: Reader = .fixed(packet("bad!"));
        var w: Writer = .fixed(&buf);
        try testing.expectError(error.GssFailed, handshake(testing.allocator, m.context(), &r, &w));
    }
}

test "Stream: writes go out as wrapped packets of at most max_plain; reads unwrap them" {
    var m: Mock = .{ .max = 4 };
    var r: Reader = .fixed(comptime (packet("Whello") ++ packet("W, ") ++ packet("Wworld")));
    var out: [128]u8 = undefined;
    var w: Writer = .fixed(&out);
    var rb: [64]u8 = undefined;
    var wb: [64]u8 = undefined;
    var s: Stream = undefined;
    s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
    defer s.deinit();
    try testing.expectEqual(@as(usize, 4), s.writer.buffer.len);
    try s.writer.writeAll("abcdefghij");
    try s.writer.flush();
    try testing.expectEqualSlices(u8, comptime (packet("Wabcd") ++ packet("Wefgh") ++ packet("Wij")), w.buffered());
    var got: [12]u8 = undefined;
    try s.reader.readSliceAll(&got);
    try testing.expectEqualStrings("hello, world", &got);
    try testing.expectError(error.EndOfStream, s.reader.takeByte());
}

test "Stream: an oversized packet, a token without confidentiality, a wrap past the packet limit" {
    var rb: [64]u8 = undefined;
    var wb: [64]u8 = undefined;
    var out: [64]u8 = undefined;
    {
        var m: Mock = .{};
        var r: Reader = .fixed("\x00\x00\x40\x00");
        var w: Writer = .fixed(&out);
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try testing.expectError(error.ReadFailed, s.reader.takeByte());
        try testing.expectEqual(@as(?StreamError, error.GssPacketTooLarge), s.err);
    }
    {
        var m: Mock = .{};
        var r: Reader = .fixed(packet("plain"));
        var w: Writer = .fixed(&out);
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try testing.expectError(error.ReadFailed, s.reader.takeByte());
        try testing.expectEqual(@as(?StreamError, error.GssFailed), s.err);
    }
    {
        // A provider that claims more plaintext than a packet holds.
        var m: Mock = .{};
        var r: Reader = .fixed("");
        var big_out: [max_packet * 2]u8 = undefined;
        var w: Writer = .fixed(&big_out);
        var big_wb: [max_packet]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &big_wb);
        defer s.deinit();
        s.writer.buffer = &big_wb; // past what max_plain allowed
        try s.writer.writeAll(&@as([max_packet]u8, @splat('x')));
        try testing.expectError(error.WriteFailed, s.writer.flush());
        try testing.expectEqual(@as(?StreamError, error.GssPacketTooLarge), s.err);
    }
}

test "Stream.unwrapBuffered: whole packets already received count as buffered plaintext" {
    var m: Mock = .{};
    var r: Reader = .fixed(comptime (packet("Wab") ++ packet("Wcd") ++ "\x00\x00"));
    var out: [8]u8 = undefined;
    var w: Writer = .fixed(&out);
    var rb: [3 * max_packet]u8 = undefined;
    var wb: [64]u8 = undefined;
    var s: Stream = undefined;
    s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
    defer s.deinit();
    try s.unwrapBuffered();
    try testing.expectEqualStrings("abcd", s.reader.buffered());
}

/// A writer that sends only when drained: what a flush hands on is in `list`.
const Sink = struct {
    list: std.ArrayList(u8) = .empty,
    w: Writer,

    fn init(buffer: []u8) Sink {
        return .{ .w = .{ .buffer = buffer, .vtable = &.{ .drain = drain } } };
    }

    fn deinit(k: *Sink) void {
        k.list.deinit(testing.allocator);
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const k: *Sink = @fieldParentPtr("w", w);
        k.list.appendSlice(testing.allocator, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            k.list.appendSlice(testing.allocator, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| k.list.appendSlice(testing.allocator, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }
};

/// The plaintext in the packets of `bytes` (the mock's "W" dropped); the packets must be whole.
fn plainOf(bytes: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(testing.allocator);
    var i: usize = 0;
    while (i < bytes.len) {
        const len = std.mem.readInt(u32, bytes[i..][0..4], .big);
        try testing.expectEqual(@as(u8, 'W'), bytes[i + 4]);
        try out.appendSlice(testing.allocator, bytes[i + 5 ..][0 .. len - 1]);
        i += 4 + len;
    }
    return out.toOwnedSlice(testing.allocator);
}

test "handshake: a token goes out when the handshake hands it on, not when the writer happens to fill" {
    var m: Mock = .{};
    var r: Reader = .fixed(packet("srv1"));
    var buf: [64]u8 = undefined;
    var k: Sink = .init(&buf);
    defer k.deinit();
    try handshake(testing.allocator, m.context(), &r, &k.w);
    try testing.expectEqualSlices(u8, packet("tok1"), k.list.items);
}

test "handshake: a token of exactly a handshake packet's room is sent, one byte more is refused" {
    const room = max_handshake_packet - 4;
    const a = testing.allocator;
    const out = try a.alloc(u8, max_handshake_packet + 8);
    defer a.free(out);
    {
        var m: Mock = .{ .big = room };
        var r: Reader = .fixed(packet("srv1"));
        var w: Writer = .fixed(out);
        try handshake(a, m.context(), &r, &w);
        try testing.expectEqual(@as(usize, 4 + room), w.buffered().len);
        try testing.expectEqual(@as(u32, room), std.mem.readInt(u32, w.buffered()[0..4], .big));
    }
    {
        var m: Mock = .{ .big = room + 1 };
        var r: Reader = .fixed(packet("srv1"));
        var w: Writer = .fixed(out);
        try testing.expectError(error.GssPacketTooLarge, handshake(a, m.context(), &r, &w));
        try testing.expectEqual(@as(usize, 0), w.buffered().len);
    }
}

test "handshake: a server token of exactly a handshake packet's room is read, one byte more is refused" {
    const room = max_handshake_packet - 4;
    const a = testing.allocator;
    const in = try a.alloc(u8, 4 + room);
    defer a.free(in);
    std.mem.writeInt(u32, in[0..4], room, .big);
    @memset(in[4..], 's');
    var buf: [64]u8 = undefined;
    {
        var m: Mock = .{ .accept_any = true };
        var r: Reader = .fixed(in);
        var w: Writer = .fixed(&buf);
        try handshake(a, m.context(), &r, &w);
        try testing.expectEqual(@as(usize, 2), m.steps);
    }
    {
        std.mem.writeInt(u32, in[0..4], room + 1, .big);
        var m: Mock = .{ .accept_any = true };
        var r: Reader = .fixed(in);
        var w: Writer = .fixed(&buf);
        try testing.expectError(error.GssPacketTooLarge, handshake(a, m.context(), &r, &w));
    }
}

test "Stream: the packet's plaintext room is the provider's, at least one byte, and within the packet" {
    var rb: [64]u8 = undefined;
    var wb: [max_packet]u8 = undefined;
    var out: [8]u8 = undefined;
    var r: Reader = .fixed("");
    var w: Writer = .fixed(&out);
    {
        // A provider that offers no room still moves a byte per packet.
        var m: Mock = .{ .max = 0 };
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try testing.expectEqual(@as(usize, 1), s.writer.buffer.len);
    }
    {
        // The token may be max_packet - 4 bytes; the mock's wrap adds one.
        var m: Mock = .{};
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try testing.expectEqual(@as(usize, max_packet - 5), s.writer.buffer.len);
    }
}

test "Stream: a token of exactly max_packet - 4 bytes goes out; a failing wrap is the write's error" {
    var rb: [64]u8 = undefined;
    var wb: [max_packet]u8 = undefined;
    var out: [2 * max_packet]u8 = undefined;
    var r: Reader = .fixed("");
    {
        var m: Mock = .{};
        var w: Writer = .fixed(&out);
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.writer.writeAll(&@as([max_packet - 5]u8, @splat('x')));
        try s.writer.flush();
        try testing.expectEqual(@as(usize, max_packet), w.buffered().len);
        try testing.expectEqual(@as(u32, max_packet - 4), std.mem.readInt(u32, w.buffered()[0..4], .big));
        try testing.expectEqual(@as(?StreamError, null), s.err);
    }
    {
        var m: Mock = .{ .fail_wrap = true };
        var w: Writer = .fixed(&out);
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.writer.writeAll("a");
        try testing.expectError(error.WriteFailed, s.writer.flush());
        try testing.expectEqual(@as(?StreamError, error.GssFailed), s.err);
    }
}

test "Stream: the last byte of a write goes out; a flush sends what is buffered once" {
    var m: Mock = .{ .max = 4 };
    var r: Reader = .fixed("");
    var out: [128]u8 = undefined;
    var w: Writer = .fixed(&out);
    var rb: [64]u8 = undefined;
    var wb: [64]u8 = undefined;
    var s: Stream = undefined;
    s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
    defer s.deinit();
    try s.writer.writeAll("abcde");
    try s.writer.flush();
    try testing.expectEqualSlices(u8, comptime (packet("Wabcd") ++ packet("We")), w.buffered());
    w.end = 0;
    try s.writer.writeAll("xy");
    try s.writer.flush();
    try s.writer.flush();
    try testing.expectEqualSlices(u8, packet("Wxy"), w.buffered());
}

test "Stream: what a write buffered goes before what it drains; vectors and splats are all sent and counted" {
    var m: Mock = .{ .max = 4 };
    var r: Reader = .fixed("");
    var out: [256]u8 = undefined;
    var w: Writer = .fixed(&out);
    var rb: [64]u8 = undefined;
    var wb: [64]u8 = undefined;
    var s: Stream = undefined;
    s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
    defer s.deinit();
    try s.writer.writeAll("ab");
    // "ab" is buffered (2 of 4); 3 + 2 * 3 more do not fit: a drain.
    const n = try s.writer.writeSplat(&.{ "abc", "def" }, 2);
    try testing.expectEqual(@as(usize, 9), n);
    try testing.expectEqual(@as(usize, 0), s.writer.end);
    try s.writer.flush();
    const plain = try plainOf(w.buffered());
    defer testing.allocator.free(plain);
    try testing.expectEqualStrings("ababcdefdef", plain);
}

test "Stream: a partly read packet goes on where it stopped" {
    var m: Mock = .{};
    var r: Reader = .fixed(comptime packet("Whello, world"));
    var out: [8]u8 = undefined;
    var w: Writer = .fixed(&out);
    // The read buffer is smaller than the packet: several pulls.
    var rb: [4]u8 = undefined;
    var wb: [64]u8 = undefined;
    var s: Stream = undefined;
    s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
    defer s.deinit();
    var got: [12]u8 = undefined;
    for (&got) |*b| b.* = try s.reader.takeByte();
    try testing.expectEqualStrings("hello, world", &got);
}

test "Stream: a packet of exactly max_packet - 4 bytes is read" {
    var m: Mock = .{};
    var data: [max_packet]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], max_packet - 4, .big);
    data[4] = 'W';
    @memset(data[5..], 'a');
    var r: Reader = .fixed(&data);
    var out: [8]u8 = undefined;
    var w: Writer = .fixed(&out);
    var rb: [64]u8 = undefined;
    var wb: [64]u8 = undefined;
    var s: Stream = undefined;
    s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
    defer s.deinit();
    try testing.expectEqual(@as(u8, 'a'), try s.reader.takeByte());
    try testing.expectEqual(@as(?StreamError, null), s.err);
}

test "Stream.unwrapBuffered: the edges of a whole packet, of the packet limit and of the room" {
    var wb: [64]u8 = undefined;
    var out: [8]u8 = undefined;
    // Exactly one packet received and nothing more.
    {
        var m: Mock = .{};
        var r: Reader = .fixed(comptime packet("Wab"));
        var w: Writer = .fixed(&out);
        var rb: [3 * max_packet]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.unwrapBuffered();
        try testing.expectEqualStrings("ab", s.reader.buffered());
    }
    // A packet only partly received waits.
    {
        var m: Mock = .{};
        var r: Reader = .fixed("\x00\x00\x00\x0aWab");
        var w: Writer = .fixed(&out);
        var rb: [3 * max_packet]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.unwrapBuffered();
        try testing.expectEqual(@as(usize, 0), s.reader.bufferedLen());
    }
    // A header alone, of an empty token: a whole packet, which does not unwrap.
    {
        var m: Mock = .{};
        var r: Reader = .fixed("\x00\x00\x00\x00");
        var w: Writer = .fixed(&out);
        var rb: [3 * max_packet]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try testing.expectError(error.ReadFailed, s.unwrapBuffered());
    }
    // A token of max_packet - 4 bytes is unwrapped; one byte more is left to the read, which refuses it.
    {
        var m: Mock = .{};
        var data: [4 + max_packet - 4]u8 = undefined;
        std.mem.writeInt(u32, data[0..4], max_packet - 4, .big);
        data[4] = 'W';
        @memset(data[5..], 'a');
        var r: Reader = .fixed(&data);
        var w: Writer = .fixed(&out);
        var rb: [3 * max_packet]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.unwrapBuffered();
        try testing.expectEqual(@as(usize, max_packet - 5), s.reader.bufferedLen());
    }
    {
        var m: Mock = .{};
        var data: [4 + max_packet - 3]u8 = undefined;
        std.mem.writeInt(u32, data[0..4], max_packet - 3, .big);
        data[4] = 'W';
        @memset(data[5..], 'a');
        var r: Reader = .fixed(&data);
        var w: Writer = .fixed(&out);
        var rb: [3 * max_packet]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.unwrapBuffered();
        try testing.expectEqual(@as(usize, 0), s.reader.bufferedLen());
        try testing.expectEqual(@as(?StreamError, null), s.err);
    }
    // The room: less than a whole packet's worth, nothing is unwrapped; exactly that, it is.
    {
        var m: Mock = .{};
        var r: Reader = .fixed(comptime packet("Wab"));
        var w: Writer = .fixed(&out);
        var rb: [max_packet - 1]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.unwrapBuffered();
        try testing.expectEqual(@as(usize, 0), s.reader.bufferedLen());
    }
    {
        var m: Mock = .{};
        var r: Reader = .fixed(comptime packet("Wab"));
        var w: Writer = .fixed(&out);
        var rb: [max_packet]u8 = undefined;
        var s: Stream = undefined;
        s.init(testing.allocator, m.context(), &r, &w, &rb, &wb);
        defer s.deinit();
        try s.unwrapBuffered();
        try testing.expectEqualStrings("ab", s.reader.buffered());
    }
}
