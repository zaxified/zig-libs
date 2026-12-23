// SPDX-License-Identifier: MIT

//! A function generic over the transport, and the smallest type that meets the contract: a connection
//! to itself, where what is written to a stream can be read back from it. A real adapter keeps the
//! octets of a QUIC connection in the same places.

const std = @import("std");
const transport = @import("http3").transport;
const StreamId = transport.StreamId;

const Loop = struct {
    octets: [16]u8 = undefined,
    len: usize = 0,
    fin: bool = false,
    is_open: bool = false,
    is_closed: bool = false,
    /// Told since octets, room or the end came.
    told: struct { readable: bool = true, writable: bool = true, closed: bool = true } = .{},

    pub const caps: transport.Caps = .{
        .borrowed_write = false,
        .priorities = false,
        .per_stream_backpressure = false,
        .wide_error_codes = true,
    };
    const only = StreamId.init(.client, .bidi, 0);

    pub fn event(l: *Loop) ?transport.Event {
        if (!l.told.readable) {
            l.told.readable = true;
            return .{ .readable = only };
        }
        if (!l.told.writable and l.len < l.octets.len) {
            l.told.writable = true;
            return .{ .writable = only };
        }
        if (l.told.closed) return null;
        l.told.closed = true;
        return .{ .closed = .local };
    }
    pub fn acceptStream(_: *Loop, _: transport.Dir) transport.AcceptError!?StreamId {
        return null;
    }
    pub fn openStream(l: *Loop, dir: transport.Dir) transport.OpenError!StreamId {
        if (l.is_closed) return error.Closed;
        if (l.is_open or dir == .uni) return error.StreamLimit;
        l.is_open = true;
        return only;
    }
    pub fn peek(l: *Loop, id: StreamId) transport.ReadError!transport.Readable {
        if (!l.is_open or id != only) return error.UnknownStream;
        return .{ .bytes = l.octets[0..l.len], .fin = l.fin };
    }
    pub fn consume(l: *Loop, _: StreamId, n: usize) void {
        const taken = @min(n, l.len);
        std.mem.copyForwards(u8, l.octets[0 .. l.len - taken], l.octets[taken..l.len]);
        l.len -= taken;
        if (l.fin and l.len == 0) l.is_open = false;
    }
    pub fn write(l: *Loop, id: StreamId, bytes: []const u8) transport.WriteError!usize {
        if (!l.is_open or id != only) return error.UnknownStream;
        if (l.fin) return error.Finished;
        const n = @min(bytes.len, l.octets.len - l.len);
        @memcpy(l.octets[l.len..][0..n], bytes[0..n]);
        l.len += n;
        if (n != 0) l.told.readable = false;
        if (n < bytes.len) l.told.writable = false;
        return n;
    }
    pub fn finish(l: *Loop, id: StreamId) transport.FinishError!void {
        if (!l.is_open or id != only) return error.UnknownStream;
        l.fin = true;
        l.told.readable = false;
    }
    pub fn reset(l: *Loop, _: StreamId, _: u62) void {
        l.is_open = false;
    }
    pub fn stopSending(l: *Loop, _: StreamId, _: u62) void {
        l.is_open = false;
    }
    pub fn setPriority(_: *Loop, _: StreamId, _: transport.Priority) void {}
    pub fn close(l: *Loop, _: u62, _: []const u8) void {
        if (l.is_closed) return;
        l.* = .{ .is_closed = true, .told = .{ .closed = false } };
    }
    pub fn alpn(_: *const Loop) []const u8 {
        return "h3";
    }
    pub fn peer(_: *const Loop) ?transport.Address {
        return null;
    }
    pub fn earlyData(_: *const Loop) bool {
        return false;
    }
};

/// Sends `text` on a stream of any transport and prints what comes back.
fn echo(comptime T: type, t: *T, text: []const u8) !void {
    comptime transport.assertTransport(T);
    const id = try t.openStream(.bidi);
    // A write may be short: the rest waits for `writable`.
    var sent = try t.write(id, text);
    while (t.event()) |e| switch (e) {
        .writable => {
            sent += try t.write(id, text[sent..]);
            if (sent == text.len) try t.finish(id);
        },
        .readable => while (true) {
            const got = try t.peek(id);
            if (got.bytes.len == 0 and !got.fin) break;
            std.debug.print("{s}|", .{got.bytes});
            t.consume(id, got.bytes.len);
            if (got.fin) {
                std.debug.print(" the end\n", .{});
                t.close(0x100, "done");
                break;
            }
        },
        .closed => |why| std.debug.print("closed: {t}\n", .{why}),
        else => return error.Unexpected,
    };
}

pub fn main() !void {
    var loop: Loop = .{};
    try echo(Loop, &loop, "what is written to a stream is read from it");
}
