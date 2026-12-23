// SPDX-License-Identifier: MIT

//! The readable tail of a run: the last lines of what happened, datagrams decoded with our own
//! codecs. Filled only when a failing run is repeated, so an ordinary run pays nothing.

const std = @import("std");
const quic_crypto = @import("quic-crypto");
const packet = @import("../packet.zig");
const packet_number = @import("../packet_number.zig");
const frame = @import("../frame.zig");
const api = @import("api.zig");

pub const lines_kept = 40;
const line_max = 240;

pub const Ring = struct {
    lines: [lines_kept][line_max]u8 = undefined,
    lens: [lines_kept]usize = @splat(0),
    count: usize = 0,
    /// Largest packet number decoded per direction.
    largest: [2]?u62 = .{ null, null },

    pub fn add(r: *Ring, comptime fmt: []const u8, args: anytype) void {
        var w: std.Io.Writer = .fixed(&r.lines[r.count % lines_kept]);
        // A line that does not fit is cut.
        w.print(fmt, args) catch {};
        r.lens[r.count % lines_kept] = w.end;
        r.count += 1;
    }

    /// Lines from the oldest kept to the newest.
    pub fn line(r: *const Ring, i: usize) ?[]const u8 {
        const kept = @min(r.count, lines_kept);
        if (i >= kept) return null;
        const at = (r.count - kept + i) % lines_kept;
        return r.lines[at][0..r.lens[at]];
    }

    /// One datagram as sent, decoded with the sender's keys.
    pub fn datagram(r: *Ring, t_us: u64, dir: u1, keys: ?*const api.TraceKeys, bytes: []const u8, note: []const u8) void {
        var text: [line_max]u8 = undefined;
        var w: std.Io.Writer = .fixed(&text);
        if (keys) |k| describe(&w, if (dir == 0) &k.client else &k.server, k.cid_len, &r.largest[dir], bytes) catch {};
        r.add("{d:>9.3}ms {s} {d}B{s}{s}", .{
            @as(f64, @floatFromInt(t_us)) / 1000.0, if (dir == 0) "C>S" else "S>C", bytes.len, note, w.buffered(),
        });
    }
};

/// Appends what `bytes` (one datagram, still protected) holds.
pub fn describe(w: *std.Io.Writer, keys: *const quic_crypto.Keys, cid_len: u8, largest: *?u62, bytes: []const u8) !void {
    var copy: [2048]u8 = undefined;
    if (bytes.len > copy.len) return w.writeAll(" (too long to decode)");
    @memcpy(copy[0..bytes.len], bytes);
    var walk = packet.Walker.init(copy[0..bytes.len], .{ .short_dcid_len = cid_len });
    while (walk.next()) |p| switch (p) {
        .short => |s| {
            var plain: [2048]u8 = undefined;
            const got = open(keys, s, largest.*, &plain) orelse return w.writeAll(" (does not decrypt)");
            largest.* = @max(largest.* orelse 0, got.pn);
            try w.print(" pn={d}", .{got.pn});
            try frames(w, got.payload);
        },
        else => try w.print(" [{s} {d}B]", .{ @tagName(p), p.bytes().len }),
    };
}

pub const Opened = struct { pn: u62, payload: []u8 };

/// Removes both protections of a 1-RTT packet, in place and into `out`. Null if it does not
/// authenticate.
pub fn open(keys: *const quic_crypto.Keys, s: packet.Short, largest: ?u62, out: []u8) ?Opened {
    if (s.bytes.len < s.pn_offset + 20) return null;
    const mask = keys.header.mask(s.bytes[s.pn_offset + 4 ..][0..16]);
    const removed = quic_crypto.headerprot.remove(s.bytes, .short, s.pn_offset, mask) catch return null;
    const head = s.pn_offset + removed.pn_len;
    const pn = packet_number.decodeBytes(largest, s.bytes[s.pn_offset..head]) catch return null;
    if (s.bytes.len < head + 16) return null;
    const n = keys.packet.open(pn, s.bytes[0..head], s.bytes[head..], out) catch return null;
    return .{ .pn = pn, .payload = out[0..n] };
}

fn frames(w: *std.Io.Writer, payload: []const u8) !void {
    var it = frame.Iterator.init(payload);
    while (it.next() catch return w.writeAll(" (bad frame)")) |f| switch (f) {
        .padding => |n| try w.print(" PADDING*{d}", .{n}),
        .ack => |a| {
            try w.writeAll(" ACK");
            var ranges = a.ranges();
            var n: usize = 0;
            while (ranges.next()) |g| : (n += 1) {
                if (n == 3) {
                    try w.writeAll(" ...");
                    break;
                }
                try w.print(" {d}..{d}", .{ g.smallest, g.largest });
            }
            if (a.ecn) |e| try w.print(" ce={d}", .{e.ce});
        },
        .stream => |s| try w.print(" STREAM id={d} off={d} len={d}{s}", .{ @backingInt(s.id), s.offset, s.data.len, if (s.fin) " FIN" else "" }),
        .reset_stream => |s| try w.print(" RESET_STREAM id={d} final={d}", .{ @backingInt(s.id), s.final_size }),
        .stop_sending => |s| try w.print(" STOP_SENDING id={d}", .{@backingInt(s.id)}),
        .connection_close => |c| try w.print(" CONNECTION_CLOSE code={d}", .{@backingInt(c.code)}),
        .application_close => |c| try w.print(" APPLICATION_CLOSE code={d}", .{c.code}),
        else => try w.print(" {s}", .{@tagName(f)}),
    };
}
