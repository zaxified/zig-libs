// SPDX-License-Identifier: MIT

//! Cuts a stream of octets, in pieces of any size, into packets.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Framer = struct {
    /// The longest packet taken, its length field not counted.
    max_packet: u32,
    head: [4]u8 = undefined,
    head_len: u8 = 0,
    /// A packet that came in pieces is put together here.
    packet: []u8 = &.{},
    packet_len: u32 = 0,

    pub const Error = Allocator.Error || error{
        /// Its length field says more than `max_packet`. Nothing was allocated.
        PacketTooLong,
        /// A packet of no octets.
        MalformedPacket,
    };

    pub fn deinit(f: *Framer, gpa: Allocator) void {
        gpa.free(f.packet);
        f.* = undefined;
    }

    /// The next packet without its length field, or null when `bytes` is used
    /// up before one is whole. It borrows from `bytes` or, until the next
    /// call, from here. After `OutOfMemory` the call may be repeated.
    pub fn next(f: *Framer, gpa: Allocator, bytes: *[]const u8) Error!?[]const u8 {
        if (f.head_len == 0 and bytes.len >= 4) {
            const len = std.mem.readInt(u32, bytes.*[0..4], .big);
            try f.check(len);
            if (bytes.len - 4 >= len) {
                const body = bytes.*[4..][0..len];
                bytes.* = bytes.*[4 + len ..];
                return body;
            }
        }
        if (f.head_len < 4) {
            const n = @min(4 - f.head_len, bytes.len);
            @memcpy(f.head[f.head_len..][0..n], bytes.*[0..n]);
            f.head_len += @intCast(n);
            bytes.* = bytes.*[n..];
            if (f.head_len < 4) return null;
        }
        const len = std.mem.readInt(u32, &f.head, .big);
        try f.check(len);
        if (f.packet.len < len) {
            // Nothing of this packet is in the old one.
            const bigger = try gpa.alloc(u8, @min(f.max_packet, @max(len, 4096)));
            gpa.free(f.packet);
            f.packet = bigger;
        }
        const n = @min(len - f.packet_len, bytes.len);
        @memcpy(f.packet[f.packet_len..][0..n], bytes.*[0..n]);
        f.packet_len += @intCast(n);
        bytes.* = bytes.*[n..];
        if (f.packet_len < len) return null;
        f.head_len = 0;
        f.packet_len = 0;
        return f.packet[0..len];
    }

    /// Gives a packet back, to come out of `next` once more. `before` is what
    /// `bytes` was when `next` was called.
    pub fn putBack(f: *Framer, body: []const u8, bytes: *[]const u8, before: []const u8) void {
        if (body.ptr == f.packet.ptr) {
            f.head_len = 4;
            f.packet_len = @intCast(body.len);
        } else bytes.* = before;
    }

    /// Whether a part of a packet has come and its end has not.
    pub fn midPacket(f: *const Framer) bool {
        return f.head_len != 0;
    }

    fn check(f: *const Framer, len: u32) Error!void {
        if (len > f.max_packet) return error.PacketTooLong;
        if (len == 0) return error.MalformedPacket;
    }
};

const testing = std.testing;

test "packets come out whole however they are cut" {
    const stream = "\x00\x00\x00\x03abc" ++ "\x00\x00\x00\x01d" ++ "\x00\x00\x00\x02ef";
    for (1..stream.len + 1) |piece| {
        var f: Framer = .{ .max_packet = 3 };
        defer f.deinit(testing.allocator);
        var out: [16]u8 = undefined;
        var n: usize = 0;
        var rest: []const u8 = stream;
        while (rest.len != 0) {
            var bytes = rest[0..@min(piece, rest.len)];
            rest = rest[bytes.len..];
            while (try f.next(testing.allocator, &bytes)) |body| {
                @memcpy(out[n..][0..body.len], body);
                n += body.len;
                out[n] = '|';
                n += 1;
            }
            try testing.expectEqual(@as(usize, 0), bytes.len);
        }
        try testing.expectEqualStrings("abc|d|ef|", out[0..n]);
        try testing.expect(!f.midPacket());
    }
}

test "a length out of bounds is refused, in one piece and in four" {
    for ([_][]const u8{ "\x00\x00\x00\x04", "\xff\xff\xff\xff" }) |head| {
        for ([_]usize{ 1, 4 }) |piece| {
            var f: Framer = .{ .max_packet = 3 };
            defer f.deinit(testing.failing_allocator);
            var rest = head;
            const err: ?Framer.Error = while (rest.len != 0) {
                var bytes = rest[0..piece];
                rest = rest[piece..];
                _ = f.next(testing.failing_allocator, &bytes) catch |err| break err;
            } else null;
            try testing.expectEqual(@as(?Framer.Error, error.PacketTooLong), err);
        }
    }
    var f: Framer = .{ .max_packet = 3 };
    var bytes: []const u8 = "\x00\x00\x00\x00";
    try testing.expectError(error.MalformedPacket, f.next(testing.failing_allocator, &bytes));
}
