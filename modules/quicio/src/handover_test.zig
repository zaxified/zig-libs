// SPDX-License-Identifier: MIT

const std = @import("std");
const testing = std.testing;
const quic = @import("quic");
const Handover = @import("handover.zig").Handover;
const Batch = quic.endpoint.Batch;

const here: quic.Address = .{ .ip4 = .loopback(1) };
const there: quic.Address = .{ .ip4 = .loopback(2) };

fn datagram(bytes: []u8) Batch {
    return .{ .local = here, .remote = there, .ecn = .ce, .bytes = bytes };
}

test "handover: what went in comes out in order as a copy, and a full one or a large datagram is refused" {
    var h: Handover = try .init(testing.allocator, 3, 8);
    defer h.deinit(testing.allocator);
    try testing.expectEqual(@as(?Batch, null), h.front());
    var bytes: [9]u8 = "abcdefghi".*;
    try testing.expect(!h.push(&datagram(&bytes)));
    // More than one time round.
    for (0..5) |round| {
        for (0..3) |i| {
            bytes[0] = @intCast(round * 3 + i);
            try testing.expect(h.push(&datagram(bytes[0 .. 6 + i])));
        }
        try testing.expect(!h.push(&datagram(bytes[0..1])));
        for (0..3) |i| {
            const b = h.front().?;
            try testing.expectEqual(@as(u8, @intCast(round * 3 + i)), b.bytes[0]);
            try testing.expectEqualStrings("bcdefgh"[0 .. 5 + i], b.bytes[1..]);
            try testing.expect(b.handed and b.ecn == .ce and b.segment_size == 0);
            try testing.expect(b.local.eql(&here) and b.remote.eql(&there));
            h.done();
        }
        try testing.expectEqual(@as(?Batch, null), h.front());
    }
}

test "handover: failures of the allocator leave nothing behind" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn f(gpa: std.mem.Allocator) !void {
            var h: Handover = try .init(gpa, 4, 16);
            h.deinit(gpa);
        }
    }.f, .{});
}

const Mail = struct {
    h: Handover,
    sent: [3]u32 = @splat(0),
    over: std.atomic.Value(u32) = .init(0),

    fn post(m: *Mail, who: u8) void {
        var bytes: [64]u8 = undefined;
        for (0..50_000) |_| {
            @memset(&bytes, who);
            std.mem.writeInt(u32, bytes[1..5], m.sent[who], .little);
            // Full: the next one takes the number, so the reader finds no gap.
            if (m.h.push(&datagram(&bytes))) m.sent[who] += 1;
        }
        _ = m.over.fetchAdd(1, .release);
    }
};

test "handover: from several threads nothing is lost that was taken, mixed up or changed" {
    var m: Mail = .{ .h = try .init(testing.allocator, 16, 64) };
    defer m.h.deinit(testing.allocator);
    var threads: [3]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Mail.post, .{ &m, @as(u8, @intCast(i)) });
    var got: [3]u32 = @splat(0);
    var wrong: u32 = 0;
    while (true) {
        const over = m.over.load(.acquire) == threads.len;
        const b = m.h.front() orelse {
            if (over) break;
            std.atomic.spinLoopHint();
            continue;
        };
        const who = b.bytes[0];
        if (who >= got.len or std.mem.readInt(u32, b.bytes[1..5], .little) != got[who] or !std.mem.allEqual(u8, b.bytes[5..], who)) wrong += 1;
        if (who < got.len) got[who] += 1;
        m.h.done();
    }
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 0), wrong);
    try testing.expectEqualSlices(u32, &m.sent, &got);
    // One of them may have found it full every time; as many as it holds came through.
    try testing.expect(got[0] + got[1] + got[2] >= 16);
}
