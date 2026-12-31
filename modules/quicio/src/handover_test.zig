// SPDX-License-Identifier: MIT

const std = @import("std");
const testing = std.testing;
const quic = @import("quic");
const Handover = @import("handover.zig").Handover;
const Slabs = @import("handover.zig").Slabs;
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

test "handover: what a socket's one reader placed comes out as the socket's, between what endpoints handed over" {
    var h: Handover = try .init(testing.allocator, 3, 8);
    defer h.deinit(testing.allocator);
    var bytes: [9]u8 = "abcdefghi".*;
    try testing.expect(!h.pushPlaced(&datagram(&bytes)));
    try testing.expect(h.push(&datagram(bytes[0..3])));
    try testing.expect(h.pushPlaced(&datagram(bytes[0..4])));
    try testing.expect(h.push(&datagram(bytes[0..5])));
    try testing.expect(!h.pushPlaced(&datagram(bytes[0..1])));
    for ([_]bool{ true, false, true }, 3..) |handed, len| {
        const b = h.front().?;
        try testing.expectEqualStrings("abcde"[0..len], b.bytes);
        try testing.expectEqual(handed, b.handed);
        try testing.expect(b.ecn == .ce and b.local.eql(&here) and b.remote.eql(&there));
        h.done();
    }
    try testing.expectEqual(@as(?Batch, null), h.front());
}

test "handover: failures of the allocator leave nothing behind" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn f(gpa: std.mem.Allocator) !void {
            var h: Handover = try .init(gpa, 4, 16);
            h.deinit(gpa);
        }
    }.f, .{});
}

test "slabs: of none there is none" {
    var s: Slabs = try .init(testing.allocator, 0);
    defer s.deinit(testing.allocator);
    try testing.expectEqual(@as(?u32, null), s.pop());
}

test "slabs: a pop that slept while the slab on top went and came back does not succeed" {
    var s: Slabs = try .init(testing.allocator, 3);
    defer s.deinit(testing.allocator);
    // Somebody reads that 2 is on top and 1 below it, and is preempted.
    const slept = s.head.load(.acquire);
    try testing.expectEqual(@as(?u32, 2), s.pop());
    try testing.expectEqual(@as(?u32, 1), s.pop());
    s.push(2);
    // 2 is on top again, but 1 is not free: its exchange must fail.
    try testing.expect(s.head.load(.acquire) != slept);
    try testing.expectEqual(@as(?u32, 2), s.pop());
    try testing.expectEqual(@as(?u32, 0), s.pop());
    try testing.expectEqual(@as(?u32, null), s.pop());
    s.push(1);
    try testing.expectEqual(@as(?u32, 1), s.pop());
    try testing.expectEqual(@as(?u32, null), s.pop());
}

const Grab = struct {
    s: *Slabs,
    go: *std.atomic.Value(bool),
    got: u32 = 0,

    fn f(g: *Grab) void {
        while (!g.go.load(.acquire)) std.atomic.spinLoopHint();
        for (0..16) |_| g.got += @intFromBool(g.s.pop() != null);
    }
};

test "slabs: as long as one is free nobody is refused, however many ask at once" {
    for (0..200) |_| {
        var s: Slabs = try .init(testing.allocator, 4 * 16);
        defer s.deinit(testing.allocator);
        var go: std.atomic.Value(bool) = .init(false);
        var grabs: [4]Grab = @splat(.{ .s = &s, .go = &go });
        var threads: [4]std.Thread = undefined;
        var n: usize = 0;
        {
            defer for (threads[0..n]) |t| t.join();
            defer go.store(true, .release);
            for (&threads, &grabs) |*t, *g| {
                t.* = try std.Thread.spawn(.{}, Grab.f, .{g});
                n += 1;
            }
        }
        for (&grabs) |*g| try testing.expectEqual(@as(u32, 16), g.got);
    }
}

/// All that are free, each once. Nobody else uses it.
pub fn countFree(h: *Handover) !u32 {
    var seen: [256]bool = @splat(false);
    var n: u32 = 0;
    while (h.free.pop()) |i| : (n += 1) {
        try testing.expect(!seen[i]);
        seen[i] = true;
    }
    return n;
}

const Hammer = struct {
    h: Handover,
    live: std.atomic.Value(u32),
    pushes: u32,

    fn produce(m: *Hammer) void {
        var bytes: [8]u8 = @splat(7);
        for (0..m.pushes) |_| _ = m.h.push(&datagram(&bytes));
        _ = m.live.fetchSub(1, .acq_rel);
    }

    fn run(n: u32, producers: u32, pushes: u32) !void {
        var m: Hammer = .{ .h = try .init(testing.allocator, n, 16), .live = .init(producers), .pushes = pushes };
        defer m.h.deinit(testing.allocator);
        var threads: [16]std.Thread = undefined;
        for (threads[0..producers]) |*t| t.* = try std.Thread.spawn(.{}, produce, .{&m});
        while (true) {
            const over = m.live.load(.acquire) == 0;
            if (m.h.front()) |_| m.h.done() else if (over) break;
        }
        for (threads[0..producers]) |t| t.join();
        try testing.expectEqual(n, try countFree(&m.h));
    }
};

test "handover: after producers that were preempted anywhere every slab is there" {
    // As many as the other workers of a group of four, and more than there are cores.
    for ([_]u32{ 4, 256 }) |n| {
        for (0..3) |_| try Hammer.run(n, 3, 200_000);
        try Hammer.run(n, 16, 50_000);
    }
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
