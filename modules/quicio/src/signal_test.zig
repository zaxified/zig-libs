// SPDX-License-Identifier: MIT

//! Wakes that must not be lost: owners that sleep on nothing but their `Signal`, as a worker without
//! traffic does. A lost wake is a sleep of 20 seconds, and that is the failure, with the state printed.

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;
const signal_mod = @import("signal.zig");
const Signal = signal_mod.Signal;
const Marks = signal_mod.Marks;

/// As `Worker.sleep`: false when nothing woke it for 20 seconds.
fn sleep(s: *Signal) bool {
    if (!s.fallAsleep()) return true;
    var fds = [1]linux.pollfd{.{ .fd = s.fd, .events = linux.POLL.IN, .revents = 0 }};
    if (linux.poll(&fds, 1, 20_000) == 0) return false;
    if (fds[0].revents != 0) s.drain();
    return true;
}

test "signal: a ring before the sleep prevents it, one in the sleep ends it, one after it writes nothing more" {
    var s: Signal = try .init();
    defer s.deinit();
    s.ring();
    try testing.expect(!s.fallAsleep());
    s.take();
    try testing.expect(s.fallAsleep());
    s.ring();
    s.ring();
    var n: u64 = 0;
    try testing.expectEqual(@as(usize, 8), linux.read(s.fd, std.mem.asBytes(&n), 8));
    try testing.expectEqual(@as(u64, 1), n);
    // Awake again: no system call, so nothing to read.
    s.take();
    s.ring();
    try testing.expectEqual(linux.E.AGAIN, linux.errno(linux.read(s.fd, std.mem.asBytes(&n), 8)));
}

fn readable(s: *const Signal) bool {
    var fds = [1]linux.pollfd{.{ .fd = s.fd, .events = linux.POLL.IN, .revents = 0 }};
    return linux.poll(&fds, 1, 0) == 1;
}

test "signal: what is written to the eventfd is read by a turn that does not know what ended the sleep" {
    var s: Signal = try .init();
    defer s.deinit();
    for (0..3) |_| {
        try testing.expect(s.fallAsleep());
        s.ring();
        try testing.expect(readable(&s));
        s.take();
        try testing.expect(!readable(&s));
    }
    // A sleep that something else ended owes nothing.
    try testing.expect(s.fallAsleep());
    s.take();
    try testing.expectEqual(@as(i64, 0), s.owed);
    // The writer stands still between its two steps, over two turns and a sleep: 1, as `ring` has it.
    try testing.expect(s.fallAsleep());
    _ = s.word.fetchOr(1, .acq_rel);
    s.take();
    try testing.expect(s.fallAsleep());
    s.take();
    try testing.expect(s.fallAsleep());
    const one: u64 = 1;
    _ = linux.write(s.fd, std.mem.asBytes(&one), 8);
    try testing.expect(readable(&s));
    s.take();
    // Or every sleep from here on would end at once.
    try testing.expect(!readable(&s));
    try testing.expectEqual(@as(i64, 0), s.owed);
}

test "marks: once for each slot until taken, and anew after that" {
    var m: Marks = try .init(testing.allocator, 4);
    defer m.deinit(testing.allocator);
    try testing.expect(m.mark(2));
    try testing.expect(!m.mark(2));
    try testing.expect(m.mark(0));
    var seen: [4]u8 = @splat(0);
    var it = m.takeAll();
    // While they are taken: the one returned is free, the other is not.
    const first = it.next().?;
    seen[first] += 1;
    try testing.expect(m.mark(first));
    try testing.expect(!m.mark(2 - first));
    while (it.next()) |i| seen[i] += 1;
    try testing.expectEqualSlices(u8, &.{ 1, 0, 1, 0 }, &seen);
    it = m.takeAll();
    try testing.expectEqual(@as(?u32, first), it.next());
    try testing.expectEqual(@as(?u32, null), it.next());
}

/// Producers that leave something for a slot, mark it, and wait until it was seen, so that the owner
/// falls asleep between almost any two.
const Crowd = struct {
    s: Signal,
    m: Marks,
    left: [slots]std.atomic.Value(u32) = @splat(.init(0)),
    seen: [slots]std.atomic.Value(u32) = @splat(.init(0)),
    broken: std.atomic.Value(bool) = .init(false),

    const slots = 5;
    const rounds = 30_000;

    fn produce(c: *Crowd, slot: u32) void {
        for (1..rounds + 1) |i| {
            _ = c.left[slot].fetchAdd(1, .monotonic);
            if (c.m.mark(slot)) c.s.ring();
            // Two share the last slot: whoever is second relies on the first one's ring.
            while (c.seen[slot].load(.acquire) < i) {
                if (c.broken.load(.monotonic)) return;
                std.atomic.spinLoopHint();
            }
        }
    }

    fn total(c: *const Crowd) u32 {
        var n: u32 = 0;
        for (&c.seen) |*x| n += x.load(.monotonic);
        return n;
    }
};

test "marks and signal: no wake is lost between producers and an owner that keeps falling asleep" {
    var c: Crowd = .{ .s = try .init(), .m = try .init(testing.allocator, Crowd.slots) };
    defer c.s.deinit();
    defer c.m.deinit(testing.allocator);
    var threads: [3]std.Thread = undefined;
    const at = [threads.len]u32{ 0, 4, 4 };
    for (&threads, at) |*t, slot| t.* = try std.Thread.spawn(.{}, Crowd.produce, .{ &c, slot });
    defer for (threads) |t| t.join();
    errdefer c.broken.store(true, .monotonic);
    while (c.total() < threads.len * Crowd.rounds) {
        c.s.take();
        var it = c.m.takeAll();
        while (it.next()) |slot| c.seen[slot].store(c.left[slot].load(.monotonic), .release);
        if (c.total() < threads.len * Crowd.rounds and !sleep(&c.s)) {
            std.debug.print("a wake was lost: word {d}, top {d}, {d} seen\n", .{ c.s.word.load(.monotonic), c.m.top.load(.monotonic), c.total() });
            return error.LostWake;
        }
    }
}

const Job = struct { next: ?*Job = null, by: u8 = 0, runs: u32 = 0 };
const Jobs = signal_mod.Tasks(Job);

test "tasks: in order, and after the end none is taken" {
    var t: Jobs = .{};
    var jobs: [3]Job = .{ .{ .by = 1 }, .{ .by = 2 }, .{ .by = 3 } };
    for (jobs[0..2]) |*j| try testing.expect(t.push(j));
    var x = t.takeAll().?;
    try testing.expectEqual(@as(u8, 1), x.by);
    x = x.next.?;
    try testing.expectEqual(@as(u8, 2), x.by);
    try testing.expectEqual(@as(?*Job, null), x.next);
    try testing.expectEqual(@as(?*Job, null), t.takeAll());
    try testing.expect(t.push(&jobs[2]));
    try testing.expectEqual(@as(?*Job, &jobs[2]), t.close());
    try testing.expect(!t.push(&jobs[0]));
    try testing.expectEqual(@as(?*Job, null), t.close());
}

const Office = struct {
    s: Signal,
    t: Jobs = .{},
    jobs: [3][20_000]Job = @splat(@splat(.{})),
    taken: [3]u32 = @splat(0),

    fn post(o: *Office, who: usize) void {
        for (&o.jobs[who]) |*j| {
            if (!o.t.push(j)) continue;
            o.s.ring();
            o.taken[who] += 1;
        }
    }

    fn runAll(first: ?*Job) u32 {
        var n: u32 = 0;
        var next = first;
        while (next) |j| : (n += 1) {
            next = j.next;
            j.runs += 1;
        }
        return n;
    }
};

test "tasks: closed in the middle of posting, each is run once or was not taken" {
    const o = try testing.allocator.create(Office);
    defer testing.allocator.destroy(o);
    o.* = .{ .s = try .init() };
    defer o.s.deinit();
    var threads: [3]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Office.post, .{ o, i });
    var n: u32 = 0;
    var lost = false;
    while (n < 20_000 and !lost) {
        o.s.take();
        n += Office.runAll(o.t.takeAll());
        if (n < 20_000) lost = !sleep(&o.s);
    }
    n += Office.runAll(o.t.close());
    for (threads) |t| t.join();
    try testing.expect(!lost);
    var taken: u32 = 0;
    for (&o.jobs, o.taken) |*jobs, x| {
        taken += x;
        var ran: u32 = 0;
        for (jobs) |*j| {
            try testing.expect(j.runs <= 1);
            ran += j.runs;
        }
        try testing.expectEqual(x, ran);
    }
    try testing.expectEqual(taken, n);
}
