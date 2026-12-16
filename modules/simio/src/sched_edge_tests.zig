// SPDX-License-Identifier: MIT

//! Tests written in the mutation triage of the scheduler (`sched.zig`,
//! 2026-12-16). Each states a rule of the SPEC, of the `std.Io` contract or of
//! the code's own documentation and checks it through the public API (and the
//! public fields of `Sim`/`Host` where the rule is about internal bookkeeping:
//! the stack pool, the fault ordering).
//!
//! Expected values are derived by hand from the options a test sets (virtual
//! times, orders of events, counts), from the `std.Io` contract (`error.Canceled`
//! is delivered once; a canceled task's next cancelation point is clean) or from
//! the SPEC ("every scheduling decision and wake, with virtual time"; "events
//! due at the current instant fire before the next task step"). None of them was
//! copied from what the module printed.

const std = @import("std");
const sched = @import("sched.zig");
const netmod = @import("net.zig");

const Io = std.Io;
const net = Io.net;
const Sim = sched.Sim;
const Host = sched.Host;
const Allocator = std.mem.Allocator;
const testing = std.testing;

const ns_per_ms = std.time.ns_per_ms;
const ns_per_s = std.time.ns_per_s;

fn newSim(sim: *Sim, seed: u64) void {
    sim.init(testing.allocator, .{ .seed = seed, .stack_size = 256 * 1024 });
}

fn fifoSim(sim: *Sim, seed: u64) void {
    sim.init(testing.allocator, .{ .seed = seed, .schedule = .fifo, .stack_size = 256 * 1024 });
}

fn addr4(h: *const Host, port: u16) net.IpAddress {
    return .{ .ip4 = .{ .bytes = h.ip4, .port = port } };
}

fn bindUdp(io: Io, port: u16) !net.Socket {
    return net.IpAddress.bind(&.{ .ip4 = .unspecified(port) }, io, .{ .mode = .dgram });
}

fn within(ms: i64) Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
}

fn noop() void {}

fn expectQuiescent(r: sched.RunResult) !void {
    try testing.expectEqual(sched.Outcome.quiescent, r.outcome);
}

// ── clocks ───────────────────────────────────────────────────────────────────

fn readAwake(io: Io, out: *i96) void {
    out.* = Io.Timestamp.now(io, .awake).nanoseconds;
}

test "sched: a monotonic clock reads 1 s at boot (never 0), at start and after a restart" {
    var sim: Sim = undefined;
    newSim(&sim, 1);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var r0: i96 = -1;
    try h.spawn(readAwake, .{ h.io(), &r0 });
    try expectQuiescent(sim.run());
    // The documented start of a monotonic clock, so that "0" never means "unset".
    try testing.expectEqual(@as(i96, ns_per_s), r0);
    _ = sim.runFor(5 * ns_per_s);
    sim.crash(h);
    sim.restart(h);
    var r1: i96 = -1;
    try h.spawn(readAwake, .{ h.io(), &r1 });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(i96, ns_per_s), r1);
}

// ── the host's allocator and the scheduler's own allocations ────────────────

/// Wraps a backing allocator: remembers whether a zero-length allocation was
/// asked for, can make every allocation fail, and (while `intercept`) answers a
/// shrinking `resize` itself so that the length the host records is observable
/// when the memory is freed.
const Rec = struct {
    backing: Allocator,
    intercept: bool = false,
    fail: bool = false,
    zero_alloc: bool = false,
    tracked: usize = 0,
    orig_len: usize = 0,
    freed_len: usize = 0,
    /// Freed blocks are kept and handed out again, most recent first, so that a
    /// new object gets the address of the one that was freed last.
    reuse: bool = false,
    kept: [64]Kept = undefined,
    n_kept: usize = 0,

    const Kept = struct { ptr: [*]u8, len: usize, alignment: std.mem.Alignment };

    fn drain(r: *Rec) void {
        for (r.kept[0..r.n_kept]) |k| r.backing.rawFree(k.ptr[0..k.len], k.alignment, @returnAddress());
        r.n_kept = 0;
    }

    const vt: Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn allocator(r: *Rec) Allocator {
        return .{ .ptr = r, .vtable = &vt };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const r: *Rec = @ptrCast(@alignCast(ctx));
        if (len == 0) r.zero_alloc = true;
        if (r.fail) return null;
        if (r.reuse) {
            var i = r.n_kept;
            while (i > 0) {
                i -= 1;
                const k = r.kept[i];
                if (k.len == len and k.alignment == alignment) {
                    std.mem.copyForwards(Kept, r.kept[i .. r.n_kept - 1], r.kept[i + 1 .. r.n_kept]);
                    r.n_kept -= 1;
                    return k.ptr;
                }
            }
        }
        return r.backing.rawAlloc(len, alignment, ra);
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const r: *Rec = @ptrCast(@alignCast(ctx));
        if (r.intercept) {
            if (new_len > memory.len) return false;
            r.tracked = @intFromPtr(memory.ptr);
            r.orig_len = memory.len;
            return true;
        }
        return r.backing.rawResize(memory, alignment, new_len, ra);
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const r: *Rec = @ptrCast(@alignCast(ctx));
        if (r.fail) return null;
        return r.backing.rawRemap(memory, alignment, new_len, ra);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const r: *Rec = @ptrCast(@alignCast(ctx));
        if (r.tracked != 0 and r.tracked == @intFromPtr(memory.ptr)) {
            r.freed_len = memory.len;
            r.tracked = 0;
            r.backing.rawFree(memory.ptr[0..r.orig_len], alignment, ra);
            return;
        }
        if (r.reuse and r.n_kept < r.kept.len) {
            r.kept[r.n_kept] = .{ .ptr = memory.ptr, .len = memory.len, .alignment = alignment };
            r.n_kept += 1;
            return;
        }
        r.backing.rawFree(memory, alignment, ra);
    }
};

fn allocShrink(h: *Host, rec: *Rec) !void {
    const a = h.allocator();
    const buf = try a.alloc(u8, 64);
    rec.intercept = true;
    const ok = a.resize(buf, 40);
    rec.intercept = false;
    if (!ok) return error.TestUnexpectedResult;
}

test "sched: a crash frees host memory with the length it has after an in-place shrink" {
    var rec: Rec = .{ .backing = testing.allocator };
    var sim: Sim = undefined;
    sim.init(rec.allocator(), .{ .seed = 2, .stack_size = 256 * 1024 });
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(allocShrink, .{ h, &rec });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqual(@as(usize, 1), h.liveAllocations());
    sim.crash(h);
    try testing.expectEqual(@as(usize, 0), h.liveAllocations());
    // The shrunk block (40 bytes) is what the host still owned.
    try testing.expectEqual(@as(usize, 40), rec.freed_len);
}

fn noArgsUser(io: Io) !void {
    var f = io.async(noop, .{});
    f.await(io);
    var g: Io.Group = .init;
    g.async(io, noop, .{});
    try g.await(io);
}

test "sched: a task without arguments never makes a zero-length allocation" {
    // `Allocator.rawAlloc` requires a positive length; an empty context must
    // still get a real block.
    var rec: Rec = .{ .backing = testing.allocator };
    var sim: Sim = undefined;
    sim.init(rec.allocator(), .{ .seed = 3, .stack_size = 256 * 1024 });
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(noArgsUser, .{h.io()});
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expect(!rec.zero_alloc);
}

// ── spawn, failures, host setup ─────────────────────────────────────────────

fn bumpCounter(c: *u32) void {
    c.* += 1;
}

test "sched: a crashed host runs nothing that is spawned on it, until it restarts" {
    var sim: Sim = undefined;
    newSim(&sim, 4);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    sim.crash(h);
    var c: u32 = 0;
    try h.spawn(bumpCounter, .{&c});
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(u32, 0), c);
    sim.restart(h);
    try h.spawn(bumpCounter, .{&c});
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(u32, 1), c);
}

fn failA() !void {
    return error.A;
}
fn failB() !void {
    return error.B;
}

test "sched: a host remembers the FIRST error a root task returned and counts all" {
    var sim: Sim = undefined;
    fifoSim(&sim, 5);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(failA, .{});
    try h.spawn(failB, .{});
    try expectQuiescent(sim.run());
    // fifo: A became ready, and so ran, first.
    try testing.expectEqual(@as(?anyerror, error.A), h.failure);
    try testing.expectEqual(@as(usize, 2), h.failures);
}

test "sched: default addresses are 10.0.0.n and fd00::n with n the 1-based host index" {
    var sim: Sim = undefined;
    newSim(&sim, 6);
    defer sim.deinit();
    _ = try sim.addHost(.{});
    _ = try sim.addHost(.{});
    const h = try sim.addHost(.{});
    try testing.expectEqual([4]u8{ 10, 0, 0, 3 }, h.ip4);
    const want6 = [16]u8{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3 };
    try testing.expectEqual(want6, h.ip6);
}

test "sched: every host has a random stream of its own, different from the scheduler's and from the disks'" {
    var sim: Sim = undefined;
    newSim(&sim, 7);
    defer sim.deinit();
    const h0 = try sim.addHost(.{});
    const h1 = try sim.addHost(.{});
    var s = sim.prng;
    var a = h0.prng;
    var b = h1.prng;
    const draws = [_]u64{ s.next(), a.next(), b.next() };
    try testing.expect(draws[0] != draws[1]);
    try testing.expect(draws[1] != draws[2]);
    try testing.expect(draws[0] != draws[2]);
    // Two hosts' disks draw independently (torn writes, bit rot).
    try testing.expect(h0.fs.prng.state != h1.fs.prng.state);
}

fn dataFp(which: usize) !u64 {
    var sim: Sim = undefined;
    newSim(&sim, 8);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    sim.mixData(if (which == 0) a else b, "payload");
    return sim.dataFingerprint();
}

test "sched: the data fingerprint is per host: the same bytes from another host differ" {
    try testing.expectEqual(try dataFp(0), try dataFp(0));
    try testing.expect((try dataFp(0)) != (try dataFp(1)));
}

test "sched: linkAll links every pair of hosts once, and no host with itself" {
    var sim: Sim = undefined;
    newSim(&sim, 9);
    defer sim.deinit();
    for (0..3) |_| _ = try sim.addHost(.{});
    try sim.linkAll(.{});
    try testing.expectEqual(@as(usize, 3), sim.net.edges.items.len);
}

test "sched: partitions get distinct ids" {
    var sim: Sim = undefined;
    newSim(&sim, 10);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    const p1 = try sim.partition(&.{a});
    const p2 = try sim.partition(&.{b});
    try testing.expect(p1 != p2);
    sim.heal(p1);
    sim.heal(p2);
}

test "sched: a second crash of a host that is already down changes nothing" {
    var sim: Sim = undefined;
    newSim(&sim, 11);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    sim.crash(h);
    try testing.expectEqual(@as(u32, 1), h.crashes);
    try testing.expect(!h.up);
    sim.crash(h);
    try testing.expectEqual(@as(u32, 1), h.crashes);
    sim.restart(h);
    sim.crash(h);
    try testing.expectEqual(@as(u32, 2), h.crashes);
}

fn holdStderr(io: Io) !void {
    var buf: [8]u8 = undefined;
    _ = try io.lockStderr(&buf, null);
    try io.sleep(.fromSeconds(1000), .awake);
}

fn takeStderr(io: Io, ran: *u32) !void {
    var buf: [8]u8 = undefined;
    _ = try io.lockStderr(&buf, null);
    io.unlockStderr();
    ran.* += 1;
}

test "sched: a holder of the stderr lock that died in a crash does not keep it" {
    var sim: Sim = undefined;
    newSim(&sim, 12);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(holdStderr, .{h.io()});
    try testing.expectEqual(sched.Outcome.time_limit, sim.runFor(ns_per_s).outcome);
    sim.crash(h);
    sim.restart(h);
    var ran: u32 = 0;
    try h.spawn(takeStderr, .{ h.io(), &ran });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(u32, 1), ran);
}

test "sched: crash and restart are part of the schedule fingerprint" {
    var sim: Sim = undefined;
    newSim(&sim, 13);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try testing.expectEqual(@as(u64, 0), sim.fingerprint());
    sim.crash(h);
    const after_crash = sim.fingerprint();
    try testing.expect(after_crash != 0);
    sim.restart(h);
    try testing.expect(sim.fingerprint() != after_crash);
}

test "sched: hostByName finds only named hosts: an empty name matches none" {
    var sim: Sim = undefined;
    newSim(&sim, 14);
    defer sim.deinit();
    const unnamed = try sim.addHost(.{});
    const named = try sim.addHost(.{ .name = "Alpha" });
    try testing.expectEqual(@as(?*Host, null), sim.hostByName(""));
    try testing.expectEqual(@as(?*Host, null), sim.hostByName("."));
    try testing.expectEqual(@as(?*Host, named), sim.hostByName("alpha"));
    try testing.expectEqual(@as(?*Host, named), sim.hostByName("ALPHA."));
    _ = unnamed;
}

// ── running: limits, outcomes, invariant hook ───────────────────────────────

fn sleepSecs(io: Io, secs: i64) !void {
    try io.sleep(.fromSeconds(secs), .awake);
}

test "sched: runFor saturates, reports blocked only for a deadlock, and a timer at the limit fires" {
    var sim: Sim = undefined;
    newSim(&sim, 15);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(sleepSecs, .{ h.io(), 2 });
    const r1 = sim.runFor(ns_per_s);
    try testing.expectEqual(sched.Outcome.time_limit, r1.outcome);
    try testing.expectEqual(@as(u64, ns_per_s), r1.now_ns);
    // `blocked` is for `.deadlock` only.
    try testing.expectEqual(@as(usize, 0), r1.blocked);
    // now + maxInt would overflow: the limit saturates.
    const r2 = sim.runFor(std.math.maxInt(u64));
    try expectQuiescent(r2);
    // The task finished at 2 s; the rest of the (saturated) duration is idle time.
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), r2.now_ns);
}

test "sched: a task whose timer is exactly at the runFor limit still runs inside the run" {
    var sim: Sim = undefined;
    newSim(&sim, 16);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var done: u32 = 0;
    try h.spawn(sleepThenBump, .{ h.io(), &done });
    const r = sim.runFor(ns_per_s);
    try expectQuiescent(r);
    try testing.expectEqual(@as(u32, 1), done);
    try testing.expectEqual(@as(u64, ns_per_s), r.now_ns);
}

fn sleepThenBump(io: Io, c: *u32) !void {
    try io.sleep(.fromSeconds(1), .awake);
    c.* += 1;
}

fn futexForever(io: Io, word: *const u32) void {
    io.futexWait(u32, word, 0) catch {};
}

test "sched: a deadlock reports how many tasks are blocked forever" {
    var sim: Sim = undefined;
    newSim(&sim, 17);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var word: u32 = 0;
    try h.spawn(futexForever, .{ h.io(), &word });
    try h.spawn(futexForever, .{ h.io(), &word });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.deadlock, r.outcome);
    try testing.expectEqual(@as(usize, 2), r.blocked);
}

const Seen = struct {
    n: usize = 0,
    now: [4]u64 = @splat(0),
    skew: [4]i64 = @splat(0),
    h: *Host,
};

fn recordInvariant(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    const s: *Seen = @ptrCast(@alignCast(ctx.?));
    if (s.n < s.now.len) {
        s.now[s.n] = sim.now;
        s.skew[s.n] = s.h.clock_skew_ns;
    }
    s.n += 1;
}

test "sched: the invariant is checked after every batch of events, each instant separately" {
    var sim: Sim = undefined;
    newSim(&sim, 18);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var seen: Seen = .{ .h = h };
    sim.setInvariant(recordInvariant, &seen);
    try sim.scheduleFault(0, .{ .clock_jump = .{ .host = h.id, .delta_ns = 5 } });
    try sim.scheduleFault(ns_per_s, .{ .clock_jump = .{ .host = h.id, .delta_ns = 7 } });
    try expectQuiescent(sim.run());
    // One batch at t = 0 (skew 5), one at t = 1 s (skew 12).
    try testing.expectEqual(@as(usize, 2), seen.n);
    try testing.expectEqual(@as(u64, 0), seen.now[0]);
    try testing.expectEqual(@as(i64, 5), seen.skew[0]);
    try testing.expectEqual(@as(u64, ns_per_s), seen.now[1]);
    try testing.expectEqual(@as(i64, 12), seen.skew[1]);
}

test "sched: a batch of events has been applied when the invariant sees it" {
    var sim: Sim = undefined;
    newSim(&sim, 19);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var seen: Seen = .{ .h = h };
    sim.setInvariant(recordInvariant, &seen);
    try sim.scheduleFault(ns_per_s, .{ .clock_jump = .{ .host = h.id, .delta_ns = 7 } });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(usize, 1), seen.n);
    try testing.expectEqual(@as(u64, ns_per_s), seen.now[0]);
    try testing.expectEqual(@as(i64, 7), seen.skew[0]);
}

fn failingInvariant(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    _ = sim;
    _ = ctx;
    return error.Boom;
}

test "sched: an invariant error ends the run with .violated and the error" {
    var sim: Sim = undefined;
    newSim(&sim, 20);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var c: u32 = 0;
    try h.spawn(bumpCounter, .{&c});
    sim.setInvariant(failingInvariant, null);
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.violated, r.outcome);
    try testing.expectEqual(@as(?anyerror, error.Boom), r.violation);
}

// ── ordering ────────────────────────────────────────────────────────────────

const Log = struct {
    ids: [8]u8 = @splat(0),
    n: usize = 0,

    fn put(l: *Log, id: u8) void {
        if (l.n < l.ids.len) l.ids[l.n] = id;
        l.n += 1;
    }
};

fn logId(l: *Log, id: u8) void {
    l.put(id);
}

test "sched: fifo runs ready tasks in the order they became ready" {
    var sim: Sim = undefined;
    fifoSim(&sim, 21);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var l: Log = .{};
    for (0..4) |i| try h.spawn(logId, .{ &l, @as(u8, @intCast(i)) });
    try expectQuiescent(sim.run());
    try testing.expectEqualSlices(u8, &.{ 0, 1, 2, 3 }, l.ids[0..4]);
}

fn sleepThenLog(io: Io, l: *Log, id: u8) !void {
    try io.sleep(.fromSeconds(1), .awake);
    l.put(id);
}

test "sched: timers of one instant fire in the order they were armed" {
    var sim: Sim = undefined;
    fifoSim(&sim, 22);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var l: Log = .{};
    for (0..8) |i| try h.spawn(sleepThenLog, .{ h.io(), &l, @as(u8, @intCast(i)) });
    try expectQuiescent(sim.run());
    try testing.expectEqualSlices(u8, &.{ 0, 1, 2, 3, 4, 5, 6, 7 }, l.ids[0..8]);
}

test "sched: faults scheduled for one instant apply in the order they were scheduled" {
    var sim: Sim = undefined;
    newSim(&sim, 23);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    // Alternating crash / restart: only the scheduling order gives four crashes
    // and a host that is up at the end (eight events, so that a heap which
    // does not break ties by arrival would scramble them).
    for (0..4) |_| {
        try sim.scheduleFault(ns_per_s, .{ .crash = h.id });
        try sim.scheduleFault(ns_per_s, .{ .restart = h.id });
    }
    try expectQuiescent(sim.run());
    try testing.expect(h.up);
    try testing.expectEqual(@as(u32, 4), h.crashes);
}

const Arr = struct {
    n: usize = 0,
    b: [8]u8 = @splat(0),
};

fn rxOrder(io: Io, port: u16, out: *Arr) !void {
    const s = try bindUdp(io, port);
    defer s.close(io);
    var buf: [16]u8 = undefined;
    while (true) {
        const m = s.receiveTimeout(io, &buf, within(50)) catch |err| switch (err) {
            error.Timeout => return,
            else => return err,
        };
        if (out.n < out.b.len) out.b[out.n] = m.data[0];
        out.n += 1;
    }
}

fn txBurst(io: Io, to: net.IpAddress, count: u8) !void {
    const s = try bindUdp(io, 0);
    defer s.close(io);
    var buf: [4]u8 = @splat(0);
    for (0..count) |i| {
        buf[0] = @intCast(i);
        try s.send(io, &to, &buf);
    }
}

test "sched: datagrams sent back to back over a fixed-latency link arrive in send order" {
    var sim: Sim = undefined;
    fifoSim(&sim, 24);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var arr: Arr = .{};
    try b.spawn(rxOrder, .{ b.io(), 9000, &arr });
    try a.spawn(txBurst, .{ a.io(), addr4(b, 9000), @as(u8, 3) });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(usize, 3), arr.n);
    try testing.expectEqualSlices(u8, &.{ 0, 1, 2 }, arr.b[0..3]);
}

// ── the fingerprint ─────────────────────────────────────────────────────────

fn fpAt(advance: bool) !u64 {
    var sim: Sim = undefined;
    fifoSim(&sim, 25);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    if (advance) _ = sim.runFor(ns_per_s);
    var c: u32 = 0;
    try h.spawn(bumpCounter, .{&c});
    try expectQuiescent(sim.run());
    return sim.fingerprint();
}

test "sched: the same program started at another virtual time has another fingerprint" {
    try testing.expectEqual(try fpAt(false), try fpAt(false));
    try testing.expect((try fpAt(false)) != (try fpAt(true)));
}

const Word = struct { word: u32 = 0 };

fn waitsOnFutex(io: Io, w: *Word) void {
    io.futexWait(u32, &w.word, 0) catch {};
}

fn driverCancel(io: Io, w: *Word) !void {
    var f = io.async(waitsOnFutex, .{ io, w });
    try io.sleep(.fromSeconds(1), .awake);
    f.cancel(io);
}

fn driverWake(io: Io, w: *Word) !void {
    var f = io.async(waitsOnFutex, .{ io, w });
    try io.sleep(.fromSeconds(1), .awake);
    io.futexWake(u32, &w.word, 1);
    f.await(io);
}

fn fpWake(cancel: bool) !u64 {
    var sim: Sim = undefined;
    fifoSim(&sim, 26);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var w: Word = .{};
    if (cancel) try h.spawn(driverCancel, .{ h.io(), &w }) else try h.spawn(driverWake, .{ h.io(), &w });
    try expectQuiescent(sim.run());
    return sim.fingerprint();
}

test "sched: the fingerprint records why a task woke (woken vs canceled)" {
    // Both runs make the same steps at the same times; only the reason of the
    // wake of the waiting task differs.
    try testing.expectEqual(try fpWake(true), try fpWake(true));
    try testing.expect((try fpWake(true)) != (try fpWake(false)));
}

fn fpFaults(n: u32) !u64 {
    var sim: Sim = undefined;
    newSim(&sim, 27);
    defer sim.deinit();
    _ = try sim.addHost(.{});
    for (1..n + 1) |i| try sim.scheduleFault(i * ns_per_s, .{ .clock_jump = .{ .host = 99, .delta_ns = 1 } });
    try expectQuiescent(sim.run());
    return sim.fingerprint();
}

test "sched: every applied fault is part of the fingerprint" {
    try testing.expect((try fpFaults(1)) != 0);
    try testing.expect((try fpFaults(1)) != (try fpFaults(2)));
}

fn fpDatagrams(count: u8) !u64 {
    var sim: Sim = undefined;
    fifoSim(&sim, 28);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    try a.spawn(txBurst, .{ a.io(), addr4(b, 9), count });
    try expectQuiescent(sim.run());
    return sim.fingerprint();
}

test "sched: every network event is part of the fingerprint" {
    // One task step either way; only the number of packets in flight differs.
    try testing.expect((try fpDatagrams(1)) != (try fpDatagrams(2)));
}

// ── fibers and stacks ───────────────────────────────────────────────────────

test "sched: a finished task's fiber is released and its stack is pooled and reused" {
    var sim: Sim = undefined;
    newSim(&sim, 29);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    for (0..3) |_| {
        try h.spawn(noop, .{});
        try expectQuiescent(sim.run());
        try testing.expectEqual(@as(usize, 0), sim.fibers.count());
        // One task at a time: one stack in the pool, taken and given back.
        try testing.expectEqual(@as(usize, 1), sim.free_stacks.items.len);
    }
}

fn asyncOnce(io: Io) void {
    var f = io.async(noop, .{});
    f.await(io);
}

test "sched: an awaited future's fiber is released by the await" {
    var sim: Sim = undefined;
    fifoSim(&sim, 30);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(asyncOnce, .{h.io()});
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(usize, 0), sim.fibers.count());
    // The root task and its future each had a stack.
    try testing.expectEqual(@as(usize, 2), sim.free_stacks.items.len);
}

// ── stale timers ────────────────────────────────────────────────────────────

fn sleepThenStamp(io: Io, sim: *Sim, secs: i64, at: *u64) !void {
    try io.sleep(.fromSeconds(secs), .awake);
    at.* = sim.now;
}

test "sched: a timer of a task that died in a crash does not wake the task that took its place" {
    // The allocator hands the new fiber the address of the dead one, as a real
    // allocator may: only the fiber's id tells the two apart.
    var rec: Rec = .{ .backing = testing.allocator, .reuse = true };
    defer rec.drain();
    var sim: Sim = undefined;
    sim.init(rec.allocator(), .{ .seed = 31, .stack_size = 256 * 1024 });
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var at_a: u64 = 0;
    var at_b: u64 = 0;
    try h.spawn(sleepThenStamp, .{ h.io(), &sim, 10, &at_a });
    try testing.expectEqual(sched.Outcome.time_limit, sim.runFor(ns_per_s).outcome);
    sim.crash(h);
    sim.restart(h);
    try h.spawn(sleepThenStamp, .{ h.io(), &sim, 60, &at_b });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(u64, 0), at_a);
    // Spawned at 1 s, sleeps 60 s.
    try testing.expectEqual(@as(u64, 61 * ns_per_s), at_b);
}

fn sleepZero(io: Io) !void {
    try io.sleep(.fromNanoseconds(0), .awake);
}

test "sched: a due timer whose task was destroyed meanwhile is dropped when the run resumes" {
    var sim: Sim = undefined;
    sim.init(testing.allocator, .{ .seed = 32, .stack_size = 256 * 1024, .max_steps = 1 });
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(sleepZero, .{h.io()});
    // One step: the task blocks with a timer due at this very instant.
    try testing.expectEqual(sched.Outcome.step_limit, sim.run().outcome);
    sim.crash(h);
    sim.opts.max_steps = 1000;
    try expectQuiescent(sim.run());
}

// ── faults ──────────────────────────────────────────────────────────────────

const Ex = struct { ab: u32 = 0, ba: u32 = 0 };

fn rxCount(io: Io, port: u16, out: *u32) !void {
    const s = try bindUdp(io, port);
    defer s.close(io);
    var buf: [16]u8 = undefined;
    while (true) {
        _ = s.receiveTimeout(io, &buf, within(50)) catch |err| switch (err) {
            error.Timeout => return,
            else => return err,
        };
        out.* += 1;
    }
}

fn txOne(io: Io, to: net.IpAddress) !void {
    const s = try bindUdp(io, 0);
    defer s.close(io);
    try s.send(io, &to, "x");
}

fn exchange(sim: *Sim, a: *Host, b: *Host, port: u16) !Ex {
    var ex: Ex = .{};
    try b.spawn(rxCount, .{ b.io(), port, &ex.ab });
    try a.spawn(rxCount, .{ a.io(), port, &ex.ba });
    try a.spawn(txOne, .{ a.io(), addr4(b, port) });
    try b.spawn(txOne, .{ b.io(), addr4(a, port) });
    try expectQuiescent(sim.run());
    return ex;
}

test "sched: link faults are directional; dup_once delivers one datagram twice" {
    var sim: Sim = undefined;
    fifoSim(&sim, 33);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    sim.applyFault(.{ .link_down = .{ .from = a.id, .to = b.id } });
    var ex = try exchange(&sim, a, b, 9001);
    try testing.expectEqual(@as(u32, 0), ex.ab); // a -> b is down
    try testing.expectEqual(@as(u32, 1), ex.ba); // b -> a still works
    sim.applyFault(.{ .link_up = .{ .from = a.id, .to = b.id } });
    ex = try exchange(&sim, a, b, 9002);
    try testing.expectEqual(@as(u32, 1), ex.ab);
    try testing.expectEqual(@as(u32, 1), ex.ba);
    sim.applyFault(.{ .dup_once = .{ .from = a.id, .to = b.id } });
    ex = try exchange(&sim, a, b, 9003);
    try testing.expectEqual(@as(u32, 2), ex.ab);
    try testing.expectEqual(@as(u32, 1), ex.ba);
}

test "sched: faults aimed at a host that does not exist are ignored" {
    var sim: Sim = undefined;
    newSim(&sim, 34);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const n: u32 = @intCast(sim.hosts.items.len); // the first index past the hosts
    sim.applyFault(.{ .crash = n });
    sim.applyFault(.{ .restart = n });
    sim.applyFault(.{ .clock_jump = .{ .host = n, .delta_ns = 1 } });
    sim.applyFault(.{ .disk_error = .{ .host = n, .op = .read } });
    sim.applyFault(.{ .bit_rot = n });
    try testing.expect(h.up);
    try testing.expectEqual(@as(u32, 0), h.crashes);
    try testing.expectEqual(@as(i64, 0), h.clock_skew_ns);
}

test "sched: a disk_error fault arms exactly the operation it names" {
    var sim: Sim = undefined;
    newSim(&sim, 35);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    sim.applyFault(.{ .disk_error = .{ .host = h.id, .op = .read } });
    try testing.expect(h.fs.fail_read == 1 and h.fs.fail_write == 0 and h.fs.fail_sync == 0);
    sim.applyFault(.{ .disk_error = .{ .host = h.id, .op = .write } });
    try testing.expect(h.fs.fail_read == 1 and h.fs.fail_write == 1 and h.fs.fail_sync == 0);
    sim.applyFault(.{ .disk_error = .{ .host = h.id, .op = .sync } });
    try testing.expect(h.fs.fail_read == 1 and h.fs.fail_write == 1 and h.fs.fail_sync == 1);
}

// ── cancelation ─────────────────────────────────────────────────────────────

const Cx = struct {
    first: ?anyerror = null,
    t_first: u64 = 0,
    second_ok: bool = false,
    await_err: ?anyerror = null,
};

/// Runs `body(args)` as a future and cancels it after `delay_ms` (0: before it
/// ever ran, under `.fifo`).
fn Cancel(comptime body: anytype) type {
    return struct {
        fn main(io: Io, delay_ms: i64, args: std.meta.ArgsTuple(@TypeOf(body))) !void {
            var f = io.async(body, args);
            if (delay_ms > 0) try io.sleep(.fromMilliseconds(delay_ms), .awake);
            f.cancel(io);
        }
    };
}

fn entrySleep(io: Io, sim: *Sim, c: *Cx) void {
    io.sleep(.fromSeconds(5), .awake) catch |err| {
        c.first = err;
    };
    c.t_first = sim.now;
    // Delivered once: the next point is clean.
    io.sleep(.fromMilliseconds(1), .awake) catch return;
    c.second_ok = true;
}

test "sched: a cancel that arrived before the task slept is delivered by the sleep at once, once" {
    var sim: Sim = undefined;
    fifoSim(&sim, 36);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var c: Cx = .{};
    try h.spawn(Cancel(entrySleep).main, .{ h.io(), 0, .{ h.io(), &sim, &c } });
    const r = sim.run();
    try expectQuiescent(r);
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.first);
    try testing.expectEqual(@as(u64, 0), c.t_first);
    try testing.expect(c.second_ok);
    try testing.expectEqual(@as(u64, ns_per_ms), r.now_ns);
}

fn entryFutex(io: Io, word: *const u32, sim: *Sim, c: *Cx) void {
    io.futexWait(u32, word, 0) catch |err| {
        c.first = err;
    };
    c.t_first = sim.now;
    // The word is 0, not 1: this returns at once unless a cancel is delivered again.
    io.futexWait(u32, word, 1) catch return;
    c.second_ok = true;
}

test "sched: futexWait delivers a cancel that arrived earlier, once" {
    var sim: Sim = undefined;
    fifoSim(&sim, 37);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var c: Cx = .{};
    var word: u32 = 0;
    try h.spawn(Cancel(entryFutex).main, .{ h.io(), 0, .{ h.io(), &word, &sim, &c } });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.first);
    try testing.expectEqual(@as(u64, 0), c.t_first);
    try testing.expect(c.second_ok);
}

test "sched: a cancel that wakes a blocked futexWait is delivered as Canceled, once" {
    var sim: Sim = undefined;
    fifoSim(&sim, 38);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var c: Cx = .{};
    var word: u32 = 0;
    try h.spawn(Cancel(entryFutex).main, .{ h.io(), 100, .{ h.io(), &word, &sim, &c } });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.first);
    try testing.expectEqual(@as(u64, 100 * ns_per_ms), c.t_first);
    try testing.expect(c.second_ok);
}

fn uncancelableWait(io: Io, word: *const u32, sim: *Sim, at: *u64) void {
    io.futexWaitUncancelable(u32, word, 0);
    at.* = sim.now;
}

fn wakeAfter1s(io: Io, word: *const u32) !void {
    try io.sleep(.fromSeconds(1), .awake);
    io.futexWake(u32, word, 1);
}

test "sched: an uncancelable futex wait ignores a pending cancel and ends when woken" {
    var sim: Sim = undefined;
    fifoSim(&sim, 39);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var word: u32 = 0;
    var at: u64 = 0;
    try h.spawn(Cancel(uncancelableWait).main, .{ h.io(), 0, .{ h.io(), &word, &sim, &at } });
    try h.spawn(wakeAfter1s, .{ h.io(), &word });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(u64, ns_per_s), at);
}

fn sleepOneSec(io: Io) void {
    io.sleep(.fromSeconds(1), .awake) catch {};
}

fn waitsOnSleeper(io: Io, sim: *Sim, c: *Cx) void {
    var b = io.async(sleepOneSec, .{io});
    b.await(io); // not a cancelation point: the request waits
    c.t_first = sim.now;
    io.sleep(.fromSeconds(1), .awake) catch |err| {
        c.first = err;
    };
}

test "sched: canceling a task that awaits a future defers the request to its next point" {
    var sim: Sim = undefined;
    fifoSim(&sim, 40);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var c: Cx = .{};
    try h.spawn(Cancel(waitsOnSleeper).main, .{ h.io(), 100, .{ h.io(), &sim, &c } });
    const r = sim.run();
    try expectQuiescent(r);
    try testing.expectEqual(@as(u64, ns_per_s), c.t_first);
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.first);
    // The sleep after the await returned at once.
    try testing.expectEqual(@as(u64, ns_per_s), r.now_ns);
}

fn entryConnect(io: Io, to: net.IpAddress, c: *Cx) void {
    if (to.connect(io, .{ .mode = .stream })) |s| {
        s.close(io);
    } else |err| {
        c.first = err;
    }
    io.sleep(.fromMilliseconds(1), .awake) catch return;
    c.second_ok = true;
}

test "sched: a network call is a cancelation point and delivers a pending cancel once" {
    var sim: Sim = undefined;
    fifoSim(&sim, 41);
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var c: Cx = .{};
    try a.spawn(Cancel(entryConnect).main, .{ a.io(), 0, .{ a.io(), addr4(b, 80), &c } });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.first);
    try testing.expect(c.second_ok);
}

fn longMember(io: Io, c: *Cx) Io.Cancelable!void {
    io.sleep(.fromSeconds(10), .awake) catch |err| {
        c.first = err;
        return err;
    };
}

fn awaitsGroup(io: Io, sim: *Sim, c: *Cx) void {
    var g: Io.Group = .init;
    g.async(io, longMember, .{ io, c });
    g.await(io) catch |err| {
        c.await_err = err;
    };
    c.t_first = sim.now;
    io.sleep(.fromMilliseconds(1), .awake) catch return;
    c.second_ok = true;
}

test "sched: a group awaiter canceled before it awaits cancels the members and gets Canceled once" {
    var sim: Sim = undefined;
    fifoSim(&sim, 42);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var c: Cx = .{};
    try h.spawn(Cancel(awaitsGroup).main, .{ h.io(), 0, .{ h.io(), &sim, &c } });
    try expectQuiescent(sim.run());
    // The member's sleep returned Canceled at once: no virtual time passed.
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.first);
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.await_err);
    try testing.expectEqual(@as(u64, 0), c.t_first);
    try testing.expect(c.second_ok);
}

test "sched: a group awaiter canceled while it waits cancels the members and gets Canceled once" {
    var sim: Sim = undefined;
    fifoSim(&sim, 43);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var c: Cx = .{};
    try h.spawn(Cancel(awaitsGroup).main, .{ h.io(), 15, .{ h.io(), &sim, &c } });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.first);
    try testing.expectEqual(@as(?anyerror, error.Canceled), c.await_err);
    try testing.expectEqual(@as(u64, 15 * ns_per_ms), c.t_first);
    try testing.expect(c.second_ok);
}

const Birth = struct {
    g: Io.Group = .init,
    first: ?anyerror = null,
    second: ?anyerror = null,
    second_ran: bool = false,
};

fn birthM1(io: Io, b: *Birth) void {
    io.sleep(.fromSeconds(10), .awake) catch |err| {
        b.first = err;
        // Cleanup that starts more work in the same group.
        b.g.async(io, birthM2, .{ io, b });
    };
}

fn birthM2(io: Io, b: *Birth) void {
    b.second_ran = true;
    io.sleep(.fromSeconds(5), .awake) catch |err| {
        b.second = err;
    };
}

fn birthMain(io: Io, b: *Birth) !void {
    b.g.async(io, birthM1, .{ io, b });
    try io.sleep(.fromSeconds(1), .awake);
    b.g.cancel(io);
}

test "sched: a task added to a group that is being canceled is canceled at birth" {
    var sim: Sim = undefined;
    fifoSim(&sim, 44);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var b: Birth = .{};
    try h.spawn(birthMain, .{ h.io(), &b });
    const r = sim.run();
    try expectQuiescent(r);
    try testing.expectEqual(@as(?anyerror, error.Canceled), b.first);
    try testing.expect(b.second_ran);
    try testing.expectEqual(@as(?anyerror, error.Canceled), b.second);
    try testing.expectEqual(@as(u64, ns_per_s), r.now_ns);
}

fn quickMember(n: *u32) void {
    n.* += 1;
}

fn finishedGroups(io: Io, n: *u32) !void {
    var g: Io.Group = .init;
    for (0..3) |_| g.async(io, quickMember, .{n});
    try io.sleep(.fromMilliseconds(1), .awake); // every member has finished
    try g.await(io);
    var g2: Io.Group = .init;
    for (0..3) |_| g2.async(io, quickMember, .{n});
    try io.sleep(.fromMilliseconds(1), .awake);
    g2.cancel(io);
}

test "sched: awaiting or canceling a group whose members all finished does not block" {
    var sim: Sim = undefined;
    fifoSim(&sim, 45);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var n: u32 = 0;
    try h.spawn(finishedGroups, .{ h.io(), &n });
    const r = sim.run();
    try expectQuiescent(r);
    try testing.expectEqual(@as(u32, 6), n);
    try testing.expectEqual(@as(u64, 2 * ns_per_ms), r.now_ns);
}

// ── futex ───────────────────────────────────────────────────────────────────

const Wakes = struct { word: u32 = 0, woke: u32 = 0 };

fn futexWaiter(io: Io, w: *Wakes) void {
    io.futexWait(u32, &w.word, 0) catch return;
    w.woke += 1;
}

fn futexWaker(io: Io, w: *Wakes, after_first: *u32, after_all: *u32) !void {
    try io.sleep(.fromSeconds(1), .awake);
    io.futexWake(u32, &w.word, 1);
    try io.sleep(.fromMilliseconds(1), .awake);
    after_first.* = w.woke;
    io.futexWake(u32, &w.word, 10);
    try io.sleep(.fromMilliseconds(1), .awake);
    after_all.* = w.woke;
}

test "sched: futexWake wakes at most max_waiters waiters" {
    var sim: Sim = undefined;
    fifoSim(&sim, 46);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var w: Wakes = .{};
    var first: u32 = 99;
    var all: u32 = 99;
    for (0..3) |_| try h.spawn(futexWaiter, .{ h.io(), &w });
    try h.spawn(futexWaker, .{ h.io(), &w, &first, &all });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(u32, 1), first);
    try testing.expectEqual(@as(u32, 3), all);
}

fn oomWait(io: Io, sim: *Sim, rec: *Rec, word: *const u32, left: *usize) !void {
    const t: Io.Timeout = within(1);
    // First a normal wait: sizes the waiter list.
    try io.futexWaitTimeout(u32, word, 0, t);
    // Nothing pending: the next timer needs memory, and there is none.
    sim.events.shrinkAndFree(sim.gpa, 0);
    rec.fail = true;
    const res = io.futexWaitTimeout(u32, word, 0, t);
    rec.fail = false;
    try res;
    left.* = sim.futex_waiters.items.len;
}

test "sched: a futex wait that cannot arm its timer returns and leaves no waiter behind" {
    var rec: Rec = .{ .backing = testing.allocator };
    var sim: Sim = undefined;
    sim.init(rec.allocator(), .{ .seed = 47, .schedule = .fifo, .stack_size = 256 * 1024 });
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var word: u32 = 0;
    var left: usize = 99;
    try h.spawn(oomWait, .{ h.io(), &sim, &rec, &word, &left });
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqual(@as(usize, 0), left);
}

// ── yield points and clamping ───────────────────────────────────────────────

fn yieldSim(sim: *Sim, seed: u64) void {
    sim.init(testing.allocator, .{ .seed = seed, .preempt_permille = 1000, .stack_size = 256 * 1024 });
}

fn childLogs(l: *Log) void {
    l.put('c');
}

fn parentGroupAsync(io: Io, l: *Log) !void {
    var g: Io.Group = .init;
    g.async(io, childLogs, .{l});
    l.put('y');
    try g.await(io);
}

fn parentGroupConcurrent(io: Io, l: *Log) !void {
    var g: Io.Group = .init;
    try g.concurrent(io, childLogs, .{l});
    l.put('y');
    try g.await(io);
}

fn xLogs(io: Io, w: *Wakes, l: *Log) void {
    io.futexWait(u32, &w.word, 0) catch return;
    l.put('x');
}

fn wakerLogs(io: Io, w: *Wakes, l: *Log) !void {
    try io.sleep(.fromMilliseconds(1), .awake);
    io.futexWake(u32, &w.word, 1);
    l.put('y');
}

const Kind = enum { group_async, group_concurrent, futex_wake };

fn firstWas(first: u8, kind: Kind, seed: u64) !bool {
    var sim: Sim = undefined;
    yieldSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var l: Log = .{};
    var w: Wakes = .{};
    switch (kind) {
        .group_async => try h.spawn(parentGroupAsync, .{ h.io(), &l }),
        .group_concurrent => try h.spawn(parentGroupConcurrent, .{ h.io(), &l }),
        .futex_wake => {
            try h.spawn(xLogs, .{ h.io(), &w, &l });
            try h.spawn(wakerLogs, .{ h.io(), &w, &l });
        },
    }
    try expectQuiescent(sim.run());
    try testing.expectEqual(@as(usize, 2), l.n);
    return l.ids[0] == first;
}

test "sched: starting a group task and waking a futex waiter are yield points" {
    // With preemption always on, the parent goes behind the task it just made
    // ready, so on some seeds the other task logs first. Without the yield the
    // parent always logs first.
    const Case = struct { u8, Kind };
    for ([_]Case{
        .{ 'c', .group_async },
        .{ 'c', .group_concurrent },
        .{ 'x', .futex_wake },
    }) |case| {
        var other_first: usize = 0;
        for (0..32) |seed| {
            if (try firstWas(case[0], case[1], seed)) other_first += 1;
        }
        try testing.expect(other_first > 0);
        try testing.expect(other_first < 32);
    }
}

test "sched: a sleep of more than the time left saturates at the end of virtual time" {
    var sim: Sim = undefined;
    newSim(&sim, 48);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(sleepHuge, .{h.io()});
    const r = sim.run();
    try expectQuiescent(r);
    try testing.expectEqual(std.math.maxInt(u64), r.now_ns);
}

fn sleepHuge(io: Io) !void {
    try io.sleep(Io.Duration.fromNanoseconds(@as(i96, 1) << 80), .awake);
}
