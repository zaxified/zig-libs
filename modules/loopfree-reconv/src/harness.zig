// SPDX-License-Identifier: MIT
//! Thin `run`/`findFailing`/`shrink` wrappers around `netsim`'s own
//! (identically-named) top-level drivers.
//!
//! Why not call `netsim.run`/`netsim.findFailing`/`netsim.shrink` directly?
//! Because `Fabric` needs to know the EXACT fault schedule it's about to be
//! replayed against before the run starts (see `fabric.zig`'s module doc,
//! "Topology-change visibility") — `netsim.Protocol` has no hook that would
//! let it discover a fault as the engine applies it. `netsim.run` generates
//! its trace and replays it in one call with no seam in between; these
//! wrappers add exactly that seam (`Fabric.setSchedule`) and are otherwise
//! straight pass-throughs to `netsim.generateFaultTrace` / `netsim.replay`.
//! `shrink`'s ddmin loop is a small reimplementation of the same classic
//! (Zeller) complement-removal algorithm `netsim`'s own shrinker uses,
//! because its oracle also needs the schedule-sync seam on every trial
//! replay.

const std = @import("std");
const netsim = @import("netsim");
const Fabric = @import("fabric.zig").Fabric;
const Allocator = std.mem.Allocator;

/// Fuzz a fault schedule from `case.seed` (via netsim's own seeded fuzzer),
/// sync it into `f` (see the module doc), then replay. Mirrors
/// `netsim.run`'s signature and return shape exactly.
pub fn run(gpa: Allocator, f: *Fabric, case: netsim.Case, fault_cfg: netsim.FaultConfig) anyerror!netsim.GenResult {
    const topo = try netsim.snapshotTopo(gpa, case);
    defer gpa.free(topo.links);
    var trace = try netsim.generateFaultTrace(gpa, case.seed, .{ .node_count = topo.node_count, .links = topo.links }, fault_cfg);
    errdefer trace.deinit();
    f.setSchedule(trace.events);
    const result = try netsim.replay(gpa, case, trace.events, null);
    return .{ .result = result, .trace = trace };
}

/// A captured failing run — same shape as `netsim.shrink_mod.Failing`.
pub const Failing = struct {
    case: netsim.Case,
    trace: netsim.FaultTrace,
    err: anyerror,

    pub fn deinit(self: *Failing) void {
        self.trace.deinit();
        self.* = undefined;
    }
};

/// Sweep `[start, end]` inclusive via `run` above, returning the first seed
/// whose invariant check fails.
pub fn findFailing(
    gpa: Allocator,
    f: *Fabric,
    template: netsim.Case,
    fault_cfg: netsim.FaultConfig,
    start: u64,
    end: u64,
) anyerror!?Failing {
    if (start > end) return null; // an empty seed range
    var seed = start;
    while (true) : (seed += 1) {
        var case = template;
        case.seed = seed;
        var gr = try run(gpa, f, case, fault_cfg);
        if (gr.result.outcome == .violated) {
            return Failing{ .case = case, .trace = gr.trace, .err = gr.result.violation.?.err };
        }
        gr.trace.deinit();
        if (seed == end) break;
    }
    return null;
}

pub const ShrinkResult = struct {
    trace: netsim.FaultTrace,
    before: usize,
    after: usize,

    pub fn deinit(self: *ShrinkResult) void {
        self.trace.deinit();
        self.* = undefined;
    }
};

const ShrinkCtx = struct {
    gpa: Allocator,
    f: *Fabric,
    case: netsim.Case,
    target: anyerror,
    events: []const netsim.FaultEvent,

    /// The ddmin oracle: does replaying just `subset` (indices into
    /// `events`), after syncing it into `f`, reproduce the exact target
    /// error?
    fn keeps(self: *ShrinkCtx, subset: []const usize) Allocator.Error!bool {
        const sub = try self.gpa.alloc(netsim.FaultEvent, subset.len);
        defer self.gpa.free(sub);
        for (subset, 0..) |idx, i| sub[i] = self.events[idx];
        self.f.setSchedule(sub);
        // Running out of memory is not an answer about the subset: ddmin would
        // take it for "does not reproduce" and keep events it could drop.
        const r = netsim.replay(self.gpa, self.case, sub, null) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        if (r.outcome != .violated) return false;
        const err = r.violation.?.err;
        if (err == error.OutOfMemory and self.target != error.OutOfMemory) return error.OutOfMemory;
        return err == self.target;
    }
};

/// Classic Zeller ddmin (complement-removal) — same algorithm shape as
/// `netsim`'s own shrinker (see the module doc for why it's reimplemented
/// here rather than called directly).
fn ddmin(gpa: Allocator, n: usize, ctx: *ShrinkCtx) Allocator.Error![]usize {
    var current = try gpa.alloc(usize, n);
    errdefer gpa.free(current);
    for (0..n) |i| current[i] = i;

    var granularity: usize = 2;
    while (current.len >= 2) {
        const chunk = (current.len + granularity - 1) / granularity;
        var removed = false;
        var start: usize = 0;
        while (start < current.len) : (start += chunk) {
            const end = @min(start + chunk, current.len);
            const comp = try gpa.alloc(usize, current.len - (end - start));
            var w: usize = 0;
            for (current, 0..) |v, i| {
                if (i < start or i >= end) {
                    comp[w] = v;
                    w += 1;
                }
            }
            // `keeps` can fail with OOM: free `comp` then too (it leaked before;
            // found by the 2026-12-15 mutation run).
            const kept = ctx.keeps(comp) catch |err| {
                gpa.free(comp);
                return err;
            };
            if (kept) {
                gpa.free(current);
                current = comp;
                granularity = if (granularity > 2) granularity - 1 else 2;
                removed = true;
                break;
            }
            gpa.free(comp);
        }
        if (!removed) {
            if (granularity >= current.len) break;
            granularity = @min(granularity * 2, current.len);
        }
    }
    return current;
}

/// Deep-copy the kept events (including any partition cut slices) into a
/// fresh, self-owned trace.
fn cloneSubset(gpa: Allocator, events: []const netsim.FaultEvent, kept: []const usize) Allocator.Error!netsim.FaultTrace {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const out = try a.alloc(netsim.FaultEvent, kept.len);
    for (kept, 0..) |idx, i| {
        var ev = events[idx];
        switch (ev.kind) {
            .partition => |p| ev.kind = .{ .partition = .{ .id = p.id, .cut = try a.dupe(netsim.NodeId, p.cut) } },
            else => {},
        }
        out[i] = ev;
    }
    return .{ .arena = arena, .events = out };
}

/// Delta-debug `failing` down to a minimal reproducer of the SAME error,
/// syncing `f`'s schedule to every trial subset along the way.
pub fn shrink(gpa: Allocator, f: *Fabric, failing: *const Failing) Allocator.Error!ShrinkResult {
    const events = failing.trace.events;
    const before = events.len;

    var ctx = ShrinkCtx{ .gpa = gpa, .f = f, .case = failing.case, .target = failing.err, .events = events };
    const kept = try ddmin(gpa, before, &ctx);
    defer gpa.free(kept);

    var out = try cloneSubset(gpa, events, kept);
    errdefer out.deinit();
    return .{ .trace = out, .before = before, .after = kept.len };
}

const scenario = @import("fabric.zig").scenario;

test "run: the schedule is netsim's fuzzer trace for case.seed, and the fabric is given exactly it" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .ordered_fable);
    const case = netsim.Case{ .seed = 7, .scenario = scenario, .protocol = f.protocol(), .until = 400 };
    const cfg = netsim.FaultConfig{ .max_events = 6, .horizon = 300, .enable_partition = false };
    var gr = try run(gpa, &f, case, cfg);
    defer gr.trace.deinit();

    const topo = try netsim.snapshotTopo(gpa, case);
    defer gpa.free(topo.links);
    var direct = try netsim.generateFaultTrace(gpa, 7, .{ .node_count = topo.node_count, .links = topo.links }, cfg);
    defer direct.deinit();
    try std.testing.expect(direct.events.len > 0);
    try std.testing.expectEqual(direct.events.len, gr.trace.events.len);
    for (direct.events, gr.trace.events) |a, b| try std.testing.expect(std.meta.eql(a, b));
    try std.testing.expectEqual(@intFromPtr(gr.trace.events.ptr), @intFromPtr(f.schedule.ptr));
    try std.testing.expectEqual(gr.trace.events.len, f.schedule.len);
}

test "shrink: noise events around the one that causes the loop are all removed" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .naive_bad);
    const case = netsim.Case{ .seed = 1, .scenario = scenario, .protocol = f.protocol(), .until = 300 };
    // Only link_down 1-0 @105 matters (the positive control of root.zig); the link_up events
    // restore edges that are up already, so the fabric ignores them.
    var arena = std.heap.ArenaAllocator.init(gpa);
    const evs = try arena.allocator().dupe(netsim.FaultEvent, &.{
        .{ .time = 10, .kind = .{ .link_up = .{ .a = 2, .b = 3 } } },
        .{ .time = 30, .kind = .{ .link_up = .{ .a = 1, .b = 2 } } },
        .{ .time = 105, .kind = .{ .link_down = .{ .a = 1, .b = 0 } } },
        .{ .time = 200, .kind = .{ .link_up = .{ .a = 3, .b = 0 } } },
        .{ .time = 250, .kind = .{ .link_up = .{ .a = 2, .b = 3 } } },
    });
    var failing = Failing{ .case = case, .trace = .{ .arena = arena, .events = evs }, .err = error.ForwardingLoop };
    defer failing.deinit();

    var res = try shrink(gpa, &f, &failing);
    defer res.deinit();
    try std.testing.expectEqual(@as(usize, 5), res.before);
    try std.testing.expectEqual(@as(usize, 1), res.after);
    try std.testing.expectEqual(@as(usize, 1), res.trace.events.len);
    try std.testing.expectEqual(@as(netsim.Time, 105), res.trace.events[0].time);
    try std.testing.expectEqual(netsim.Link{ .a = 1, .b = 0 }, res.trace.events[0].kind.link_down);
}

test "cloneSubset: keeps the chosen events in order and deep-copies partition cuts" {
    const gpa = std.testing.allocator;
    const cut = [_]netsim.NodeId{ 1, 2 };
    const events = [_]netsim.FaultEvent{
        .{ .time = 5, .kind = .{ .link_down = .{ .a = 0, .b = 1 } } },
        .{ .time = 6, .kind = .{ .partition = .{ .id = 3, .cut = &cut } } },
        .{ .time = 7, .kind = .{ .heal = .{ .id = 3 } } },
        .{ .time = 8, .kind = .{ .link_up = .{ .a = 0, .b = 1 } } },
    };
    var out = try cloneSubset(gpa, &events, &.{ 1, 2, 3 });
    defer out.deinit();
    try std.testing.expectEqual(@as(usize, 3), out.events.len);
    try std.testing.expectEqual(@as(netsim.Time, 6), out.events[0].time);
    const p = out.events[0].kind.partition;
    try std.testing.expectEqual(@as(u32, 3), p.id);
    try std.testing.expectEqualSlices(netsim.NodeId, &cut, p.cut);
    try std.testing.expect(p.cut.ptr != @as([*]const netsim.NodeId, &cut));
    try std.testing.expectEqual(@as(u32, 3), out.events[1].kind.heal.id);
    try std.testing.expectEqual(netsim.Link{ .a = 0, .b = 1 }, out.events[2].kind.link_up);
}

var scenario_calls: u32 = 0;

/// A scenario that builds the ring the first time and fails from the second call on.
fn failsOnSecondCall(sim: *netsim.Sim) anyerror!void {
    scenario_calls += 1;
    if (scenario_calls >= 2) return error.ScenarioFailed;
    try scenario(sim);
}

fn alwaysFails(_: *netsim.Sim) anyerror!void {
    return error.ScenarioFailed;
}

test "run: an error after the trace is generated frees the trace" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .ordered_fable);
    const case = netsim.Case{ .seed = 3, .scenario = failsOnSecondCall, .protocol = f.protocol(), .until = 400 };
    const cfg = netsim.FaultConfig{ .max_events = 6, .horizon = 300, .enable_partition = false };
    scenario_calls = 0;
    try std.testing.expectError(error.ScenarioFailed, run(gpa, &f, case, cfg));
}

fn loopTrace(arena: *std.heap.ArenaAllocator, extra_before: bool) ![]netsim.FaultEvent {
    // Only link_down 1-0 @105 matters (the positive control of root.zig); the link_up
    // events restore edges that are up already, so the fabric ignores them.
    const a = arena.allocator();
    if (extra_before) return a.dupe(netsim.FaultEvent, &.{
        .{ .time = 10, .kind = .{ .link_up = .{ .a = 2, .b = 3 } } },
        .{ .time = 105, .kind = .{ .link_down = .{ .a = 1, .b = 0 } } },
        .{ .time = 200, .kind = .{ .link_up = .{ .a = 3, .b = 0 } } },
        .{ .time = 250, .kind = .{ .link_up = .{ .a = 2, .b = 3 } } },
    });
    return a.dupe(netsim.FaultEvent, &.{
        .{ .time = 10, .kind = .{ .link_up = .{ .a = 2, .b = 3 } } },
        .{ .time = 30, .kind = .{ .link_up = .{ .a = 1, .b = 2 } } },
        .{ .time = 105, .kind = .{ .link_down = .{ .a = 1, .b = 0 } } },
        .{ .time = 200, .kind = .{ .link_up = .{ .a = 3, .b = 0 } } },
        .{ .time = 250, .kind = .{ .link_up = .{ .a = 2, .b = 3 } } },
    });
}

test "shrink: the loop event is found whichever chunk it sits in (a pass through two events)" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .naive_bad);
    const case = netsim.Case{ .seed = 1, .scenario = scenario, .protocol = f.protocol(), .until = 300 };
    var arena = std.heap.ArenaAllocator.init(gpa);
    const evs = try loopTrace(&arena, true);
    var failing = Failing{ .case = case, .trace = .{ .arena = arena, .events = evs }, .err = error.ForwardingLoop };
    defer failing.deinit();
    var res = try shrink(gpa, &f, &failing);
    defer res.deinit();
    try std.testing.expectEqual(@as(usize, 4), res.before);
    try std.testing.expectEqual(@as(usize, 1), res.after);
    try std.testing.expectEqual(@as(netsim.Time, 105), res.trace.events[0].time);
}

test "ShrinkCtx.keeps: true only for a subset that reproduces the target error" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .naive_bad);
    const case = netsim.Case{ .seed = 1, .scenario = scenario, .protocol = f.protocol(), .until = 300 };
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const evs = try loopTrace(&arena, false);

    var ctx = ShrinkCtx{ .gpa = gpa, .f = &f, .case = case, .target = error.ForwardingLoop, .events = evs };
    try std.testing.expect(try ctx.keeps(&.{ 0, 1, 2, 3, 4 }));
    try std.testing.expect(try ctx.keeps(&.{2}));
    try std.testing.expect(!try ctx.keeps(&.{ 0, 1, 3, 4 })); // the loop event is missing: no violation
    try std.testing.expect(!try ctx.keeps(&.{}));
    // The same violation, but another error was asked for.
    ctx.target = error.OutOfMemory;
    try std.testing.expect(!try ctx.keeps(&.{2}));
    // A replay that fails outright does not reproduce anything.
    var broken = ShrinkCtx{ .gpa = gpa, .f = &f, .case = case, .target = error.ForwardingLoop, .events = evs };
    broken.case.scenario = alwaysFails;
    try std.testing.expect(!try broken.keeps(&.{2}));
}

test "ShrinkCtx.keeps: an allocation failure is an error, not a case that does not reproduce" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .naive_bad);
    const case = netsim.Case{ .seed = 1, .scenario = scenario, .protocol = f.protocol(), .until = 300 };
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const evs = try loopTrace(&arena, false);

    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = fail_index });
        var ctx = ShrinkCtx{ .gpa = fa.allocator(), .f = &f, .case = case, .target = error.ForwardingLoop, .events = evs };
        if (ctx.keeps(&.{2})) |kept| {
            try std.testing.expect(kept);
            if (!fa.has_induced_failure) break;
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
    }
    try std.testing.expect(fail_index > 2);
}

test "shrink and cloneSubset: an allocation failure frees what was taken so far" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .naive_bad);
    const case = netsim.Case{ .seed = 1, .scenario = scenario, .protocol = f.protocol(), .until = 300 };
    var arena = std.heap.ArenaAllocator.init(gpa);
    const evs = try loopTrace(&arena, false);
    var failing = Failing{ .case = case, .trace = .{ .arena = arena, .events = evs }, .err = error.ForwardingLoop };
    defer failing.deinit();
    // ddmin takes `current`, then the first complement: failing the second allocation.
    var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 1 });
    try std.testing.expectError(error.OutOfMemory, shrink(fa.allocator(), &f, &failing));

    // A partition cut larger than the arena's first chunk needs a second backing
    // allocation, which fails here after the first one succeeded.
    var cut: [20000]netsim.NodeId = undefined;
    for (&cut, 0..) |*c, i| c.* = @intCast(i % 4);
    const events = [_]netsim.FaultEvent{.{ .time = 1, .kind = .{ .partition = .{ .id = 1, .cut = &cut } } }};
    var fb = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 1 });
    try std.testing.expectError(error.OutOfMemory, cloneSubset(fb.allocator(), &events, &.{0}));

    // Every failure point of a whole shrink, the replays inside `keeps`
    // included: an OOM there must also free the complement ddmin had taken.
    var i: usize = 0;
    var completed = false;
    while (i < 400 and !completed) : (i += 1) {
        var fc = std.testing.FailingAllocator.init(gpa, .{ .fail_index = i });
        var fs = Fabric.init(fc.allocator(), .naive_bad);
        var arena2 = std.heap.ArenaAllocator.init(gpa);
        const evs2 = try loopTrace(&arena2, false);
        var failing2 = Failing{ .case = .{ .seed = 1, .scenario = scenario, .protocol = fs.protocol(), .until = 300 }, .trace = .{ .arena = arena2, .events = evs2 }, .err = error.ForwardingLoop };
        defer failing2.deinit();
        if (shrink(fc.allocator(), &fs, &failing2)) |res| {
            var r = res;
            r.deinit();
            completed = true;
        } else |err| try std.testing.expectEqual(error.OutOfMemory, err);
    }
    try std.testing.expect(completed);
}

test "sweep: an empty seed range finds nothing" {
    const gpa = std.testing.allocator;
    var f = Fabric.init(gpa, .naive_bad);
    const template = netsim.Case{ .seed = 0, .scenario = scenario, .protocol = f.protocol(), .until = 10 };
    const top = std.math.maxInt(u64);
    // Without the check this walks every seed and overflows at the end.
    try std.testing.expect(try findFailing(gpa, &f, template, .{}, top, top - 1) == null);
}
