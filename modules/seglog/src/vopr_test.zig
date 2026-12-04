// SPDX-License-Identifier: MIT

//! A randomized model check, in the shape of `kv`'s VOPR: seeded random
//! operations on a log over `SimStorage` and, in lockstep, on a plain
//! in-memory model of what the log must hold; random crashes (every crash
//! model, also inside the recovering `open`) after which the recovered log
//! must equal one of the states the interrupted operation could legally have
//! left; clean reopens; and after every step the public read API compared with
//! the model: `iterator`, `get`, `seek`, `seekTime`, `firstLsn` / `lastLsn` /
//! `isEmpty`, `segments`, `durableLsn`, `verify`, a read-only reader.
//!
//! The fixed sweeps in `fault_test.zig` crash a handful of scripts at every
//! side effect; this reaches the interleavings no script lists (a truncation
//! after a compaction of the same segment, a trim of a compressed segment,
//! deferred syncs across rotations, the `TAIL` mark across all of it).
//!
//!     SEGLOG_VOPR=<runs>[,<first seed>]   more runs (the default is a fast set)
//!     SEGLOG_VOPR_OPS=<n>                 operations per run (default 80)
//!
//! A failure prints the seed; `SEGLOG_VOPR=1,<seed>` replays it.

const std = @import("std");
const seglog = @import("root.zig");
const Log = seglog.Log;
const Record = seglog.Record;
const SimStorage = seglog.SimStorage;
const CrashMode = seglog.CrashMode;
const testing = std.testing;
const gpa = testing.allocator;
const Allocator = std.mem.Allocator;

// ── the model ────────────────────────────────────────────────────────────────

const Rec = struct { lsn: u64, ts: i64, payload: []const u8 };

const Seg = struct {
    id: u64,
    base: u64,
    compressed: bool = false,
    recs: std.ArrayList(Rec) = .empty,
};

const TruncPlan = union(enum) { noop, out_of_range, compressed, cut: usize };

const Model = struct {
    a: Allocator,
    segs: std.ArrayList(Seg) = .empty,
    next_lsn: u64 = 1,
    /// The newest segment accepts appends (false only after a crashed rotate
    /// sealed it and its successor was not committed).
    active: bool = false,
    /// Trailing records of the newest segment no sync covers (an upper bound
    /// under `.every_bytes`): what a crash may take.
    unsynced: usize = 0,
    deferred: bool,

    fn clone(m: *const Model) !Model {
        var c: Model = .{ .a = m.a, .next_lsn = m.next_lsn, .active = m.active, .unsynced = m.unsynced, .deferred = m.deferred };
        try c.segs.ensureTotalCapacity(m.a, m.segs.items.len);
        for (m.segs.items) |s| {
            var n: Seg = .{ .id = s.id, .base = s.base, .compressed = s.compressed };
            try n.recs.appendSlice(m.a, s.recs.items);
            c.segs.appendAssumeCapacity(n);
        }
        return c;
    }

    fn eql(x: *const Model, y: *const Model) bool {
        if (x.next_lsn != y.next_lsn or x.active != y.active or x.segs.items.len != y.segs.items.len) return false;
        for (x.segs.items, y.segs.items) |p, q| {
            if (p.id != q.id or p.base != q.base or p.compressed != q.compressed or p.recs.items.len != q.recs.items.len) return false;
            for (p.recs.items, q.recs.items) |r, s| {
                if (r.lsn != s.lsn or r.ts != s.ts or !std.mem.eql(u8, r.payload, s.payload)) return false;
            }
        }
        return true;
    }

    fn newestSeg(m: *Model) *Seg {
        return &m.segs.items[m.segs.items.len - 1];
    }

    fn isEmpty(m: *const Model) bool {
        return m.segs.items.len == 0 or m.next_lsn <= m.segs.items[0].base;
    }

    fn rotate(m: *Model, id: u64) !void {
        try m.segs.append(m.a, .{ .id = id, .base = m.next_lsn });
        m.active = true;
        m.unsynced = 0;
    }

    fn append(m: *Model, ts: i64, ps: []const []const u8) !void {
        for (ps) |p| {
            try m.newestSeg().recs.append(m.a, .{ .lsn = m.next_lsn, .ts = ts, .payload = p });
            m.next_lsn += 1;
            if (m.deferred) m.unsynced += 1;
        }
    }

    fn dropBefore(m: *Model, id: u64) void {
        var k: usize = 0;
        while (k + 1 < m.segs.items.len and m.segs.items[k].id < id) k += 1;
        m.segs.replaceRange(m.a, 0, k, &.{}) catch unreachable;
    }

    fn dropBeforeLsn(m: *Model, lsn: u64) void {
        var k: usize = 0;
        while (k + 1 < m.segs.items.len and m.segs.items[k + 1].base <= lsn) k += 1;
        m.segs.replaceRange(m.a, 0, k, &.{}) catch unreachable;
    }

    fn compact(m: *Model, idx: usize, mod: u8) void {
        const s = &m.segs.items[idx];
        var i: usize = 0;
        while (i < s.recs.items.len) {
            if (!keepM(mod, s.recs.items[i].payload)) _ = s.recs.orderedRemove(i) else i += 1;
        }
    }

    fn truncBefore(m: *Model, lsn: u64) void {
        m.dropBeforeLsn(lsn);
        if (m.segs.items.len < 2) return;
        const base = m.segs.items[0].base;
        if (base >= lsn) return;
        // `seek(base)`: the first record at or above it, anywhere in the log.
        var first: ?u64 = null;
        for (m.segs.items) |s| {
            for (s.recs.items) |r| if (r.lsn >= base) {
                first = r.lsn;
                break;
            };
            if (first != null) break;
        }
        if (first == null or first.? >= lsn) return;
        const s = &m.segs.items[0];
        var i: usize = 0;
        while (i < s.recs.items.len) {
            if (s.recs.items[i].lsn < lsn) _ = s.recs.orderedRemove(i) else i += 1;
        }
    }

    fn truncPlan(m: *const Model, lsn: u64) TruncPlan {
        if (m.isEmpty()) return .noop;
        if (lsn >= m.next_lsn - 1) return .noop;
        if (lsn < m.segs.items[0].base) return .out_of_range;
        var k: usize = 0;
        while (k + 1 < m.segs.items.len and m.segs.items[k + 1].base <= lsn) k += 1;
        if (m.segs.items[k].compressed) return .compressed;
        return .{ .cut = k };
    }

    fn truncAfter(m: *Model, k: usize, lsn: u64) void {
        m.segs.shrinkRetainingCapacity(k + 1);
        const s = &m.segs.items[k];
        while (s.recs.items.len > 0 and s.recs.items[s.recs.items.len - 1].lsn > lsn) _ = s.recs.pop();
        m.next_lsn = if (s.recs.items.len > 0) s.recs.items[s.recs.items.len - 1].lsn + 1 else s.base;
        m.active = true;
        m.unsynced = 0;
    }
};

/// `compact`'s keep rule for modulus `mod`: records whose first payload byte
/// is `mod` modulo 3 go (an empty payload stays).
fn keepM(mod: u8, payload: []const u8) bool {
    return payload.len == 0 or payload[0] % 3 != mod;
}

fn keepRecord(mod: u8, r: Record) bool {
    return keepM(mod, r.payload);
}

// ── operations ───────────────────────────────────────────────────────────────

const Op = union(enum) {
    append: struct { ts: i64, ps: []const []const u8 },
    rotate: u64,
    sync,
    drop_before: u64,
    drop_before_lsn: u64,
    compact: struct { id: u64, mod: u8, idx: usize },
    compress: struct { id: u64, idx: usize },
    truncate_after: u64,
    truncate_before: u64,
    reopen,
    read_only,
};

const Plan = struct {
    after: Model,
    /// Other states a crash inside the operation may leave.
    partial: std.ArrayList(Model) = .empty,
    /// The error the operation must return, the model unchanged.
    expect: ?anyerror = null,
};

fn plan(m: *const Model, op: Op) !Plan {
    var p: Plan = .{ .after = try m.clone() };
    const a = m.a;
    switch (op) {
        .append => |x| {
            try p.after.append(x.ts, x.ps);
            for (1..x.ps.len) |j| {
                var c = try m.clone();
                try c.append(x.ts, x.ps[0..j]);
                try p.partial.append(a, c);
            }
        },
        .rotate => |id| {
            try p.after.rotate(id);
            if (m.active) {
                // The old segment sealed, the successor not committed.
                var c = try m.clone();
                c.active = false;
                try p.partial.append(a, c);
            }
        },
        .sync => p.after.unsynced = 0,
        .drop_before => |id| p.after.dropBefore(id),
        .drop_before_lsn => |l| p.after.dropBeforeLsn(l),
        .compact => |x| p.after.compact(x.idx, x.mod),
        .compress => |x| p.after.segs.items[x.idx].compressed = true,
        .truncate_after => |l| switch (m.truncPlan(l)) {
            .noop => {},
            .out_of_range => p.expect = error.OutOfRange,
            .compressed => p.expect = error.CompressedSegment,
            .cut => |k| {
                if (k + 1 < m.segs.items.len) {
                    // The later segments leave before the segment is cut.
                    var c = try m.clone();
                    // The segment, whole and sealed, is the newest: the log goes on after
                    // the LSN range its seal names, the successor's base.
                    c.next_lsn = m.segs.items[k + 1].base;
                    c.segs.shrinkRetainingCapacity(k + 1);
                    c.active = false;
                    c.unsynced = 0;
                    try p.partial.append(a, c);
                }
                p.after.truncAfter(k, l);
            },
        },
        .truncate_before => |l| {
            var c = try m.clone();
            c.dropBeforeLsn(l);
            try p.partial.append(a, c);
            p.after.truncBefore(l);
        },
        .reopen, .read_only => {},
    }
    return p;
}

fn exec(log: *Log, op: Op) anyerror!void {
    switch (op) {
        .append => |x| _ = try log.appendManyAt(x.ts, x.ps),
        .rotate => |id| try log.rotate(id),
        .sync => try log.sync(),
        .drop_before => |id| _ = try log.dropBefore(id),
        .drop_before_lsn => |l| _ = try log.dropBeforeLsn(l),
        .compact => |x| _ = try log.compact(x.id, x.mod, keepRecord),
        .compress => |x| _ = try log.compress(x.id),
        .truncate_after => |l| try log.truncateAfter(l),
        .truncate_before => |l| _ = try log.truncateBefore(l),
        .reopen, .read_only => unreachable,
    }
}

// ── what the log shows ───────────────────────────────────────────────────────

fn observe(a: Allocator, log: *Log, sim: *SimStorage) !Model {
    var m: Model = .{ .a = a, .next_lsn = log.nextLsn(), .active = log.activeSegment() != null, .deferred = false };
    for (log.segments()) |id| {
        var nb: [28]u8 = undefined;
        const zst = sim.fileContent(std.mem.print(&nb, "seg-{d:0>20}.zst", .{id}) catch unreachable) != null;
        try m.segs.append(a, .{ .id = id, .base = log.segmentFirstLsn(id).?, .compressed = zst });
    }
    var it = log.iterator(null);
    defer it.deinit();
    while (try it.next()) |r| {
        const s = for (m.segs.items) |*s| {
            if (s.id == r.pos.segment) break s;
        } else return error.RecordInUnknownSegment;
        try s.recs.append(a, .{ .lsn = r.lsn, .ts = r.ts, .payload = try a.dupe(u8, r.payload) });
    }
    return m;
}

const Counts = struct {
    ops: u64 = 0,
    crashes: u64 = 0,
    crash_in_recovery: u64 = 0,
    by_mode: [4]u64 = @splat(0),
    adopted_after: u64 = 0,
    adopted_before: u64 = 0,
    adopted_partial: u64 = 0,
    adopted_trimmed: u64 = 0,
    reopens: u64 = 0,
    mark_used: u64 = 0,
    expected_errors: u64 = 0,
    compactions: u64 = 0,
    compressions: u64 = 0,
    truncs_after: u64 = 0,
    truncs_before: u64 = 0,
    drops: u64 = 0,
    seek_hits: u64 = 0,
    seektime_hits: u64 = 0,
    get_hits: u64 = 0,
    read_only_checks: u64 = 0,
    max_records: u64 = 0,
};

/// The model against every read the public API offers.
fn checkLive(log: *Log, sim: *SimStorage, m: *const Model, r: std.Random, c: *Counts) !void {
    const dl = log.durableLsn();
    try testing.expect(dl <= m.next_lsn and dl + m.unsynced >= m.next_lsn);
    if (!m.deferred) try testing.expectEqual(m.next_lsn, dl);
    try testing.expectEqual(m.next_lsn, log.nextLsn());
    try testing.expectEqual(m.segs.items.len, log.segments().len);
    for (m.segs.items, log.segments()) |s, id| {
        try testing.expectEqual(s.id, id);
        try testing.expectEqual(@as(?u64, s.base), log.segmentFirstLsn(id));
    }
    try testing.expectEqual(if (m.segs.items.len == 0) null else m.segs.items[m.segs.items.len - 1].id, log.newest());
    try testing.expectEqual(m.active, log.activeSegment() != null);
    const empty = m.isEmpty();
    try testing.expectEqual(@as(?bool, empty), log.isEmpty());
    try testing.expectEqual(@as(?u64, if (empty) null else m.segs.items[0].base), log.firstLsn());
    try testing.expectEqual(@as(?u64, if (empty) null else m.next_lsn - 1), log.lastLsn());

    // The whole log, in order, as far as it is durable.
    var flat: std.ArrayList(struct { seg: u64, r: Rec }) = .empty;
    defer flat.deinit(gpa);
    for (m.segs.items) |s| for (s.recs.items) |x| if (x.lsn < dl) try flat.append(gpa, .{ .seg = s.id, .r = x });
    c.max_records = @max(c.max_records, flat.items.len);
    {
        var it = log.iterator(null);
        defer it.deinit();
        var i: usize = 0;
        while (try it.next()) |rec| : (i += 1) {
            try testing.expect(i < flat.items.len);
            const w = flat.items[i];
            try testing.expectEqual(w.seg, rec.pos.segment);
            try testing.expectEqual(w.r.lsn, rec.lsn);
            try testing.expectEqual(w.r.ts, rec.ts);
            try testing.expectEqualSlices(u8, w.r.payload, rec.payload);
        }
        try testing.expectEqual(flat.items.len, i);
    }

    var rep = try log.verify(gpa);
    defer rep.deinit(gpa);
    try testing.expect(rep.clean());

    // get / seek / seekTime at a few places.
    const hi = m.next_lsn + 2;
    var buf: [2048]u8 = undefined;
    for (0..4) |_| {
        const l = 1 + r.uintLessThan(u64, hi);
        const below = m.segs.items.len != 0 and l < m.segs.items[0].base;
        var want: ?Rec = null;
        for (flat.items) |w| if (w.r.lsn >= l) {
            want = w.r;
            break;
        };
        if (m.segs.items.len == 0) {
            try testing.expectEqual(@as(?seglog.Position, null), try log.seek(l));
            try testing.expectError(error.NotFound, log.get(l, &buf));
        } else if (below) {
            try testing.expectError(error.SegmentGone, log.seek(l));
            try testing.expectError(error.SegmentGone, log.get(l, &buf));
        } else {
            const pos = try log.seek(l);
            if (want) |w| {
                try testing.expectEqual(w.lsn, pos.?.lsn);
                c.seek_hits += 1;
            } else try testing.expectEqual(@as(?seglog.Position, null), pos);
            if (want != null and want.?.lsn == l) {
                try testing.expectEqualSlices(u8, want.?.payload, try log.get(l, &buf));
                c.get_hits += 1;
            } else try testing.expectError(error.NotFound, log.get(l, &buf));
        }
    }
    for (0..3) |_| {
        const t: i64 = @as(i64, @intCast(r.uintLessThan(u64, 400))) - 20;
        var want: ?Rec = null;
        for (flat.items) |w| if (w.r.ts >= t) {
            want = w.r;
            break;
        };
        const pos = try log.seekTime(t);
        if (want) |w| {
            try testing.expectEqual(w.lsn, pos.?.lsn);
            c.seektime_hits += 1;
        } else try testing.expectEqual(@as(?seglog.Position, null), pos);
    }
    _ = sim;
}

/// A reader in the same process, over what the writer wrote (all of it is
/// synced: only called when nothing waits).
fn checkReader(sim: *SimStorage, m: *const Model) !void {
    var ro = try Log.openReadOnly(gpa, sim.storage(), .{});
    defer ro.close();
    var it = ro.iterator(null);
    defer it.deinit();
    var i: usize = 0;
    for (m.segs.items) |s| for (s.recs.items) |x| {
        const rec = (try it.next()) orelse return error.ReaderShort;
        try testing.expectEqual(x.lsn, rec.lsn);
        try testing.expectEqualSlices(u8, x.payload, rec.payload);
        i += 1;
    };
    try testing.expectEqual(@as(?Record, null), try it.next());
}

// ── the run ──────────────────────────────────────────────────────────────────

const Run = struct {
    ar: std.heap.ArenaAllocator,
    rng: std.Random.DefaultPrng,
    sim: SimStorage,
    opts: seglog.Options,
    ts: i64 = 0,
    counts: *Counts,

    fn payload(r: *Run) ![]const u8 {
        const a = r.ar.allocator();
        const rnd = r.rng.random();
        const len: usize = switch (rnd.uintLessThan(u8, 10)) {
            0 => 0,
            1 => 300 + rnd.uintLessThan(usize, 500),
            else => rnd.uintLessThan(usize, 60),
        };
        const p = try a.alloc(u8, len);
        rnd.bytes(p);
        return p;
    }

    fn nextTs(r: *Run) i64 {
        const rnd = r.rng.random();
        r.ts += @intCast(rnd.uintLessThan(u64, 6));
        if (rnd.uintLessThan(u8, 12) == 0) r.ts -= @intCast(rnd.uintLessThan(u64, 25));
        return @max(0, r.ts);
    }

    fn pick(r: *Run, m: *const Model) !Op {
        const rnd = r.rng.random();
        const a = r.ar.allocator();
        const n = m.segs.items.len;
        const newest: u64 = if (n == 0) 0 else m.segs.items[n - 1].id;
        const roll = rnd.uintLessThan(u32, 100);
        if (n == 0) return .{ .rotate = 1 + rnd.uintLessThan(u64, 3) };
        if (!m.active) {
            if (roll < 80) return .{ .rotate = newest + 1 + rnd.uintLessThan(u64, 3) };
        }
        if (n > 9 and roll < 40) return .{ .drop_before = m.segs.items[n - 3].id };
        switch (roll) {
            0...39 => {
                const k = if (rnd.uintLessThan(u8, 5) == 0) 2 + rnd.uintLessThan(usize, 3) else 1;
                const ps = try a.alloc([]const u8, k);
                for (ps) |*p| p.* = try r.payload();
                return .{ .append = .{ .ts = r.nextTs(), .ps = ps } };
            },
            40...46 => return .{ .rotate = newest + 1 + rnd.uintLessThan(u64, 3) },
            47...51 => return .sync,
            52...55 => return .{ .drop_before = m.segs.items[rnd.uintLessThan(usize, n)].id + rnd.uintLessThan(u64, 2) },
            56...59 => return .{ .drop_before_lsn = m.segs.items[0].base + rnd.uintLessThan(u64, m.next_lsn + 3 - m.segs.items[0].base) },
            60...67 => {
                if (n < 2) return .{ .rotate = newest + 1 };
                const idx = rnd.uintLessThan(usize, n - 1);
                return .{ .compact = .{ .id = m.segs.items[idx].id, .mod = rnd.uintLessThan(u8, 3), .idx = idx } };
            },
            68...72 => {
                if (n < 2) return .{ .rotate = newest + 1 };
                const idx = rnd.uintLessThan(usize, n - 1);
                return .{ .compress = .{ .id = m.segs.items[idx].id, .idx = idx } };
            },
            73...79 => return .{ .truncate_after = rnd.uintLessThan(u64, m.next_lsn + 2) },
            80...85 => return .{ .truncate_before = m.segs.items[0].base + rnd.uintLessThan(u64, m.next_lsn + 3 - m.segs.items[0].base) },
            86...92 => return .reopen,
            else => return .read_only,
        }
    }

    fn arm(r: *Run) void {
        const rnd = r.rng.random();
        r.sim.crash_mode = switch (rnd.uintLessThan(u8, 4)) {
            0 => .lose_unsynced,
            1 => .keep_unsynced,
            2 => .torn_tail,
            else => .reorder_unsynced,
        };
        r.sim.reorder_seed = rnd.int(u64);
        r.sim.ops_until_crash = rnd.uintLessThan(usize, 14);
    }
};

fn candidates(a: Allocator, m: *const Model, p: *const Plan) !std.ArrayList(Model) {
    var out: std.ArrayList(Model) = .empty;
    try out.append(a, try m.clone());
    if (p.expect == null) try out.append(a, try p.after.clone());
    for (p.partial.items) |x| try out.append(a, try x.clone());
    // Deferred sync: of each, any whole-record suffix of the newest segment
    // that no sync covered may be gone too.
    const n = out.items.len;
    for (0..n) |i| {
        for (1..out.items[i].unsynced + 1) |j| {
            var t = try out.items[i].clone();
            const s = t.newestSeg();
            if (s.recs.items.len < j) break;
            s.recs.shrinkRetainingCapacity(s.recs.items.len - j);
            t.next_lsn -= j;
            t.unsynced -= j;
            try out.append(a, t);
        }
    }
    return out;
}

fn runOne(seed: u64, n_ops: usize, counts: *Counts) !void {
    var run: Run = .{
        .ar = std.heap.ArenaAllocator.init(gpa),
        .rng = std.Random.DefaultPrng.init(seed),
        .sim = SimStorage.init(gpa),
        .opts = .{ .create = true },
        .counts = counts,
    };
    defer run.ar.deinit();
    defer run.sim.deinit();
    const a = run.ar.allocator();
    const rnd = run.rng.random();
    run.opts.sync = switch (rnd.uintLessThan(u8, 3)) {
        0 => .always,
        1 => .manual,
        else => .{ .every_bytes = 150 },
    };
    run.opts.index_interval = switch (rnd.uintLessThan(u8, 3)) {
        0 => 0,
        1 => 64,
        else => 4096,
    };
    run.opts.preallocate = if (rnd.boolean()) 0 else 128;

    var m: Model = .{ .a = a, .deferred = run.opts.sync != .always };
    var log = try Log.open(gpa, run.sim.storage(), run.opts);
    var closed = false;
    defer if (!closed) log.close();

    for (0..n_ops) |step| {
        const op = try run.pick(&m);
        counts.ops += 1;
        switch (op) {
            .reopen => {
                log.close();
                closed = true;
                log = try Log.open(gpa, run.sim.storage(), run.opts);
                closed = false;
                m.unsynced = 0;
                counts.reopens += 1;
                if (log.stats().open_mark_used) counts.mark_used += 1;
                try checkLive(&log, &run.sim, &m, rnd, counts);
                continue;
            },
            .read_only => {
                counts.read_only_checks += 1;
                if (m.unsynced == 0) try checkReader(&run.sim, &m);
                continue;
            },
            else => {},
        }
        const p = try plan(&m, op);
        const crash_armed = rnd.uintLessThan(u8, 4) == 0;
        if (crash_armed) run.arm();
        const res = exec(&log, op);
        run.sim.ops_until_crash = null;
        const crashed = run.sim.crashed or (if (res) |_| false else |e| e == error.Crashed);
        if (!crashed) {
            if (p.expect) |want| {
                counts.expected_errors += 1;
                try testing.expectError(want, res);
            } else {
                res catch |e| {
                    std.debug.print("vopr seed={d} step={d}: {any} failed with {t}\n", .{ seed, step, op, e });
                    return e;
                };
                m = p.after;
            }
            switch (op) {
                .compact => counts.compactions += 1,
                .compress => counts.compressions += 1,
                .truncate_after => counts.truncs_after += 1,
                .truncate_before => counts.truncs_before += 1,
                .drop_before, .drop_before_lsn => counts.drops += 1,
                else => {},
            }
            checkLive(&log, &run.sim, &m, rnd, counts) catch |e| {
                std.debug.print("vopr FAILED seed={d} step={d} after {any}\n", .{ seed, step, op });
                dump("model", &m);
                return e;
            };
            continue;
        }

        // A crash inside the operation: reboot, recover (perhaps crashing the
        // recovery too), and hold what is left to the legal set.
        counts.crashes += 1;
        counts.by_mode[@backingInt(run.sim.crash_mode)] += 1;
        const mode = run.sim.crash_mode;
        const cands = try candidates(a, &m, &p);
        log.close();
        closed = true;
        run.sim.reboot();
        var tries: usize = 0;
        while (true) : (tries += 1) {
            if (tries < 3 and rnd.uintLessThan(u8, 3) == 0) {
                run.sim.crash_mode = mode;
                run.sim.ops_until_crash = rnd.uintLessThan(usize, 8);
            }
            if (Log.open(gpa, run.sim.storage(), run.opts)) |l| {
                log = l;
                break;
            } else |e| switch (e) {
                error.Crashed => {
                    counts.crash_in_recovery += 1;
                    run.sim.reboot();
                },
                else => {
                    std.debug.print("vopr seed={d} step={d}: recovery open failed with {t} after {any}\n", .{ seed, step, e, op });
                    return e;
                },
            }
        }
        // The open may have been "crashed" after its last side effect.
        run.sim.ops_until_crash = null;
        run.sim.crashed = false;
        closed = false;
        var got = try observe(a, &log, &run.sim);
        var found: ?usize = null;
        for (cands.items, 0..) |cd, i| if (cd.eql(&got)) {
            found = i;
            break;
        };
        const idx = found orelse {
            std.debug.print("vopr FAILED seed={d} step={d} mode={t}: recovered state is none of {d} legal ones after {any}\n", .{ seed, step, mode, cands.items.len, op });
            dump("got", &got);
            for (cands.items, 0..) |cd, i| {
                std.debug.print("candidate {d}:\n", .{i});
                dump("  ", &cd);
            }
            return error.RecoveredStateNotLegal;
        };
        if (idx == 0) counts.adopted_before += 1 else if (idx == 1 and p.expect == null) counts.adopted_after += 1 else if (idx < 2 + p.partial.items.len) counts.adopted_partial += 1 else counts.adopted_trimmed += 1;
        got.deferred = m.deferred;
        m = got;
        checkLive(&log, &run.sim, &m, rnd, counts) catch |e| {
            std.debug.print("vopr FAILED seed={d} step={d} after recovery from {any}\n", .{ seed, step, op });
            return e;
        };
    }
    log.close();
    closed = true;
}

fn dump(label: []const u8, m: *const Model) void {
    std.debug.print("{s} next_lsn={d} active={} unsynced={d}\n", .{ label, m.next_lsn, m.active, m.unsynced });
    for (m.segs.items) |s| {
        std.debug.print("{s}  seg {d} base={d} z={} lsns:", .{ label, s.id, s.base, s.compressed });
        for (s.recs.items) |r| std.debug.print(" {d}", .{r.lsn});
        std.debug.print("\n", .{});
    }
}

test "model check: random operations, crashes and reopens against an in-memory model" {
    var runs: u64 = 40;
    var first: u64 = 1;
    if (std.testing.environ.getPosix("SEGLOG_VOPR")) |spec| {
        var it = std.mem.splitScalar(u8, spec, ',');
        runs = try std.fmt.parseInt(u64, it.next().?, 10);
        if (it.next()) |f| first = try std.fmt.parseInt(u64, f, 10);
    }
    const n_ops: usize = if (std.testing.environ.getPosix("SEGLOG_VOPR_OPS")) |s| try std.fmt.parseInt(usize, s, 10) else 80;
    var counts: Counts = .{};
    for (first..first + runs) |seed| {
        runOne(seed, n_ops, &counts) catch |e| {
            std.debug.print("vopr: seed {d} failed with {t}; replay with SEGLOG_VOPR=1,{d}\n", .{ seed, e, seed });
            return e;
        };
    }
    // Silent by default: output on stderr makes the test step exit non-zero.
    if (std.testing.environ.getPosix("SEGLOG_VOPR") != null) std.debug.print("vopr: {d} runs, {any}\n", .{ runs, counts });
    // Teeth: every kind of thing the check is about really happened.
    if (runs >= 40) {
        try testing.expect(counts.crashes > 20);
        for (counts.by_mode) |n| try testing.expect(n > 0);
        try testing.expect(counts.crash_in_recovery > 0);
        try testing.expect(counts.adopted_before > 0 and counts.adopted_after > 0);
        try testing.expect(counts.adopted_partial > 0);
        try testing.expect(counts.adopted_trimmed > 0);
        try testing.expect(counts.reopens > 20 and counts.mark_used > 0);
        try testing.expect(counts.expected_errors > 0);
        try testing.expect(counts.compactions > 10 and counts.compressions > 5);
        try testing.expect(counts.truncs_after > 10 and counts.truncs_before > 10 and counts.drops > 10);
        try testing.expect(counts.seek_hits > 100 and counts.seektime_hits > 100 and counts.get_hits > 20);
        try testing.expect(counts.read_only_checks > 10 and counts.max_records > 15);
    }
}
