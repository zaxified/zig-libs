// SPDX-License-Identifier: MIT

//! The headline test: a deterministic, bounded fault-injection sweep
//! (mini-VOPR, after the TigerBeetle VOPR approach — deterministic
//! simulation instead of a giant test corpus).
//!
//! A scripted workload (open → puts/overwrites/deletes/compactions → close)
//! is driven through `SimStorage`. A counting run measures how many storage
//! side effects (injection points) the workload performs; the sweep then
//! replays the whole workload once per (injection point × crash mode),
//! crashing the simulated machine at exactly that side effect, "reboots",
//! re-opens the store and asserts the recovery invariants:
//!
//!   1. no acknowledged (fsync-returned) put or delete is lost — the
//!      recovered state must contain every completed step;
//!   2. no torn or corrupt record is served — the recovered state must be
//!      EXACTLY the model state either without or with the single in-flight
//!      step (an unacknowledged op may atomically survive or vanish, but
//!      nothing in between, and nothing else may change);
//!   3. a crash anywhere inside compaction leaves the logical state intact
//!      (compaction changes no logical state, so invariant 2 pins it);
//!   4. the keydir is consistent (count matches, every lookup agrees) and
//!      the recovered store accepts and persists new writes.
//!
//! Everything is in-process and deterministic: no real process kill, no
//! randomness, no clock. The full 1000×-randomized VOPR is a noted phase.

const std = @import("std");
const kv = @import("root.zig");
const Db = kv.Db;
const SimStorage = kv.SimStorage;
const CrashMode = kv.CrashMode;
const testing = std.testing;

const db_name = "sweep.kv";
const lock_name = db_name ++ ".lock";

// ── the scripted workload ────────────────────────────────────────────────────

const Step = union(enum) {
    put: struct { k: []const u8, v: []const u8 },
    del: []const u8,
    compact,
    /// `putExpiring` at `at` against `test_clock` (fixed at `test_now`).
    put_exp: struct { k: []const u8, v: []const u8, at: i64 },
    /// `Db.sync` — a durability barrier under `SyncPolicy.none`.
    sync,
    /// `Db.merge` of every sealed file but the oldest (markers must stay).
    merge_newer,
    /// `Db.merge` of every sealed file.
    merge_sealed,
    /// One atomic batch (`Db.batch`): every operation, or none.
    batch: []const BatchOp,
};

/// One operation of a `Step.batch`.
const BatchOp = union(enum) {
    put: struct { k: []const u8, v: []const u8 },
    del: []const u8,
    put_exp: struct { k: []const u8, v: []const u8, at: i64 },
};

/// The sweep's wall clock never moves: an expiry is either past or future
/// for the whole run, so the model knows which without a clock of its own.
const test_now: i64 = 1_000_000;
fn fixedNow(_: ?*anyopaque) i64 {
    return test_now;
}
const test_clock: kv.Clock = .{ .nowFn = fixedNow };
const test_options: kv.Options = .{ .clock = test_clock };

const big_value = strRepeat("B", 3000); // multi-chunk on the replay CRC path

const script = [_]Step{
    .{ .put = .{ .k = "alpha", .v = "1" } },
    .{ .put = .{ .k = "beta", .v = "two" } },
    .{ .put = .{ .k = "", .v = "empty-key" } }, // empty key
    .{ .put = .{ .k = "gamma", .v = "" } }, // empty value
    .{ .put = .{ .k = "alpha", .v = "1-overwritten" } },
    .{ .del = "beta" },
    .{ .put = .{ .k = "delta", .v = big_value } },
    .compact, // with dead weight to drop
    .{ .put = .{ .k = "epsilon", .v = "5" } },
    .{ .del = "alpha" },
    .{ .del = "missing" }, // absent → no-op, no I/O
    .{ .put = .{ .k = "beta", .v = "resurrected" } },
    .{ .put = .{ .k = "eta", .v = "7" } },
    .{ .put = .{ .k = "theta", .v = "8888" } },
    .{ .put = .{ .k = "theta", .v = "8" } }, // overwrite again
    .{ .del = "eta" }, // put then delete, both pre-compaction
    .compact, // second cycle, post-compaction writes above
    .{ .put = .{ .k = "zeta", .v = "z" } },
};

/// The expiry workload: a version-1 store with live data takes its first
/// expiring put (the upgrade-by-compaction), then mixes expiring, plain and
/// already-expired puts through an overwrite, a delete and a compaction that
/// must drop the expired key. A crash inside the upgrade must leave either
/// the old version-1 file or the complete version-2 one.
const expiry_script = [_]Step{
    .{ .put = .{ .k = "alpha", .v = "1" } },
    .{ .put = .{ .k = "beta", .v = "two" } },
    .{ .put = .{ .k = "alpha", .v = "1-overwritten" } },
    .{ .put_exp = .{ .k = "sess", .v = "live", .at = test_now + 60_000 } }, // upgrade happens here
    .{ .put_exp = .{ .k = "gone", .v = "stale", .at = test_now - 1 } }, // absent at once
    .{ .put_exp = .{ .k = "beta", .v = "expiring-beta", .at = test_now + 5 } },
    .{ .put = .{ .k = "sess2", .v = big_value } },
    .{ .put_exp = .{ .k = "alpha", .v = "dies", .at = test_now } }, // `at == now` is expired
    .compact, // drops "gone" and "alpha"
    .{ .put = .{ .k = "beta", .v = "plain-again" } }, // overwrite clears the expiry
    .{ .del = "sess" },
    .{ .put_exp = .{ .k = "late", .v = "l", .at = test_now + 1 } },
    .compact,
};

/// Apply `steps` to a pure in-memory model of the store's logical state.
/// Values are static script slices — no ownership.
const Model = struct {
    map: std.StringArrayHashMapUnmanaged([]const u8) = .empty,

    fn deinit(m: *Model, gpa: std.mem.Allocator) void {
        m.map.deinit(gpa);
    }

    fn apply(m: *Model, gpa: std.mem.Allocator, steps: []const Step) !void {
        for (steps) |s| switch (s) {
            .put => |p| try m.map.put(gpa, p.k, p.v),
            .del => |k| _ = m.map.swapRemove(k),
            .compact, .sync, .merge_newer, .merge_sealed => {},
            .put_exp => |p| if (p.at > test_now)
                try m.map.put(gpa, p.k, p.v)
            else {
                _ = m.map.swapRemove(p.k);
            },
            .batch => |ops| for (ops) |o| switch (o) {
                .put => |p| try m.map.put(gpa, p.k, p.v),
                .del => |k| _ = m.map.swapRemove(k),
                .put_exp => |p| if (p.at > test_now)
                    try m.map.put(gpa, p.k, p.v)
                else {
                    _ = m.map.swapRemove(p.k);
                },
            },
        };
    }
};

// ── driver ───────────────────────────────────────────────────────────────────

const RunOutcome = struct {
    /// Steps fully acknowledged before the crash (== script.len when the
    /// whole run survived).
    completed: usize,
    /// Whether the crash fired during `Db.open` / a step (vs. not at all).
    crashed: bool,
};

/// Run the whole workload against `sim`. Returns how far it got before the
/// scheduled crash (if any) fired.
fn runScript(sim: *SimStorage) RunOutcome {
    return runSteps(sim, &script);
}

fn runSteps(sim: *SimStorage, steps: []const Step) RunOutcome {
    return runStepsWith(sim, steps, test_options);
}

fn runStepsWith(sim: *SimStorage, steps: []const Step, options: kv.Options) RunOutcome {
    const st = sim.storage();
    var db = Db.open(testing.allocator, st, db_name, options) catch |e| switch (e) {
        error.Crashed => return .{ .completed = 0, .crashed = true },
        else => std.debug.panic("workload open failed with {t}, not a crash", .{e}),
    };
    defer db.close();
    for (steps, 0..) |step, i| {
        const result: anyerror!void = switch (step) {
            .put => |p| db.put(p.k, p.v),
            .del => |k| db.delete(k),
            .compact => db.compact(),
            .put_exp => |p| db.putExpiring(p.k, p.v, p.at),
            .sync => db.sync(),
            .merge_newer => mergeSealed(&db, 1),
            .merge_sealed => mergeSealed(&db, 0),
            .batch => |ops| commitOps(&db, ops),
        };
        result catch |e| switch (e) {
            error.Crashed => return .{ .completed = i, .crashed = true },
            else => std.debug.panic("workload step {d} failed with {t}, not a crash", .{ i, e }),
        };
    }
    return .{ .completed = steps.len, .crashed = false };
}

/// Commit `ops` as one batch.
fn commitOps(db: *Db, ops: []const BatchOp) anyerror!void {
    var b = db.batch();
    defer b.deinit();
    for (ops) |o| switch (o) {
        .put => |p| try b.put(p.k, p.v),
        .del => |k| try b.delete(k),
        .put_exp => |p| try b.putExpiring(p.k, p.v, p.at),
    };
    return b.commit();
}

/// Merge the sealed files of `db` after skipping the `skip` oldest.
fn mergeSealed(db: *Db, skip: usize) anyerror!void {
    const stats = try db.fileStats(testing.allocator);
    defer testing.allocator.free(stats);
    var ids: [64]u32 = undefined;
    var n: usize = 0;
    for (stats, 0..) |st, i| {
        if (st.active or i < skip) continue;
        ids[n] = st.id;
        n += 1;
    }
    return db.merge(ids[0..n]);
}

/// Does the recovered store's state equal `model` exactly?
fn matchesModel(db: *Db, model: *const Model) !bool {
    if (db.count() != model.map.count()) return false;
    var it = model.map.iterator();
    while (it.next()) |e| {
        const got = try db.get(testing.allocator, e.key_ptr.*) orelse return false;
        defer testing.allocator.free(got);
        if (!std.mem.eql(u8, got, e.value_ptr.*)) return false;
    }
    return true;
}

/// Reboot after the crash, reopen, and assert the recovery invariants.
fn verifyRecovery(sim: *SimStorage, outcome: RunOutcome) !void {
    return verifySteps(sim, &script, outcome);
}

fn verifySteps(sim: *SimStorage, steps: []const Step, outcome: RunOutcome) !void {
    return verifyStepsWith(sim, steps, outcome, test_options);
}

fn verifyStepsWith(sim: *SimStorage, steps: []const Step, outcome: RunOutcome, options: kv.Options) !void {
    sim.reboot();
    var db = try Db.open(testing.allocator, sim.storage(), db_name, options);
    defer db.close();

    // The recovered state must be the acknowledged model, or (only if a step
    // was in flight) the model with that one step atomically applied.
    var before: Model = .{};
    defer before.deinit(testing.allocator);
    try before.apply(testing.allocator, steps[0..outcome.completed]);
    var ok = try matchesModel(&db, &before);
    const in_flight_batch = outcome.crashed and outcome.completed < steps.len and steps[outcome.completed] == .batch;
    if (ok and in_flight_batch) batch_seen.dropped += 1;
    if (!ok and outcome.crashed and outcome.completed < steps.len) {
        var after: Model = .{};
        defer after.deinit(testing.allocator);
        try after.apply(testing.allocator, steps[0 .. outcome.completed + 1]);
        ok = try matchesModel(&db, &after);
        if (ok and in_flight_batch) batch_seen.survived += 1;
    }
    try testing.expect(ok);

    // The recovered store must be fully usable and durable again.
    try db.put("post-crash-probe", "alive");
    const got = (try db.get(testing.allocator, "post-crash-probe")).?;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("alive", got);
}

/// Teeth for the batch sweeps: how crashes inside a `Step.batch` ended —
/// the recovered state is the whole batch or none of it (`matchesModel` is
/// exact, so a half batch fails the sweep); a sweep where only one of the
/// two ever happened would prove nothing about atomicity.
var batch_seen: struct { survived: usize = 0, dropped: usize = 0 } = .{};

// ── the sweep ────────────────────────────────────────────────────────────────

test "fault-injection sweep: crash at EVERY storage side effect, all modes" {
    // Counting run: how many injection points does the workload hit?
    var total: usize = 0;
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const out = runScript(&sim);
        try testing.expect(!out.crashed);
        try testing.expectEqual(script.len, out.completed);
        total = sim.ops_seen;
        // Teeth: the swept workload must actually exercise the cross-process
        // lock path (`Db.open` takes it by default). If this sidecar is
        // missing, the store opened unlocked and every crash point below
        // stopped covering the lock acquisition.
        try testing.expect(sim.fileContent(lock_name) != null);
        // The run must also be verifiable as-is (no crash at all).
        try verifyRecovery(&sim, out);
    }
    // The workload must be substantial enough to mean something.
    try testing.expect(total >= 50);

    // Determinism: an identical run hits the identical number of points.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        _ = runScript(&sim);
        try testing.expectEqual(total, sim.ops_seen);
    }

    // The sweep: crash at every point, under every crash model.
    for ([_]CrashMode{ .lose_unsynced, .keep_unsynced, .torn_tail }) |mode| {
        var point: usize = 0;
        while (point < total) : (point += 1) {
            var sim = SimStorage.init(testing.allocator);
            defer sim.deinit();
            sim.crash_mode = mode;
            sim.ops_until_crash = point;
            const out = runScript(&sim);
            try testing.expect(out.crashed);
            verifyRecovery(&sim, out) catch |e| {
                std.debug.print(
                    "fault sweep FAILED: mode={t} crash_point={d}/{d} completed_steps={d}\n",
                    .{ mode, point, total, out.completed },
                );
                return e;
            };
        }
    }
}

test "fault-injection sweep: expiring puts, the v1→v2 upgrade and expiry-dropping compaction" {
    var total: usize = 0;
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const out = runSteps(&sim, &expiry_script);
        try testing.expect(!out.crashed);
        total = sim.ops_seen;
        try verifySteps(&sim, &expiry_script, out);
        // Teeth: the run ended on a version-2 file with the expired keys
        // gone from it, not merely hidden.
        const file = sim.fileContent(db_name).?;
        try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, file[4..8], .little));
        try testing.expect(std.mem.find(u8, file, "stale") == null);
        try testing.expect(std.mem.find(u8, file, "dies") == null);
    }
    try testing.expect(total >= 40);

    var holes: usize = 0;
    for ([_]CrashMode{ .lose_unsynced, .keep_unsynced, .torn_tail, .reorder_unsynced }) |mode| {
        for ([_]u64{ 1, 2, 3 }) |seed| {
            if (mode != .reorder_unsynced and seed != 1) continue;
            var point: usize = 0;
            while (point < total) : (point += 1) {
                var sim = SimStorage.init(testing.allocator);
                defer sim.deinit();
                sim.crash_mode = mode;
                sim.reorder_seed = seed;
                sim.ops_until_crash = point;
                const out = runSteps(&sim, &expiry_script);
                try testing.expect(out.crashed);
                holes += sim.holes_punched;
                verifySteps(&sim, &expiry_script, out) catch |e| {
                    std.debug.print(
                        "expiry sweep FAILED: mode={t} seed={d} crash_point={d}/{d} completed_steps={d}\n",
                        .{ mode, seed, point, total, out.completed },
                    );
                    return e;
                };
            }
        }
    }
    try testing.expect(holes > 0);
}

/// The `SyncPolicy.none` workload: un-synced runs of writes ended by the
/// three durability barriers — `sync`, `compact`, and nothing (the tail).
const nosync_script = [_]Step{
    .{ .put = .{ .k = "alpha", .v = "1" } },
    .{ .put = .{ .k = "beta", .v = "two" } },
    .{ .put = .{ .k = "", .v = "empty-key" } },
    .sync,
    .{ .put = .{ .k = "alpha", .v = "1-overwritten" } },
    .{ .del = "beta" },
    .{ .put = .{ .k = "delta", .v = big_value } },
    .{ .put = .{ .k = "gamma", .v = "" } },
    .compact,
    .{ .put = .{ .k = "epsilon", .v = "5" } },
    .{ .del = "alpha" },
    .{ .put = .{ .k = "beta", .v = "resurrected" } },
    .sync,
    .sync, // nothing un-synced: no I/O
    .{ .put = .{ .k = "eta", .v = "7" } },
    .{ .put = .{ .k = "theta", .v = "8888" } },
    .{ .del = "eta" },
    .{ .put = .{ .k = "theta", .v = "8" } },
};

/// Recovery under `SyncPolicy.none`: the state after SOME prefix of the
/// steps, no shorter than the last completed barrier (`sync`/`compact`) and
/// no longer than the completed steps plus the one in flight. Returns the
/// prefix length that matched.
fn verifyPrefix(sim: *SimStorage, steps: []const Step, outcome: RunOutcome, options: kv.Options) !usize {
    sim.reboot();
    var db = try Db.open(testing.allocator, sim.storage(), db_name, options);
    defer db.close();

    var barrier: usize = 0;
    for (steps[0..outcome.completed], 0..) |s, i| switch (s) {
        .sync, .compact => barrier = i + 1,
        else => {},
    };
    const longest = if (outcome.crashed and outcome.completed < steps.len) outcome.completed + 1 else outcome.completed;
    var n = longest + 1;
    while (n > barrier) {
        n -= 1;
        var m: Model = .{};
        defer m.deinit(testing.allocator);
        try m.apply(testing.allocator, steps[0..n]);
        if (try matchesModel(&db, &m)) break;
    } else return error.TestUnexpectedResult;

    try db.put("post-crash-probe", "alive");
    try db.sync();
    return n;
}

test "fault-injection sweep: SyncPolicy.none recovers a prefix no older than the last barrier" {
    try sweepNoSync(.{ .clock = test_clock, .sync = .none });
}

test "fault-injection sweep: SyncPolicy.none over rotations — a sealed file is never behind a later one" {
    try sweepNoSync(.{ .clock = test_clock, .sync = .none, .max_file_size = 64 });
}

fn sweepNoSync(options: kv.Options) !void {
    return sweepNoSyncSteps(&nosync_script, options);
}

fn sweepNoSyncSteps(steps: []const Step, options: kv.Options) !void {
    var total: usize = 0;
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const out = runStepsWith(&sim, steps, options);
        try testing.expect(!out.crashed);
        total = sim.ops_seen;
        try testing.expectEqual(steps.len, try verifyPrefix(&sim, steps, out, options));
    }
    try testing.expect(total >= 30);

    // Teeth: acknowledged-but-unsynced writes must be lost at some crash
    // point (else the policy still syncs every write), and kept at others.
    var lost_acked: usize = 0;
    var kept_unsynced: usize = 0;
    var holes: usize = 0;
    for ([_]CrashMode{ .lose_unsynced, .keep_unsynced, .torn_tail, .reorder_unsynced }) |mode| {
        for ([_]u64{ 1, 2, 3 }) |seed| {
            if (mode != .reorder_unsynced and seed != 1) continue;
            var point: usize = 0;
            while (point < total) : (point += 1) {
                var sim = SimStorage.init(testing.allocator);
                defer sim.deinit();
                sim.crash_mode = mode;
                sim.reorder_seed = seed;
                sim.ops_until_crash = point;
                const out = runStepsWith(&sim, steps, options);
                // The last point is `close`'s best-effort sync: it crashes
                // after every step has returned.
                try testing.expect(out.crashed or sim.crashed);
                holes += sim.holes_punched;
                const got = verifyPrefix(&sim, steps, out, options) catch |e| {
                    std.debug.print(
                        "no-sync sweep FAILED: mode={t} seed={d} crash_point={d}/{d} completed_steps={d}\n",
                        .{ mode, seed, point, total, out.completed },
                    );
                    return e;
                };
                if (got < out.completed) lost_acked += 1;
                if (mode == .keep_unsynced and got >= out.completed) kept_unsynced += 1;
            }
        }
    }
    try testing.expect(lost_acked > 0);
    try testing.expect(kept_unsynced > 0);
    try testing.expect(holes > 0);
}

/// Small enough that the main script rotates many times: the first rotation
/// migrates the single-file store, later ones extend the manifest, and each
/// `compact` is a multi-file merge.
const multi_options: kv.Options = .{ .clock = test_clock, .max_file_size = 64 };

/// Crash `steps` under `options` at every injection point in every crash
/// mode (reorder over three seeds) and verify recovery exactly as the
/// single-file sweeps do. Returns the holes punched (teeth for reorder).
fn sweepAll(steps: []const Step, options: kv.Options, label: []const u8) !usize {
    var total: usize = 0;
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const out = runStepsWith(&sim, steps, options);
        try testing.expect(!out.crashed);
        total = sim.ops_seen;
        try verifyStepsWith(&sim, steps, out, options);
    }
    var holes: usize = 0;
    for ([_]CrashMode{ .lose_unsynced, .keep_unsynced, .torn_tail, .reorder_unsynced }) |mode| {
        for ([_]u64{ 1, 2, 3 }) |seed| {
            if (mode != .reorder_unsynced and seed != 1) continue;
            var point: usize = 0;
            while (point < total) : (point += 1) {
                var sim = SimStorage.init(testing.allocator);
                defer sim.deinit();
                sim.crash_mode = mode;
                sim.reorder_seed = seed;
                sim.ops_until_crash = point;
                const out = runStepsWith(&sim, steps, options);
                // A crash in a merge's deletion of retired files comes after
                // the merge committed: the step returns success (the files
                // are listed obsolete and go at the next open).
                try testing.expect(out.crashed or sim.crashed);
                holes += sim.holes_punched;
                verifyStepsWith(&sim, steps, out, options) catch |e| {
                    std.debug.print(
                        "{s} sweep FAILED: mode={t} seed={d} crash_point={d}/{d} completed_steps={d}\n",
                        .{ label, mode, seed, point, total, out.completed },
                    );
                    return e;
                };
            }
        }
    }
    return holes;
}

test "fault-injection sweep: multi-file — migration, rotations and merges" {
    // Teeth: the uncrashed run really became a multi-file store.
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        _ = runStepsWith(&sim, &script, multi_options);
        const m = sim.fileContent(db_name).?;
        try testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, m[4..8], .little));
        // The migrated legacy file was retired by the first merge.
        try testing.expect(sim.fileContent(db_name ++ ".0.data") == null);
    }
    try testing.expect(try sweepAll(&script, multi_options, "multi-file") > 0);
}

/// Partial merges between writes: markers kept for older unmerged files,
/// expired records turned into markers, outputs between sealed files.
const merge_script = [_]Step{
    .{ .put = .{ .k = "alpha", .v = "1" } },
    .{ .put = .{ .k = "beta", .v = "two" } },
    .{ .put = .{ .k = "gamma", .v = "three-three" } },
    .{ .put = .{ .k = "alpha", .v = "1-overwritten" } },
    .{ .del = "beta" },
    .{ .put_exp = .{ .k = "gamma", .v = "dies", .at = test_now - 1 } },
    .{ .put = .{ .k = "delta", .v = "4" } },
    .{ .put = .{ .k = "epsilon", .v = "5" } },
    .merge_newer,
    .{ .put = .{ .k = "beta", .v = "back" } },
    .{ .put = .{ .k = "zeta", .v = "6" } },
    .{ .del = "delta" },
    .{ .put = .{ .k = "eta", .v = "7" } },
    .merge_sealed,
    .{ .put = .{ .k = "theta", .v = "8" } },
    .merge_newer,
};

test "fault-injection sweep: partial merges" {
    _ = try sweepAll(&merge_script, multi_options, "merge");
}

test "fault-injection sweep: multi-file expiry workload" {
    _ = try sweepAll(&expiry_script, multi_options, "multi-file expiry");
}

test "fault-injection sweep: non-contiguous (reordered) unsynced persistence" {
    // The scripted workload runs two `compact()`s, each a write-loop-then-
    // single-`sync` window over several live records — exactly the fsync-free
    // multi-write window where out-of-order durability bites. Crash at every
    // side effect under `.reorder_unsynced` for several seeds (each a
    // different keep/drop subset of the un-synced ranges) and assert recovery
    // is still correct: a persisted-but-orphaned record beyond a hole is
    // never served, and no committed record before it is lost.
    var total: usize = 0;
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        _ = runScript(&sim);
        total = sim.ops_seen;
    }

    var holes: usize = 0;
    for ([_]u64{ 1, 2, 3, 5, 8, 13, 21, 34 }) |seed| {
        var point: usize = 0;
        while (point < total) : (point += 1) {
            var sim = SimStorage.init(testing.allocator);
            defer sim.deinit();
            sim.crash_mode = .reorder_unsynced;
            sim.reorder_seed = seed;
            sim.ops_until_crash = point;
            const out = runScript(&sim);
            try testing.expect(out.crashed);
            const punched = sim.holes_punched;
            verifyRecovery(&sim, out) catch |e| {
                std.debug.print(
                    "reorder sweep FAILED: seed={d} crash_point={d}/{d} completed_steps={d}\n",
                    .{ seed, point, total, out.completed },
                );
                return e;
            };
            holes += punched;
        }
    }
    // Teeth: the reorder collapse must have punched genuine non-contiguous
    // holes in the compact windows (else this mode tested nothing new).
    try testing.expect(holes > 0);
}

/// Atomic batches: a plain store takes its first batch (a new version-4 file,
/// the migration to a manifest), then batches with overwrites, deletes of keys
/// put in the same batch, expiring ops and a large value, between plain
/// writes and compactions. A crash anywhere, mid-envelope included, must
/// leave each batch whole or absent.
const batch_script = [_]Step{
    .{ .put = .{ .k = "alpha", .v = "1" } },
    .{ .put = .{ .k = "beta", .v = "two" } },
    .{ .batch = &.{
        .{ .put = .{ .k = "gamma", .v = "3" } },
        .{ .del = "beta" },
        .{ .put = .{ .k = "alpha", .v = "1-batched" } },
        .{ .put_exp = .{ .k = "sess", .v = "live", .at = test_now + 60_000 } },
    } },
    .{ .put = .{ .k = "delta", .v = "4" } },
    .{
        .batch = &.{
            .{ .put = .{ .k = "gamma", .v = "3b" } },
            .{ .put = .{ .k = "eps", .v = big_value } },
            .{ .del = "gamma" }, // put, then delete, in one batch
            .{ .del = "absent" }, // a tombstone for nothing
            .{ .put_exp = .{ .k = "gone", .v = "stale", .at = test_now - 1 } },
        },
    },
    .{ .batch = &.{.{ .put = .{ .k = "beta", .v = "back" } }} },
    .compact,
    .{ .batch = &.{
        .{ .del = "alpha" },
        .{ .put = .{ .k = "zeta", .v = "z" } },
        .{ .put = .{ .k = "", .v = "empty-key" } },
    } },
    .{ .put = .{ .k = "eta", .v = "7" } },
};

fn expectBatchTeeth() !void {
    try testing.expect(batch_seen.survived > 0);
    try testing.expect(batch_seen.dropped > 0);
}

test "fault-injection sweep: atomic batches — first batch, torn envelopes, every point and mode" {
    batch_seen = .{};
    {
        // Teeth: the uncrashed run really holds version-4 data and a manifest.
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        const out = runStepsWith(&sim, &batch_script, test_options);
        try testing.expect(!out.crashed);
        const m = sim.fileContent(db_name).?;
        try testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, m[4..8], .little));
        // The compaction rewrote the store; its last output is version 2 and
        // the batch after it started a version-4 file again.
        var found4 = false;
        for ([_][]const u8{ db_name ++ ".1.data", db_name ++ ".2.data", db_name ++ ".3.data", db_name ++ ".4.data" }) |n| {
            if (sim.fileContent(n)) |f| {
                if (std.mem.readInt(u32, f[4..8], .little) == 4) found4 = true;
            }
        }
        try testing.expect(found4);
    }
    try testing.expect(try sweepAll(&batch_script, test_options, "batch") > 0);
    try expectBatchTeeth();
}

test "fault-injection sweep: atomic batches over rotations and merges" {
    batch_seen = .{};
    try testing.expect(try sweepAll(&batch_script, multi_options, "batch multi-file") > 0);
    try expectBatchTeeth();
}

const batch_merge_script = [_]Step{
    .{ .batch = &.{
        .{ .put = .{ .k = "a", .v = "1" } },
        .{ .put = .{ .k = "b", .v = "2" } },
    } },
    .{ .batch = &.{
        .{ .put = .{ .k = "a", .v = "1b" } },
        .{ .del = "b" },
        .{ .put = .{ .k = "c", .v = "3" } },
    } },
    .{ .put = .{ .k = "d", .v = "4" } },
    .merge_newer,
    .{ .batch = &.{
        .{ .put = .{ .k = "b", .v = "2b" } },
        .{ .put_exp = .{ .k = "c", .v = "dies", .at = test_now - 1 } },
    } },
    .merge_sealed,
    .{ .batch = &.{.{ .put = .{ .k = "e", .v = "5" } }} },
};

test "fault-injection sweep: merges of files that hold batches" {
    batch_seen = .{};
    _ = try sweepAll(&batch_merge_script, multi_options, "batch merge");
    try expectBatchTeeth();
}

test "fault-injection sweep: SyncPolicy.none — a batch is one step of the prefix" {
    batch_seen = .{};
    const steps = [_]Step{
        .{ .put = .{ .k = "alpha", .v = "1" } },
        .{ .batch = &.{ .{ .put = .{ .k = "beta", .v = "two" } }, .{ .put = .{ .k = "gamma", .v = big_value } } } },
        .sync,
        .{ .batch = &.{ .{ .del = "beta" }, .{ .put = .{ .k = "alpha", .v = "1b" } }, .{ .put = .{ .k = "eps", .v = "5" } } } },
        .{ .put = .{ .k = "zeta", .v = "z" } },
        .{ .batch = &.{ .{ .put = .{ .k = "beta", .v = "back" } }, .{ .del = "gamma" } } },
        .compact,
        .{ .batch = &.{ .{ .put = .{ .k = "theta", .v = "8" } }, .{ .put = .{ .k = "iota", .v = "9" } } } },
    };
    try sweepNoSyncSteps(&steps, .{ .clock = test_clock, .sync = .none });
    try sweepNoSyncSteps(&steps, .{ .clock = test_clock, .sync = .none, .max_file_size = 64 });
}

test "fault sweep: a half-applied batch is not a legal recovery (the checker has teeth)" {
    // The invariant above is "exactly the model before or after the batch":
    // build every proper prefix of a batch's operations and show that the
    // exact comparison refuses each as the state after the batch.
    const ops = [_]BatchOp{
        .{ .put = .{ .k = "g", .v = "3" } },
        .{ .del = "b" },
        .{ .put = .{ .k = "a", .v = "9" } },
    };
    const base = [_]Step{ .{ .put = .{ .k = "a", .v = "1" } }, .{ .put = .{ .k = "b", .v = "2" } } };
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var db = try Db.open(testing.allocator, sim.storage(), db_name, test_options);
    defer db.close();
    try db.put("a", "1");
    try db.put("b", "2");
    try commitOps(&db, &ops);
    for (0..ops.len + 1) |k| {
        var m: Model = .{};
        defer m.deinit(testing.allocator);
        try m.apply(testing.allocator, &base);
        try m.apply(testing.allocator, &.{.{ .batch = ops[0..k] }});
        try testing.expectEqual(k == ops.len, try matchesModel(&db, &m));
    }
}

test "fault sweep: a contended lock blocks recovery without touching the crashed store" {
    // The dangerous moment for a store is the one right after a crash: the
    // log has a torn tail, and `open` wants to replay and TRUNCATE it. If a
    // second process is already recovering the same file, both truncating is
    // how a crash-consistent store becomes an inconsistent one.
    //
    // So: crash at every point, then (with another process modeled as holding
    // the lock) assert that recovery is refused and the crashed file is left
    // byte-for-byte alone — and that once the other process is gone, the very
    // same recovery still satisfies the sweep's full invariant set.
    var total: usize = 0;
    {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        _ = runScript(&sim);
        total = sim.ops_seen;
    }

    var contended: usize = 0;
    var point: usize = 0;
    while (point < total) : (point += 1) {
        var sim = SimStorage.init(testing.allocator);
        defer sim.deinit();
        sim.ops_until_crash = point;
        const out = runScript(&sim);
        try testing.expect(out.crashed);
        sim.reboot();

        // Another process holds the store. (The crash released OUR lock but
        // has no power over theirs — that asymmetry is the model's job.)
        try sim.holdForeignLock(lock_name);
        const before = try testing.allocator.dupe(u8, sim.fileContent(db_name) orelse "");
        defer testing.allocator.free(before);

        try testing.expectError(
            error.Locked,
            Db.open(testing.allocator, sim.storage(), db_name, .{}),
        );
        // A refused open must be a *total* no-op: no replay, no truncation of
        // the torn tail, no stale-temp deletion.
        try testing.expectEqualSlices(u8, before, sim.fileContent(db_name) orelse "");
        contended += 1;

        sim.releaseForeignLock(lock_name);
        verifyRecovery(&sim, out) catch |e| {
            std.debug.print(
                "contended-lock sweep FAILED: crash_point={d}/{d} completed_steps={d}\n",
                .{ point, total, out.completed },
            );
            return e;
        };
    }
    // Teeth: the contention actually happened at every crash point (a sweep
    // where `open` never hit `error.Locked` proves nothing about locking).
    try testing.expectEqual(total, contended);
}

test "fault sweep is deterministic across repeats" {
    // Same crash point, same mode, twice → byte-identical surviving file.
    for ([_]usize{ 3, 17, 29 }) |point| {
        var contents: [2][]u8 = undefined;
        for (&contents) |*c| {
            var sim = SimStorage.init(testing.allocator);
            defer sim.deinit();
            sim.crash_mode = .torn_tail;
            sim.ops_until_crash = point;
            _ = runScript(&sim);
            sim.reboot();
            const file = sim.fileContent(db_name) orelse "";
            c.* = try testing.allocator.dupe(u8, file);
        }
        defer for (contents) |c| testing.allocator.free(c);
        try testing.expectEqualSlices(u8, contents[0], contents[1]);
    }
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── the same sweeps with `Options.preallocate` (O12, 2026-12-11) ─────────────
//
// A reservation small enough that most appends extend it, under rotations: the
// zeros past the data must never reach a sealed file (`open` refuses a bad
// record there), a crash must lose nothing acknowledged through a data-only sync
// (the simulator's `allocate` is volatile until a sync, like a growing write),
// and the reopened store must cut the zeros and append after its data.

const prealloc_multi: kv.Options = .{ .clock = test_clock, .max_file_size = 64, .preallocate = 40 };

test "fault-injection sweep, preallocated: SyncPolicy.none over rotations" {
    try sweepNoSync(.{ .clock = test_clock, .sync = .none, .preallocate = 40 });
    try sweepNoSync(.{ .clock = test_clock, .sync = .none, .max_file_size = 64, .preallocate = 40 });
}

test "fault-injection sweep, preallocated: partial merges and expiry" {
    _ = try sweepAll(&merge_script, prealloc_multi, "prealloc merge");
    _ = try sweepAll(&expiry_script, prealloc_multi, "prealloc multi-file expiry");
}

test "fault-injection sweep, preallocated: atomic batches over rotations and merges" {
    batch_seen = .{};
    try testing.expect(try sweepAll(&batch_script, .{ .clock = test_clock, .preallocate = 40 }, "prealloc batch") > 0);
    try testing.expect(try sweepAll(&batch_script, prealloc_multi, "prealloc batch multi-file") > 0);
    _ = try sweepAll(&batch_merge_script, prealloc_multi, "prealloc batch merge");
    try expectBatchTeeth();
}

test "preallocate: the reservation is cut before sealing and on close" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    const st = sim.storage();
    {
        var db = try Db.open(testing.allocator, st, db_name, .{ .clock = test_clock, .max_file_size = 200, .preallocate = 4096 });
        defer db.close();
        try db.put("k1", "v1");
        // Reserved: the file is longer than its data while the store is open.
        try testing.expect(sim.fileContent(db_name).?.len > 4096);
        for (0..20) |i| {
            var key: [8]u8 = undefined;
            try db.put(try std.fmt.bufPrint(&key, "key{d}", .{i}), "some value bytes");
        }
    }
    // Every data file at rest ends at its last record: no zeros, sealed or not.
    var names: usize = 0;
    for ([_][]const u8{ db_name ++ ".0.data", db_name ++ ".1.data", db_name ++ ".2.data", db_name ++ ".3.data" }) |n| {
        const f = sim.fileContent(n) orelse continue;
        names += 1;
        try testing.expect(f.len < 4096);
        try testing.expect(!std.mem.endsWith(u8, f, &@as([13]u8, @splat(0))));
    }
    try testing.expect(names >= 2); // it rotated
    var db = try Db.open(testing.allocator, st, db_name, .{ .clock = test_clock });
    defer db.close();
    const v = (try db.get(testing.allocator, "k1")).?;
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("v1", v);
}

// ── what `Options.preallocate` asks of the backend (O12 mutation audit) ──────
//
// The sweeps above check that nothing is lost; these check the calls the store
// makes, which the simulator cannot show (it maps `syncData` to `sync` and
// treats a redundant `allocate`/`truncate` as a no-op): a `Storage` decorator
// over `SimStorage` that counts and logs them.

const Spy = struct {
    inner: kv.Storage,
    /// What the next `allocate` does.
    allocate_mode: enum { pass, refuse, fail } = .pass,
    allocs: u32 = 0,
    alloc_len: [8]u64 = @splat(0),
    syncs: u32 = 0,
    sync_datas: u32 = 0,
    /// The last write: where it ended is where the data of that file ends.
    w_off: u64 = 0,
    w_len: u64 = 0,
    ops: [64]Op = undefined,
    n_ops: usize = 0,

    const Op = enum { sync, sync_data, truncate, allocate };
    const S = kv.Storage;

    fn storage(self: *Spy) S {
        return .{ .ctx = self, .vtable = &vtable };
    }
    fn cast(ctx: *anyopaque) *Spy {
        return @ptrCast(@alignCast(ctx));
    }
    fn log(self: *Spy, op: Op) void {
        if (self.n_ops < self.ops.len) {
            self.ops[self.n_ops] = op;
            self.n_ops += 1;
        }
    }
    fn tail(self: *const Spy, n: usize) []const Op {
        return self.ops[self.n_ops - n .. self.n_ops];
    }

    const vtable: S.VTable = .{
        .open = vOpen,
        .size = vSize,
        .pread = vPread,
        .writeAll = vWriteAll,
        .sync = vSync,
        .truncate = vTruncate,
        .close = vClose,
        .rename = vRename,
        .delete = vDelete,
        .syncDir = vSyncDir,
        .tryLockExclusive = vLockEx,
        .allocate = vAllocate,
        .syncData = vSyncData,
        .tryLockShared = vLockSh,
    };

    fn vOpen(ctx: *anyopaque, path: []const u8, mode: S.OpenMode) S.Error!S.Handle {
        return cast(ctx).inner.open(path, mode);
    }
    fn vSize(ctx: *anyopaque, h: S.Handle) S.Error!u64 {
        return cast(ctx).inner.size(h);
    }
    fn vPread(ctx: *anyopaque, h: S.Handle, buf: []u8, off: u64) S.Error!usize {
        return cast(ctx).inner.pread(h, buf, off);
    }
    fn vWriteAll(ctx: *anyopaque, h: S.Handle, bytes: []const u8, off: u64) S.Error!void {
        const self = cast(ctx);
        self.w_off = off;
        self.w_len = bytes.len;
        return self.inner.writeAll(h, bytes, off);
    }
    fn vSync(ctx: *anyopaque, h: S.Handle) S.Error!void {
        const self = cast(ctx);
        self.syncs += 1;
        self.log(.sync);
        return self.inner.sync(h);
    }
    fn vSyncData(ctx: *anyopaque, h: S.Handle) S.Error!void {
        const self = cast(ctx);
        self.sync_datas += 1;
        self.log(.sync_data);
        return self.inner.syncData(h);
    }
    fn vTruncate(ctx: *anyopaque, h: S.Handle, len: u64) S.Error!void {
        const self = cast(ctx);
        self.log(.truncate);
        return self.inner.truncate(h, len);
    }
    fn vClose(ctx: *anyopaque, h: S.Handle) void {
        cast(ctx).inner.close(h);
    }
    fn vRename(ctx: *anyopaque, a: []const u8, b: []const u8) S.Error!void {
        return cast(ctx).inner.rename(a, b);
    }
    fn vDelete(ctx: *anyopaque, p: []const u8) S.Error!void {
        return cast(ctx).inner.delete(p);
    }
    fn vSyncDir(ctx: *anyopaque) S.Error!void {
        return cast(ctx).inner.syncDir();
    }
    fn vLockEx(ctx: *anyopaque, h: S.Handle) S.Error!bool {
        return cast(ctx).inner.tryLockExclusive(h);
    }
    fn vLockSh(ctx: *anyopaque, h: S.Handle) S.Error!bool {
        return cast(ctx).inner.tryLockShared(h);
    }
    fn vAllocate(ctx: *anyopaque, h: S.Handle, len: u64) S.Error!bool {
        const self = cast(ctx);
        if (self.allocs < self.alloc_len.len) self.alloc_len[self.allocs] = len;
        self.allocs += 1;
        self.log(.allocate);
        switch (self.allocate_mode) {
            .pass => return self.inner.allocate(h, len),
            .refuse => return false,
            .fail => return error.NoSpaceLeft,
        }
    }
};

fn spyPut(db: *Db, value_len: usize) !void {
    var v: [200]u8 = @splat('v');
    try db.put("k", v[0..value_len]);
}

test "preallocate: default options never reserve and never data-sync" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: Spy = .{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, spy.storage(), db_name, .{ .clock = test_clock });
    defer db.close();
    const s0 = spy.syncs;
    for (0..3) |_| try spyPut(&db, 10);
    try testing.expectEqual(@as(u32, 0), spy.allocs);
    try testing.expectEqual(@as(u32, 0), spy.sync_datas);
    try testing.expectEqual(s0 + 3, spy.syncs);
}

test "preallocate: the reservation is sized from the record, used up to its last byte, then extended; appends into it sync data only" {
    const P = 100;
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: Spy = .{ .inner = sim.storage() };
    var db = try Db.open(testing.allocator, spy.storage(), db_name, .{ .clock = test_clock, .preallocate = P });
    defer db.close();
    const s0 = spy.syncs;
    try spyPut(&db, 10);
    try testing.expectEqual(@as(u32, 1), spy.allocs);
    // The new length is the record's end plus the reservation.
    try testing.expectEqual(spy.w_off + spy.w_len + P, spy.alloc_len[0]);
    // A record that ends exactly at the reserved end still fits: no new allocate.
    const fixed = spy.w_len - 10;
    try spyPut(&db, P - fixed);
    try testing.expectEqual(@as(u64, P), spy.w_len);
    try testing.expectEqual(@as(u32, 1), spy.allocs);
    // One byte more does not.
    try spyPut(&db, 10);
    try testing.expectEqual(@as(u32, 2), spy.allocs);
    try testing.expectEqual(spy.w_off + spy.w_len + P, spy.alloc_len[1]);
    // Every one of them synced the data only, never the full file.
    try testing.expectEqual(@as(u32, 3), spy.sync_datas);
    try testing.expectEqual(s0, spy.syncs);
}

test "preallocate: a backend that refuses is asked once and then left alone" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: Spy = .{ .inner = sim.storage(), .allocate_mode = .refuse };
    var db = try Db.open(testing.allocator, spy.storage(), db_name, .{ .clock = test_clock, .preallocate = 100 });
    defer db.close();
    const s0 = spy.syncs;
    for (0..3) |_| try spyPut(&db, 10);
    try testing.expectEqual(@as(u32, 1), spy.allocs);
    try testing.expectEqual(@as(u32, 0), spy.sync_datas);
    try testing.expectEqual(s0 + 3, spy.syncs);
}

test "preallocate: a failing allocate poisons the store" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: Spy = .{ .inner = sim.storage(), .allocate_mode = .fail };
    var db = try Db.open(testing.allocator, spy.storage(), db_name, .{ .clock = test_clock, .preallocate = 100 });
    defer db.close();
    try testing.expectError(error.NoSpaceLeft, spyPut(&db, 10));
    spy.allocate_mode = .pass;
    try testing.expectError(error.Poisoned, spyPut(&db, 10));
}

test "preallocate: close cuts the reservation exactly at the data and syncs the cut" {
    var sim = SimStorage.init(testing.allocator);
    defer sim.deinit();
    var spy: Spy = .{ .inner = sim.storage() };
    {
        var db = try Db.open(testing.allocator, spy.storage(), db_name, .{ .clock = test_clock, .preallocate = 4096 });
        defer db.close();
        try spyPut(&db, 10);
        try testing.expect(sim.fileContent(db_name).?.len > 4096);
    }
    try testing.expectEqual(spy.w_off + spy.w_len, sim.fileContent(db_name).?.len);
    try testing.expectEqualSlices(Spy.Op, &.{ .truncate, .sync }, spy.tail(2));
}
