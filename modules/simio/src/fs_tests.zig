// SPDX-License-Identifier: MIT

//! M4 behaviour tests: the simulated file system through the public
//! `std.Io.Dir`/`std.Io.File` API, its crash model, and the search finding a
//! classic crash-consistency bug in real code.

const std = @import("std");
const sched = @import("sched.zig");
const search = @import("search.zig");
const netsim = @import("netsim");

const Io = std.Io;
const Dir = Io.Dir;
const File = Io.File;
const Sim = sched.Sim;
const Host = sched.Host;
const testing = std.testing;

const ns_per_ms = std.time.ns_per_ms;

fn newSim(sim: *Sim, seed: u64) void {
    sim.init(testing.allocator, .{ .seed = seed, .stack_size = 512 * 1024 });
}

fn runTask(seed: u64, comptime task: anytype, args: anytype) !void {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(task, .{h.io()} ++ args);
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);
    if (h.failure) |err| return err;
}

// ── the API ────────────────────────────────────────────────────────────────

fn basics(io: Io) !void {
    const cwd = Dir.cwd();
    try cwd.createDirPath(io, "data/logs");
    try testing.expectEqual(Dir.CreatePathStatus.existed, try cwd.createDirPathStatus(io, "data/logs", .default_dir));

    var f = try cwd.createFile(io, "data/a.txt", .{ .read = true });
    try f.writePositionalAll(io, "hello, world", 0);
    try f.writePositionalAll(io, "HELLO", 0);
    var buf: [32]u8 = undefined;
    const n = try f.readPositionalAll(io, &buf, 0);
    try testing.expectEqualStrings("HELLO, world", buf[0..n]);
    try testing.expectEqual(@as(u64, 12), (try f.stat(io)).size);
    try f.setLength(io, 5);
    try testing.expectEqual(@as(u64, 5), try f.length(io));
    f.close(io);
    // Creating an existing file truncates it by default.
    {
        var again = try cwd.createFile(io, "data/a.txt", .{});
        defer again.close(io);
        try testing.expectEqual(@as(u64, 0), try again.length(io));
        try again.writePositionalAll(io, "HELLO", 0);
    }
    // ".." walks up.
    {
        var up = try cwd.createFile(io, "data/logs/../up.txt", .{});
        up.close(io);
        try cwd.access(io, "data/up.txt", .{});
        try cwd.deleteFile(io, "data/up.txt");
    }
    // A directory cannot move into its own subtree.
    try testing.expectError(error.FileBusy, cwd.rename("data", cwd, "data/logs/data", io));

    try testing.expectError(error.PathAlreadyExists, cwd.createFile(io, "data/a.txt", .{ .exclusive = true }));
    try testing.expectError(error.FileNotFound, cwd.openFile(io, "data/missing", .{}));
    try testing.expectError(error.NotDir, cwd.openFile(io, "data/a.txt/x", .{}));
    try testing.expectError(error.IsDir, cwd.deleteFile(io, "data/logs"));
    try testing.expectError(error.DirNotEmpty, cwd.deleteDir(io, "data"));

    // Streaming writer and reader.
    {
        var g = try cwd.createFile(io, "data/b.txt", .{});
        defer g.close(io);
        var wbuf: [8]u8 = undefined;
        var w = g.writerStreaming(io, &wbuf);
        try w.interface.print("{d}-{s}", .{ 42, "answer" });
        try w.interface.flush();
    }
    {
        var g = try cwd.openFile(io, "data/b.txt", .{});
        defer g.close(io);
        var rbuf: [4]u8 = undefined;
        var r = g.readerStreaming(io, &rbuf);
        var out: [32]u8 = undefined;
        const k = try r.interface.readSliceShort(&out);
        try testing.expectEqualStrings("42-answer", out[0..k]);
    }

    try cwd.rename("data/b.txt", cwd, "data/logs/c.txt", io);
    try testing.expectError(error.FileNotFound, cwd.access(io, "data/b.txt", .{}));
    try cwd.access(io, "data/logs/c.txt", .{});
    try testing.expectError(error.PathAlreadyExists, cwd.renamePreserve("data/a.txt", cwd, "data/logs/c.txt", io));

    // Iteration, in creation order.
    var d = try cwd.openDir(io, "data", .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    var names: [4][]const u8 = undefined;
    var count: usize = 0;
    while (try it.next(io)) |e| : (count += 1) names[count] = e.name;
    try testing.expectEqual(@as(usize, 2), count);
    try testing.expectEqualStrings("logs", names[0]);
    try testing.expectEqualStrings("a.txt", names[1]);

    var pbuf: [64]u8 = undefined;
    const plen = try d.realPathFile(io, "logs/c.txt", &pbuf);
    try testing.expectEqualStrings("/data/logs/c.txt", pbuf[0..plen]);

    try cwd.deleteFile(io, "data/logs/c.txt");
    try cwd.deleteDir(io, "data/logs");
}

test "directories and files behave as std.Io.Dir/File promise" {
    try runTask(1, basics, .{});
}

fn atomicReplace(io: Io) !void {
    const cwd = Dir.cwd();
    try cwd.writeFile(io, .{ .sub_path = "cfg", .data = "old" });
    var af = try cwd.createFileAtomic(io, "cfg", .{ .replace = true });
    defer af.deinit(io);
    try af.file.writePositionalAll(io, "new contents", 0);
    try af.replace(io);
    var buf: [32]u8 = undefined;
    const got = try cwd.readFile(io, "cfg", &buf);
    try testing.expectEqualStrings("new contents", got);
}

test "File.Atomic replaces a file through a temporary name" {
    try runTask(2, atomicReplace, .{});
}

// ── durability ─────────────────────────────────────────────────────────────

fn writeThenMaybeSync(io: Io, sync_dir: bool) !void {
    const cwd = Dir.cwd();
    var f = try cwd.createFile(io, "rec", .{});
    try f.writePositionalAll(io, "durable?", 0);
    try f.sync(io);
    f.close(io);
    if (sync_dir) {
        const d = try cwd.openDir(io, ".", .{});
        defer d.close(io);
        const as_file: File = .{ .handle = d.handle, .flags = .{ .nonblocking = false } };
        try as_file.sync(io);
    }
}

fn survivesCrash(seed: u64, sync_dir: bool) !?[]const u8 {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(writeThenMaybeSync, .{ h.io(), sync_dir });
    _ = sim.run();
    try testing.expect(h.failure == null);
    sim.crash(h);
    sim.restart(h);
    const got = h.readFile("rec") orelse return null;
    try testing.expectEqualStrings("durable?", got);
    return got;
}

test "a synced file's name survives a crash only once its directory is synced" {
    var lost: usize = 0;
    var kept: usize = 0;
    for (0..40) |seed| {
        if (try survivesCrash(seed, false)) |_| kept += 1 else lost += 1;
        try testing.expect(try survivesCrash(seed, true) != null);
    }
    // Without the directory sync the outcome depends on the seed: both
    // happen.
    try testing.expect(lost > 0 and kept > 0);
}

fn writeUnsynced(io: Io) !void {
    var f = try Dir.cwd().createFile(io, "log", .{});
    defer f.close(io);
    try f.writePositionalAll(io, &(@as([2048]u8, @splat(0xaa))), 0);
    try f.sync(io);
    try f.writePositionalAll(io, &(@as([2048]u8, @splat(0xbb))), 0); // never synced
}

test "unsynced writes survive a crash sector by sector: lost, kept or torn" {
    var outcomes: [3]usize = @splat(0); // all old, all new, mixed
    for (0..40) |seed| {
        var sim: Sim = undefined;
        sim.init(testing.allocator, .{ .seed = seed, .stack_size = 512 * 1024, .fs = .{ .durability = .journal } });
        defer sim.deinit();
        const h = try sim.addHost(.{});
        try h.spawn(writeUnsynced, .{h.io()});
        _ = sim.run();
        sim.crash(h);
        const got = h.readFile("log").?;
        try testing.expectEqual(@as(usize, 2048), got.len);
        var new: usize = 0;
        for (got, 0..) |b, i| {
            try testing.expect(b == 0xaa or b == 0xbb);
            // A sector is all one or all the other.
            try testing.expectEqual(got[i - i % 512], b);
            if (b == 0xbb) new += 1;
        }
        outcomes[if (new == 0) 0 else if (new == got.len) 1 else 2] += 1;
    }
    try testing.expect(outcomes[0] > 0 and outcomes[1] > 0 and outcomes[2] > 0);
}

// ── faults ─────────────────────────────────────────────────────────────────

const FaultLog = struct { write_err: ?anyerror = null, second_ok: bool = false, short: ?anyerror = null };

fn diskFaults(io: Io, log: *FaultLog) !void {
    var f = try Dir.cwd().createFile(io, "x", .{ .read = true });
    defer f.close(io);
    f.writePositionalAll(io, "first", 0) catch |err| {
        log.write_err = err;
    };
    try f.writePositionalAll(io, "second", 0);
    log.second_ok = true;
    // 64 bytes of capacity: a 100-byte write stops at the limit.
    var big: [100]u8 = @splat('z');
    f.writePositionalAll(io, &big, 0) catch |err| {
        log.short = err;
    };
}

test "a one-shot disk error and the capacity limit surface as errors" {
    var sim: Sim = undefined;
    newSim(&sim, 5);
    defer sim.deinit();
    const h = try sim.addHost(.{ .disk_bytes = 64 });
    try sim.scheduleFault(0, .{ .disk_error = .{ .host = h.id, .op = .write } });
    var log: FaultLog = .{};
    try h.spawn(diskFaults, .{ h.io(), &log });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, error.InputOutput), log.write_err);
    try testing.expect(log.second_ok);
    try testing.expectEqual(@as(?anyerror, error.NoSpaceLeft), log.short);
    try testing.expectEqual(@as(usize, 64), h.readFile("x").?.len);
}

test "bit rot flips exactly one bit of a stored file" {
    var sim: Sim = undefined;
    newSim(&sim, 6);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const original = "the quick brown fox";
    try h.putFile("docs/fox.txt", original);
    sim.applyFault(.{ .bit_rot = h.id });
    const rotten = h.readFile("docs/fox.txt").?;
    var bits: u32 = 0;
    for (rotten, original) |x, y| bits += @popCount(x ^ y);
    try testing.expectEqual(@as(u32, 1), bits);
    // The flip is on the disk, not in a cache: it survives a crash.
    sim.crash(h);
    sim.restart(h);
    bits = 0;
    for (h.readFile("docs/fox.txt").?, original) |x, y| bits += @popCount(x ^ y);
    try testing.expectEqual(@as(u32, 1), bits);
}

fn locks(io: Io) !void {
    const cwd = Dir.cwd();
    var a = try cwd.createFile(io, "lock", .{});
    var b = try cwd.openFile(io, "lock", .{});
    defer b.close(io);
    try testing.expect(try a.tryLock(io, .exclusive));
    try testing.expect(!try b.tryLock(io, .shared));
    a.close(io); // closing releases the lock
    try testing.expect(try b.tryLock(io, .shared));
    // A shared lock keeps an exclusive one out.
    var c = try cwd.openFile(io, "lock", .{});
    defer c.close(io);
    try testing.expect(!try c.tryLock(io, .exclusive));
}

test "file locks exclude each other and are released on close" {
    try runTask(7, locks, .{});
}

fn holdLock(io: Io) !void {
    var a = try Dir.cwd().openFile(io, "lock", .{});
    try testing.expect(try a.tryLock(io, .exclusive));
    try io.sleep(.fromSeconds(100), .awake);
}

fn takeLock(io: Io, got: *bool) !void {
    var a = try Dir.cwd().openFile(io, "lock", .{});
    defer a.close(io);
    got.* = try a.tryLock(io, .exclusive);
}

test "a crash releases the locks the host held" {
    var sim: Sim = undefined;
    newSim(&sim, 8);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("lock", ""); // durable, so it is still there after the crash
    try h.spawn(holdLock, .{h.io()});
    _ = sim.runFor(ns_per_ms);
    sim.crash(h);
    sim.restart(h);
    var got = false;
    try h.spawn(takeLock, .{ h.io(), &got });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expect(got);
}

fn lockHolder(io: Io, held: *bool, closed_at: *i96) !void {
    var a = try Dir.cwd().openFile(io, "lock", .{});
    try a.lock(io, .exclusive);
    held.* = true;
    try io.sleep(.fromMilliseconds(5), .awake);
    closed_at.* = Io.Timestamp.now(io, .awake).nanoseconds;
    a.close(io); // the close releases the lock
}

fn lockWaiter(io: Io, held: *const bool, got_at: *i96) !void {
    var a = try Dir.cwd().openFile(io, "lock", .{});
    defer a.close(io);
    while (!held.*) try io.sleep(.fromMilliseconds(1), .awake);
    try a.lock(io, .exclusive); // parks until the holder closes
    got_at.* = Io.Timestamp.now(io, .awake).nanoseconds;
}

test "a blocking lock parks and is woken by the release itself, not by a poll" {
    var sim: Sim = undefined;
    newSim(&sim, 21);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("lock", "");
    var held = false;
    var closed_at: i96 = -2;
    var got_at: i96 = -1;
    try h.spawn(lockHolder, .{ h.io(), &held, &closed_at });
    try h.spawn(lockWaiter, .{ h.io(), &held, &got_at });
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    // The waiter got the lock at the very instant of the holder's close, not up
    // to a poll interval later.
    try testing.expect(closed_at > 0);
    try testing.expectEqual(closed_at, got_at);
}

fn lockCrossed(io: Io, first: []const u8, second: []const u8) !void {
    var a = try Dir.cwd().openFile(io, first, .{});
    var b = try Dir.cwd().openFile(io, second, .{});
    try a.lock(io, .exclusive);
    try io.sleep(.fromMilliseconds(1), .awake);
    try b.lock(io, .exclusive);
}

test "two tasks waiting for each other's file locks are a deadlock the outcome names" {
    var sim: Sim = undefined;
    newSim(&sim, 22);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("la", "");
    try h.putFile("lb", "");
    try h.spawn(lockCrossed, .{ h.io(), "la", "lb" });
    try h.spawn(lockCrossed, .{ h.io(), "lb", "la" });
    const r = sim.run();
    try testing.expectEqual(sched.Outcome.deadlock, r.outcome);
    try testing.expectEqual(@as(usize, 2), r.blocked);
}

fn lockCanceled(io: Io, got: *?anyerror) !void {
    var a = try Dir.cwd().openFile(io, "lock", .{});
    defer a.close(io);
    var g = io.async(lockOnce, .{ io, &a });
    try io.sleep(.fromMilliseconds(2), .awake);
    got.* = if (g.cancel(io)) |_| null else |e| e;
}

fn lockOnce(io: Io, f: *File) !void {
    try f.lock(io, .exclusive);
}

test "a task parked on a file lock can be canceled" {
    var sim: Sim = undefined;
    newSim(&sim, 23);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("lock", "");
    var held = false;
    var closed_at: i96 = 0;
    try h.spawn(lockHolder, .{ h.io(), &held, &closed_at });
    var got: ?anyerror = null;
    try h.spawn(lockCanceled, .{ h.io(), &got });
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqual(@as(?anyerror, error.Canceled), got);
}

fn printer(io: Io) !void {
    var buf: [16]u8 = undefined;
    var w = File.stdout().writerStreaming(io, &buf);
    try w.interface.print("hello from {s}\n", .{"a host"});
    try w.interface.flush();
}

test "stdout of a simulated host is captured, not printed" {
    var sim: Sim = undefined;
    newSim(&sim, 9);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(printer, .{h.io()});
    _ = sim.run();
    try testing.expectEqualStrings("hello from a host\n", h.console());
}

// ── the search on a crash-consistency bug ──────────────────────────────────

const block = 1024;

const Saver = struct { careful: bool };

/// Replaces `state` with a new version through a temporary file, the classic
/// pattern. The careless variant forgets to sync the temporary file before
/// the rename, so a crash can leave the new name pointing at torn data.
fn saveLoop(io: Io, saver: *const Saver) !void {
    const cwd = Dir.cwd();
    // On (re)boot, whatever is there must be one whole version.
    var buf: [block + 1]u8 = undefined;
    if (cwd.readFile(io, "state", &buf)) |got| {
        if (got.len != block) return error.TornState;
        for (got) |b| if (b != got[0]) return error.TornState;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    var version: u8 = 1;
    while (true) : (version +%= 1) {
        var f = try cwd.createFile(io, "state.tmp", .{});
        const data: [block]u8 = @splat(version);
        try f.writePositionalAll(io, &data, 0);
        if (saver.careful) try f.sync(io);
        f.close(io);
        try cwd.rename("state.tmp", cwd, "state", io);
        if (saver.careful) {
            const d = try cwd.openDir(io, ".", .{});
            defer d.close(io);
            try (File{ .handle = d.handle, .flags = .{ .nonblocking = false } }).sync(io);
        }
        try io.sleep(.fromMilliseconds(7), .awake);
    }
}

fn saverSetup(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    const saver: *const Saver = @ptrCast(@alignCast(ctx.?));
    const h = try sim.addHost(.{});
    try h.spawnBoot(saveLoop, .{ h.io(), saver });
}

fn saverCase(saver: *Saver) search.Case {
    return .{
        .options = .{ .seed = 0, .stack_size = 256 * 1024, .fs = .{ .durability = .journal } },
        .setup = saverSetup,
        .ctx = saver,
        .duration_ns = 2 * std.time.ns_per_s,
    };
}

const crash_faults: search.FaultConfig = .{
    .schedule = .{
        .max_events = 4,
        .horizon = 1500,
        .repair_permille = 1000, // every crash is followed by a restart
        .enable_partition = false,
        .enable_clock_jump = false,
    },
};

test "search finds the torn file left by a rename without fsync" {
    var careless: Saver = .{ .careful = false };
    var failing = (try search.findFailing(testing.allocator, saverCase(&careless), crash_faults, 0, 300)) orelse
        return error.BugNotFound;
    defer failing.deinit();
    try testing.expectEqual(@as(anyerror, error.TornState), failing.violation.err);
    var small = try search.shrink(testing.allocator, &failing);
    defer small.deinit();
    // One crash and its restart are enough.
    try testing.expect(small.after <= 2);
}

test "the careful saver (sync file, rename, sync directory) survives the same search" {
    var careful: Saver = .{ .careful = true };
    const failing = try search.findFailing(testing.allocator, saverCase(&careful), crash_faults, 0, 100);
    try testing.expect(failing == null);
}

// ── the search with disk faults ────────────────────────────────────────────

const Reading = struct { checksum: bool, wrong: bool = false };

/// Reads a stored record every 10 ms and acts on it. Without a checksum, a
/// flipped bit becomes a wrong value nobody notices.
fn readLoop(io: Io, reading: *Reading) !void {
    while (true) {
        try io.sleep(.fromMilliseconds(10), .awake);
        var buf: [16]u8 = undefined;
        const got = try Dir.cwd().readFile(io, "record", &buf);
        if (got.len != 12) continue;
        const value = std.mem.readInt(u64, got[0..8], .little);
        if (reading.checksum) {
            const crc = std.mem.readInt(u32, got[8..12], .little);
            if (crc != std.hash.Crc32.hash(got[0..8])) continue; // detected: ignore it
        }
        if (value != 0x1234_5678_9abc_def0) reading.wrong = true;
    }
}

fn readerSetup(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    const reading: *Reading = @ptrCast(@alignCast(ctx.?));
    const h = try sim.addHost(.{});
    var rec: [12]u8 = undefined;
    std.mem.writeInt(u64, rec[0..8], 0x1234_5678_9abc_def0, .little);
    std.mem.writeInt(u32, rec[8..12], std.hash.Crc32.hash(rec[0..8]), .little);
    try h.putFile("record", &rec);
    try h.spawn(readLoop, .{ h.io(), reading });
}

fn readerInvariant(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    _ = sim;
    const reading: *const Reading = @ptrCast(@alignCast(ctx.?));
    if (reading.wrong) return error.SilentCorruption;
}

fn readerReset(ctx: ?*anyopaque) void {
    const reading: *Reading = @ptrCast(@alignCast(ctx.?));
    reading.wrong = false;
}

fn readerCase(reading: *Reading) search.Case {
    return .{
        .options = .{ .seed = 0, .stack_size = 256 * 1024 },
        .setup = readerSetup,
        .invariant = readerInvariant,
        .reset = readerReset,
        .ctx = reading,
        .duration_ns = std.time.ns_per_s,
    };
}

const rot_faults: search.FaultConfig = .{
    .schedule = .{ .max_events = 0, .horizon = 800 },
    .disk = .{ .max_events = 2, .io_errors = false },
};

test "search with disk faults finds silent corruption; a checksum catches it" {
    var plain: Reading = .{ .checksum = false };
    var failing = (try search.findFailing(testing.allocator, readerCase(&plain), rot_faults, 0, 100)) orelse
        return error.BugNotFound;
    defer failing.deinit();
    try testing.expectEqual(@as(anyerror, error.SilentCorruption), failing.violation.err);
    var small = try search.shrink(testing.allocator, &failing);
    defer small.deinit();
    try testing.expectEqual(@as(usize, 1), small.after);
    try testing.expect(small.trace.events[0].kind.disk == .bit_rot);

    var checked: Reading = .{ .checksum = true };
    try testing.expect(try search.findFailing(testing.allocator, readerCase(&checked), rot_faults, 0, 100) == null);
}

// ── crash-model details found by the mutation run ──────────────────────────

fn overwriteTwiceSynced(io: Io) !void {
    var f = try Dir.cwd().openFile(io, "page", .{ .mode = .read_write });
    defer f.close(io);
    try f.writePositionalAll(io, &(@as([512]u8, @splat(0x11))), 0);
    try f.sync(io);
    try f.writePositionalAll(io, &(@as([512]u8, @splat(0x22))), 0);
    try f.sync(io);
}

test "a synced overwrite is final: a crash never brings an older write back" {
    for (0..30) |seed| {
        var sim: Sim = undefined;
        newSim(&sim, seed);
        defer sim.deinit();
        const h = try sim.addHost(.{});
        try h.putFile("page", &(@as([512]u8, @splat(0))));
        try h.spawn(overwriteTwiceSynced, .{h.io()});
        _ = sim.run();
        sim.crash(h);
        for (h.readFile("page").?) |b| try testing.expectEqual(@as(u8, 0x22), b);
    }
}

fn createThenSyncOtherDir(io: Io) !void {
    const cwd = Dir.cwd();
    var f = try cwd.createFile(io, "a/f", .{});
    try f.sync(io);
    f.close(io);
    const other = try cwd.openDir(io, "b", .{});
    defer other.close(io);
    try (File{ .handle = other.handle, .flags = .{ .nonblocking = false } }).sync(io);
}

test "strict durability: syncing another directory does not make a name durable" {
    var lost: usize = 0;
    for (0..30) |seed| {
        var sim: Sim = undefined;
        newSim(&sim, seed);
        defer sim.deinit();
        const h = try sim.addHost(.{});
        try h.putFile("a/.keep", "");
        try h.putFile("b/.keep", "");
        try h.spawn(createThenSyncOtherDir, .{h.io()});
        _ = sim.run();
        sim.crash(h);
        if (h.readFile("a/f") == null) lost += 1;
    }
    try testing.expect(lost > 0);
}

fn renameOnly(io: Io) !void {
    try Dir.cwd().rename("old", Dir.cwd(), "new", io);
}

test "a crash never splits a rename: exactly one of the two names exists" {
    var outcomes: [2]usize = @splat(0);
    for (0..30) |seed| {
        var sim: Sim = undefined;
        newSim(&sim, seed);
        defer sim.deinit();
        const h = try sim.addHost(.{});
        try h.putFile("old", "payload");
        try h.spawn(renameOnly, .{h.io()});
        _ = sim.run();
        sim.crash(h);
        const old = h.readFile("old") != null;
        const new = h.readFile("new") != null;
        try testing.expect(old != new);
        outcomes[@intFromBool(new)] += 1;
    }
    try testing.expect(outcomes[0] > 0 and outcomes[1] > 0);
}

fn shrinkFile(io: Io, sync: bool) !void {
    var f = try Dir.cwd().openFile(io, "big", .{ .mode = .read_write });
    defer f.close(io);
    try f.setLength(io, 10);
    if (sync) try f.sync(io);
}

test "an unsynced truncation may or may not survive a crash; a synced one does" {
    var lengths: [2]usize = @splat(0);
    for (0..30) |seed| {
        for ([_]bool{ false, true }) |sync| {
            var sim: Sim = undefined;
            newSim(&sim, seed);
            defer sim.deinit();
            const h = try sim.addHost(.{});
            try h.putFile("big", &(@as([1000]u8, @splat(7))));
            try h.spawn(shrinkFile, .{ h.io(), sync });
            _ = sim.run();
            sim.crash(h);
            const len = h.readFile("big").?.len;
            if (sync) {
                try testing.expectEqual(@as(usize, 10), len);
            } else {
                try testing.expect(len == 10 or len == 1000);
                lengths[@intFromBool(len == 10)] += 1;
            }
        }
    }
    try testing.expect(lengths[0] > 0 and lengths[1] > 0);
}

test "simulated handles cannot alias a real descriptor of the test process" {
    var sim: Sim = undefined;
    newSim(&sim, 10);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("x", "y");
    try h.spawn(rawSyscallOnHandle, .{h.io()});
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), h.failure);
}

fn rawSyscallOnHandle(io: Io) !void {
    var f = try Dir.cwd().openFile(io, "x", .{});
    defer f.close(io);
    // What code that bypasses std.Io would do (kv's fdatasync, for one): a
    // raw syscall on the handle.
    const rc = std.os.linux.fdatasync(f.handle);
    try testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(rc));
}

// ── links across a crash ───────────────────────────────────────────────────

fn makeLinks(io: Io, sync_dir: bool) !void {
    const cwd = Dir.cwd();
    try cwd.symLink(io, "data", "soft", .{});
    try cwd.hardLink("data", cwd, "hard", io, .{});
    if (sync_dir) {
        const d = try cwd.openDir(io, ".", .{});
        defer d.close(io);
        const as_file: File = .{ .handle = d.handle, .flags = .{ .nonblocking = false } };
        try as_file.sync(io);
    }
}

/// After a crash: 0 = no link survived, 1 = the soft one, 2 = the hard one, 3 = both.
fn linksAfterCrash(seed: u64, sync_dir: bool) !u2 {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("data", "payload");
    try h.spawn(makeLinks, .{ h.io(), sync_dir });
    _ = sim.run();
    sim.crash(h);
    sim.restart(h);
    var survived: u2 = 0;
    if (h.readFile("soft")) |d| {
        try testing.expectEqualStrings("payload", d);
        survived |= 1;
    }
    if (h.readFile("hard")) |d| {
        try testing.expectEqualStrings("payload", d);
        survived |= 2;
    }
    return survived;
}

test "links are names: durable after a directory sync, at the crash's mercy before it" {
    for (0..10) |seed| try testing.expectEqual(@as(u2, 3), try linksAfterCrash(seed, true));
    var seen: [4]bool = @splat(false);
    for (0..40) |seed| seen[try linksAfterCrash(seed, false)] = true;
    // A crash keeps a prefix of the name journal: nothing, the first link,
    // or both — never the second without the first.
    try testing.expect(seen[0] and seen[1] and seen[3]);
    try testing.expect(!seen[2]);
}

fn realPathOfRootFile(io: Io, out: *[64]u8, len: *usize) !void {
    try Dir.cwd().writeFile(io, .{ .sub_path = "/top.txt", .data = "x" });
    const f = try Dir.cwd().openFile(io, "/top.txt", .{});
    defer f.close(io);
    len.* = try f.realPath(io, out);
}

test "File.realPath of a file in the root directory" {
    var sim: Sim = undefined;
    newSim(&sim, 47);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var out: [64]u8 = undefined;
    var len: usize = 0;
    try h.spawn(realPathOfRootFile, .{ h.io(), &out, &len });
    _ = sim.run();
    try testing.expectEqualStrings("/top.txt", out[0..len]);
}

// ── review findings ───────────────────────────────────────────

fn defaultStdio(io: Io, got_eof: *bool) !void {
    // `writer`/`reader` start positional; stdio must answer `Unseekable` so
    // they fall back to streaming, as on a pipe or a terminal.
    var buf: [16]u8 = undefined;
    var w = File.stdout().writer(io, &buf);
    try w.interface.writeAll("through the default writer\n");
    try w.interface.flush();
    var rbuf: [8]u8 = undefined;
    var r = File.stdin().reader(io, &rbuf);
    if (r.interface.takeByte()) |_| {} else |err| got_eof.* = err == error.EndOfStream;
}

test "the default stdout writer and stdin reader work (stdio is unseekable)" {
    var sim: Sim = undefined;
    newSim(&sim, 48);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var eof = false;
    try h.spawn(defaultStdio, .{ h.io(), &eof });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqualStrings("through the default writer\n", h.console());
    try testing.expect(eof);
}

fn viaLockStderr(io: Io, tag: u8) !void {
    const locked = try io.lockStderr(&.{}, null);
    defer io.unlockStderr();
    // Held across a yield: the other task must wait its turn.
    try locked.file_writer.interface.print("[{c}", .{tag});
    try io.sleep(.fromMilliseconds(1), .awake);
    try locked.file_writer.interface.print("{c}]", .{tag});
}

test "Io.lockStderr gives the tasks of a host turns on its console" {
    var sim: Sim = undefined;
    newSim(&sim, 52);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(viaLockStderr, .{ h.io(), 'a' });
    try h.spawn(viaLockStderr, .{ h.io(), 'b' });
    _ = sim.run();
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    const out = h.console();
    try testing.expect(std.mem.eql(u8, out, "[aa][bb]") or std.mem.eql(u8, out, "[bb][aa]"));
}

// ── simio triage 2026-12-16 (fs group): POSIX and crash-model details ──────
//
// Expected values here come from POSIX semantics, from the simulated clock
// (the epoch plus the sleeps the test itself made) or from arithmetic on the
// bytes the test wrote; none of them was read off the module's own output.

const epoch: i96 = 1_767_225_600 * std.time.ns_per_s;

fn tsNs(t: ?Io.Timestamp) i96 {
    return t.?.nanoseconds;
}

fn sleepMs(io: Io, ms: u64) !void {
    try io.sleep(.fromMilliseconds(@intCast(ms)), .awake);
}

/// Moves the simulated clock forward by exactly `ms`.
fn advance(sim: *Sim, h: *Host, ms: u64) !void {
    const before = sim.now;
    try h.spawn(sleepMs, .{ h.io(), ms });
    _ = sim.run();
    try testing.expectEqual(before + ms * ns_per_ms, sim.now);
}

fn asFile(d: Dir) File {
    return .{ .handle = d.handle, .flags = .{ .nonblocking = false } };
}

test "triage fs: a fresh tree reports link counts, default permissions, distinct inodes and creation time" {
    var sim: Sim = undefined;
    newSim(&sim, 100);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("a/f", "xyz");
    const cwd = Dir.cwd();
    const root = try h.fs.statFile(cwd, "/", true);
    const a = try h.fs.statFile(cwd, "a", true);
    const f = try h.fs.statFile(cwd, "a/f", true);
    try testing.expectEqual(1, root.nlink);
    try testing.expectEqual(1, a.nlink);
    try testing.expectEqual(1, f.nlink);
    try testing.expectEqual(File.Permissions.default_dir, root.permissions);
    try testing.expectEqual(File.Permissions.default_dir, a.permissions);
    try testing.expectEqual(File.Permissions.default_file, f.permissions);
    try testing.expect(root.inode != a.inode and a.inode != f.inode and root.inode != f.inode);
    for ([_]File.Stat{ a, f }) |st| {
        try testing.expectEqual(epoch, tsNs(st.mtime));
        try testing.expectEqual(epoch, tsNs(st.ctime));
        try testing.expectEqual(epoch, tsNs(st.atime));
    }
    try testing.expectEqual(@as(u64, 3), f.size);
}

test "triage fs: every metadata change stamps the node with the simulated real clock" {
    var sim: Sim = undefined;
    newSim(&sim, 101);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("f", "0123456789");
    const cwd = Dir.cwd();
    const fs = &h.fs;
    const f = try fs.openFile(cwd, "f", .{ .mode = .read_write });
    const node = fs.nodeOfFile(f).?;

    try advance(&sim, h, 5);
    var rb: [4]u8 = undefined;
    _ = try fs.readAt(f, &[_][]u8{&rb}, 0);
    var st = try fs.stat(f);
    try testing.expectEqual(epoch + 5 * ns_per_ms, tsNs(st.atime));
    try testing.expectEqual(epoch, tsNs(st.mtime));

    try advance(&sim, h, 2); // 7 ms
    try testing.expectEqual(@as(usize, 3), try fs.writeAtFile(f, "", &[_][]const u8{"abc"}, 1, 0));
    st = try fs.stat(f);
    try testing.expectEqual(epoch + 7 * ns_per_ms, tsNs(st.mtime));

    try advance(&sim, h, 2); // 9 ms
    try fs.setLength(f, 2);
    st = try fs.stat(f);
    try testing.expectEqual(epoch + 9 * ns_per_ms, tsNs(st.mtime));

    try advance(&sim, h, 2); // 11 ms
    const perm: File.Permissions = @fromBackingInt(@intCast(0o600));
    fs.setPermissions(node, perm);
    st = try fs.stat(f);
    try testing.expectEqual(perm, st.permissions);
    try testing.expectEqual(epoch + 11 * ns_per_ms, tsNs(st.ctime));

    try advance(&sim, h, 2); // 13 ms
    fs.setOwner(node, 1000, null);
    try testing.expectEqual(@as(File.Uid, 1000), node.uid);
    try testing.expectEqual(@as(File.Gid, 0), node.gid);
    try testing.expectEqual(epoch + 13 * ns_per_ms, tsNs((try fs.stat(f)).ctime));
    try advance(&sim, h, 2); // 15 ms
    fs.setOwner(node, null, 2000);
    try testing.expectEqual(@as(File.Uid, 1000), node.uid);
    try testing.expectEqual(@as(File.Gid, 2000), node.gid);

    try advance(&sim, h, 2); // 17 ms
    try fs.hardLink(cwd, "f", cwd, "g", true);
    st = try fs.stat(f);
    try testing.expectEqual(epoch + 17 * ns_per_ms, tsNs(st.ctime));
    try testing.expectEqual(2, st.nlink);
    // The directory that gained a name was modified.
    try testing.expectEqual(epoch + 17 * ns_per_ms, tsNs((try fs.statFile(cwd, "/", true)).mtime));

    try advance(&sim, h, 2); // 19 ms
    try fs.createDir(cwd, "d", .default_dir);
    const dst = try fs.statFile(cwd, "d", true);
    try testing.expectEqual(epoch + 19 * ns_per_ms, tsNs(dst.mtime));
    try testing.expectEqual(epoch + 19 * ns_per_ms, tsNs((try fs.statFile(cwd, "/", true)).mtime));

    try advance(&sim, h, 2); // 21 ms
    fs.setTimestamps(node, .now, .now);
    st = try fs.stat(f);
    try testing.expectEqual(epoch + 21 * ns_per_ms, tsNs(st.atime));
    try testing.expectEqual(epoch + 21 * ns_per_ms, tsNs(st.mtime));
    try testing.expectEqual(epoch + 21 * ns_per_ms, tsNs(st.ctime));
    fs.setTimestamps(node, .{ .new = .{ .nanoseconds = 111 } }, .{ .new = .{ .nanoseconds = 222 } });
    st = try fs.stat(f);
    try testing.expectEqual(@as(i96, 111), tsNs(st.atime));
    try testing.expectEqual(@as(i96, 222), tsNs(st.mtime));
    try testing.expectEqual(epoch + 21 * ns_per_ms, tsNs(st.ctime));
}

fn lockedHandle(fs: anytype, path: []const u8, l: File.Lock) !File {
    const f = try fs.openFile(Dir.cwd(), path, .{ .mode = .read_write });
    try fs.acquireLock(f, l, false);
    return f;
}

fn listCwdOnce(fs: anytype) !void {
    var rbuf: [Dir.Reader.min_buffer_len]u8 align(@alignOf(usize)) = undefined;
    var rd = Dir.Reader.init(Dir.cwd(), &rbuf);
    var out: [1]Dir.Entry = undefined;
    try testing.expectEqual(@as(usize, 1), try fs.read(&rd, &out));
}

test "triage fs: a crash recounts links and bytes, drops handles, locks, pending writes and a half-read listing" {
    var sim: Sim = undefined;
    newSim(&sim, 102);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("keep", "0123456789");
    try h.putFile("d/x", "ab");
    const fs = &h.fs;
    const cwd = Dir.cwd();
    const fk = try lockedHandle(fs, "keep", .shared);
    _ = try fs.writeAtFile(fk, "", &[_][]const u8{"ZZ"}, 1, 0); // unsynced: one pending write
    const node = fs.nodeOfFile(fk).?;
    try testing.expectEqual(@as(usize, 1), node.pending.items.len);
    try listCwdOnce(fs); // leaves a listing of the cwd in progress
    try testing.expect(fs.cwd_listing != null);

    sim.crash(h);

    try testing.expect(fs.cwd_listing == null);
    try testing.expectEqual(@as(u32, 0), fs.open.count());
    try testing.expectError(error.AccessDenied, fs.stat(fk));
    try testing.expectEqual(@as(usize, 0), node.pending.items.len);
    try testing.expectEqual(@as(u32, 0), node.lock_shared);
    // 10 bytes of "keep" (the 2-byte write kept or not, the length is the same) + 2 of "d/x".
    try testing.expectEqual(@as(u64, 12), fs.used_bytes);
    try testing.expectEqual(1, (try fs.statFile(cwd, "/", true)).nlink);
    try testing.expectEqual(1, (try fs.statFile(cwd, "keep", true)).nlink);
    try testing.expectEqual(1, (try fs.statFile(cwd, "d", true)).nlink);
    // The released lock can be taken exclusively by a new handle.
    const f2 = try fs.openFile(cwd, "keep", .{});
    try fs.acquireLock(f2, .exclusive, false);
}

test "triage fs: a half-read listing of the cwd is freed with the simulation" {
    var sim: Sim = undefined;
    newSim(&sim, 103);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("a", "1");
    try h.putFile("b", "2");
    try listCwdOnce(&h.fs);
}

fn usageAfterCrash(seed: u64) !bool {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("a", "0123456789");
    try h.putFile("s/.k", "");
    var b = try fs.createFile(cwd, "b", .{}); // its name is never made durable
    _ = try fs.writeAtFile(b, "", &[_][]const u8{"1234567"}, 1, 0);
    try fs.sync(b);
    fs.closeFiles(&.{b});
    b = undefined;
    try fs.symLink(cwd, "abcdefg", "s/l");
    const s = try fs.openDir(cwd, "s", .{});
    try fs.sync(asFile(s)); // the link's name is durable, "b"'s is not
    sim.crash(h);
    try testing.expect(h.readFile("a") != null);
    const b_kept = h.readFile("b") != null;
    // Only files reachable by a name count: "a", and "b" when its name survived; a link's text does not.
    try testing.expectEqual(@as(u64, if (b_kept) 17 else 10), fs.used_bytes);
    return b_kept;
}

test "triage fs: after a crash the used bytes are those of the files a name still reaches" {
    var kept: usize = 0;
    for (0..40) |seed| {
        if (try usageAfterCrash(seed)) kept += 1;
    }
    try testing.expect(kept > 0 and kept < 40);
}

fn renameLostParent(seed: u64) !bool {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("x/d/k", "1");
    try h.putFile("y/k", "2");
    try fs.rename(cwd, "x/d", cwd, "y/d", true); // never synced
    sim.crash(h);
    const in_x = h.readFile("x/d/k") != null;
    const where = if (in_x) "x" else "y";
    var pb: [16]u8 = undefined;
    const dotdot = try std.fmt.bufPrint(&pb, "{s}/d/..", .{where});
    // POSIX: `..` of a directory is the directory that holds it.
    try testing.expectEqual((try fs.statFile(cwd, where, true)).inode, (try fs.statFile(cwd, dotdot, true)).inode);
    return in_x;
}

test "triage fs: a directory whose rename was lost by a crash has its old parent again" {
    var lost: usize = 0;
    for (0..40) |seed| {
        if (try renameLostParent(seed)) lost += 1;
    }
    try testing.expect(lost > 0 and lost < 40);
}

fn sectorSeed(seed: u64) !void {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("p", &(@as([2048]u8, @splat(0xaa))));
    const f = try h.fs.openFile(Dir.cwd(), "p", .{ .mode = .read_write });
    _ = try h.fs.writeAtFile(f, "", &[_][]const u8{&(@as([1000]u8, @splat(0xbb)))}, 1, 100);
    sim.crash(h);
    const got = h.readFile("p").?;
    try testing.expectEqual(@as(usize, 2048), got.len);
    for (got[0..100]) |b| try testing.expectEqual(@as(u8, 0xaa), b);
    for (got[1100..]) |b| try testing.expectEqual(@as(u8, 0xaa), b);
    // A write survives per sector, sectors being aligned in the file: the pieces
    // are [100, 512), [512, 1024) and [1024, 1100), each all old or all new.
    for ([_][2]usize{ .{ 100, 512 }, .{ 512, 1024 }, .{ 1024, 1100 } }) |r| {
        for (got[r[0]..r[1]]) |b| try testing.expectEqual(got[r[0]], b);
    }
}

test "triage fs: unsynced writes that do not start on a sector boundary tear at the file's sector boundaries" {
    for (0..40) |seed| try sectorSeed(seed);
}

test "triage fs: a write or a longer length past the end leaves zeros in the gap" {
    var sim: Sim = undefined;
    newSim(&sim, 104);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("z", "abc");
    const f = try h.fs.openFile(Dir.cwd(), "z", .{ .mode = .read_write });
    try testing.expectEqual(@as(usize, 1), try h.fs.writeAtFile(f, "", &[_][]const u8{"x"}, 1, 10));
    try testing.expectEqualSlices(u8, "abc\x00\x00\x00\x00\x00\x00\x00x", h.readFile("z").?);
    try h.fs.setLength(f, 14);
    try testing.expectEqualSlices(u8, "abc\x00\x00\x00\x00\x00\x00\x00x\x00\x00\x00", h.readFile("z").?);
    // A write of nothing is not a write, wherever it points.
    try h.putFile("e", "");
    const e = try h.fs.openFile(Dir.cwd(), "e", .{ .mode = .read_write });
    try testing.expectEqual(@as(usize, 0), try h.fs.writeAtFile(e, "", &[_][]const u8{""}, 1, 100));
    try testing.expectEqual(@as(usize, 0), h.readFile("e").?.len);
}

fn rotSeed(seed: u64) !void {
    var sim: Sim = undefined;
    newSim(&sim, seed);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("dead", "XXXXXXXX");
    try h.putFile("live", "YYYYYYYY");
    try h.fs.deleteFile(Dir.cwd(), "dead"); // a node nobody can reach any more
    sim.applyFault(.{ .bit_rot = h.id });
    var bits: u32 = 0;
    for (h.readFile("live").?) |b| bits += @popCount(b ^ 'Y');
    try testing.expectEqual(@as(u32, 1), bits);
}

test "triage fs: bit rot picks among the files a name reaches, and nothing without one" {
    for (0..30) |seed| try rotSeed(seed);
    var sim: Sim = undefined;
    newSim(&sim, 105);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    sim.applyFault(.{ .bit_rot = h.id }); // an empty disk: nothing to flip
    try h.putFile("empty", "");
    sim.applyFault(.{ .bit_rot = h.id }); // a file without bytes: still nothing
    try testing.expectEqual(@as(usize, 0), h.readFile("empty").?.len);
}

test "triage fs: put and get refuse what POSIX refuses and count what they store" {
    var sim: Sim = undefined;
    newSim(&sim, 106);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("f", "x");
    try testing.expectEqual(@as(u64, 1), h.fs.used_bytes);
    try testing.expectError(error.NotDir, h.putFile("f/g", "y"));
    try h.putFile("dir/inner", "1");
    try testing.expect(h.readFile("dir") == null); // a directory has no contents
    try testing.expect(h.readFile("missing") == null);
}

test "triage fs: unlinking and replacing release the bytes of the last name only" {
    var sim: Sim = undefined;
    newSim(&sim, 107);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("big", "0123456789");
    try h.putFile("s", "abc");
    try testing.expectEqual(@as(u64, 13), fs.used_bytes);
    const big = try fs.nodeAt(cwd, "big", true);
    try fs.hardLink(cwd, "big", cwd, "big2", true);
    try testing.expectEqual(@as(u32, 2), big.nlink);
    try fs.deleteFile(cwd, "big");
    try testing.expectEqual(@as(u32, 1), big.nlink);
    try testing.expectEqual(@as(u64, 13), fs.used_bytes); // still reachable as big2
    try fs.deleteFile(cwd, "big2");
    try testing.expectEqual(@as(u32, 0), big.nlink);
    try testing.expectEqual(@as(u64, 3), fs.used_bytes);

    // Replacing by rename frees the replaced file's bytes ...
    try h.putFile("r1", "12345");
    try h.putFile("r2", "67");
    const r2 = try fs.nodeAt(cwd, "r2", true);
    try fs.rename(cwd, "r1", cwd, "r2", true);
    try testing.expectEqual(@as(u32, 0), r2.nlink);
    try testing.expectEqual(@as(u64, 8), fs.used_bytes);
    // ... unless another name still holds them.
    try h.putFile("q1", "aa");
    try fs.hardLink(cwd, "q1", cwd, "q1b", true);
    try h.putFile("q2", "b");
    try testing.expectEqual(@as(u64, 11), fs.used_bytes);
    try fs.rename(cwd, "q2", cwd, "q1", true);
    try testing.expectEqual(@as(u64, 11), fs.used_bytes); // "aa" lives on as q1b
    try testing.expectEqualStrings("b", h.readFile("q1").?);
    try testing.expectEqualStrings("aa", h.readFile("q1b").?);
}

test "triage fs: rename to itself is a no-op; files, directories and non-empty directories keep their POSIX errors" {
    var sim: Sim = undefined;
    newSim(&sim, 108);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("s", "abc");
    try fs.rename(cwd, "s", cwd, "s", true);
    try testing.expectEqualStrings("abc", h.readFile("s").?);
    try fs.createDir(cwd, "dd", .default_dir);
    try testing.expectError(error.IsDir, fs.rename(cwd, "s", cwd, "dd", true)); // EISDIR
    try testing.expectError(error.NotDir, fs.rename(cwd, "dd", cwd, "s", true)); // ENOTDIR
    try fs.createDir(cwd, "e1", .default_dir);
    try fs.createDir(cwd, "e2", .default_dir);
    try h.putFile("e2/k", "1");
    try testing.expectError(error.DirNotEmpty, fs.rename(cwd, "e1", cwd, "e2", true)); // ENOTEMPTY
    try testing.expectError(error.NotDir, fs.deleteDir(cwd, "s"));
    try testing.expectError(error.DirNotEmpty, fs.deleteDir(cwd, "e2"));
    try fs.deleteDir(cwd, "e1");
    try testing.expectError(error.FileNotFound, fs.access(cwd, "e1"));
}

test "triage fs: absolute paths ignore the directory handle, relative ones need a directory, dot-dot and links resolve" {
    var sim: Sim = undefined;
    newSim(&sim, 109);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("a/f", "1");
    const da = try fs.openDir(cwd, "a", .{});
    // "/top" is the root's, whatever directory the call is relative to.
    fs.closeFiles(&.{try fs.createFile(da, "/top", .{})});
    try testing.expect(h.readFile("top") != null);
    try testing.expect(h.readFile("a/top") == null);
    // A file handle is no directory: absolute paths still work, relative ones are ENOTDIR.
    const ff = try fs.openFile(cwd, "top", .{});
    const as_dir: Dir = .{ .handle = ff.handle };
    fs.closeFiles(&.{try fs.openFile(as_dir, "/a/f", .{})});
    try testing.expectError(error.NotDir, fs.openFile(as_dir, "f", .{}));
    // ".." is the parent, "." the directory itself, as the last or a middle component.
    try testing.expectError(error.PathAlreadyExists, fs.createDir(da, "..", .default_dir));
    try testing.expectEqual((try fs.statFile(cwd, "/", true)).inode, (try fs.statFile(da, "..", true)).inode);
    _ = try fs.statFile(cwd, "a/./f", true);
    try testing.expectError(error.PathAlreadyExists, fs.createDir(cwd, "a", .default_dir));
    try testing.expectError(error.BadPathName, fs.createDirPath(cwd, "", .default_dir));
    // An absolute link target is resolved from the root, wherever the link lives.
    try fs.symLink(cwd, "/top", "a/abs");
    _ = try fs.statFile(cwd, "a/abs", true);
    // Exactly 40 symbolic links are followed (Linux's MAXSYMLINKS); the 41st is ELOOP.
    try fs.symLink(cwd, "a/f", "l1");
    var name: [8]u8 = undefined;
    var prev: [8]u8 = undefined;
    for (2..42) |i| {
        const link = try std.fmt.bufPrint(&name, "l{d}", .{i});
        const target = try std.fmt.bufPrint(&prev, "l{d}", .{i - 1});
        try fs.symLink(cwd, target, link);
        if (i == 40) try testing.expectEqual(File.Kind.file, (try fs.statFile(cwd, "l40", true)).kind);
    }
    try testing.expectError(error.SymLinkLoop, fs.statFile(cwd, "l41", true));
}

test "triage fs: createDirPath skips dot, steps over dot-dot, reports created or existed; modes are stored" {
    var sim: Sim = undefined;
    newSim(&sim, 110);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try testing.expectEqual(Dir.CreatePathStatus.created, try fs.createDirPath(cwd, "p/./q", .default_dir));
    try testing.expectEqual(@as(usize, 1), (try fs.nodeAt(cwd, "p", true)).entries.count()); // no entry named "."
    try testing.expectEqual(Dir.CreatePathStatus.existed, try fs.createDirPath(cwd, "p/q", .default_dir));
    _ = try fs.createDirPath(cwd, "r/../s", .default_dir);
    try testing.expectEqual(@as(usize, 0), (try fs.nodeAt(cwd, "r", true)).entries.count()); // no entry named ".."
    _ = try fs.statFile(cwd, "s", true); // "s" is the root's
    const perm: File.Permissions = @fromBackingInt(@intCast(0o750));
    try fs.createDir(cwd, "pd", perm);
    try testing.expectEqual(perm, (try fs.statFile(cwd, "pd", true)).permissions);
    _ = try fs.createDirPath(cwd, "pp/qq", perm);
    try testing.expectEqual(perm, (try fs.statFile(cwd, "pp/qq", true)).permissions);
    fs.closeFiles(&.{try fs.createFile(cwd, "pf", .{ .permissions = perm })});
    try testing.expectEqual(perm, (try fs.statFile(cwd, "pf", true)).permissions);
    try testing.expectError(error.IsDir, fs.createFile(cwd, "pd", .{}));
}

test "triage fs: open modes, directories and read/write intent" {
    var sim: Sim = undefined;
    newSim(&sim, 111);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("d/f", "hello");
    try testing.expectError(error.IsDir, fs.openFile(cwd, "d", .{ .allow_directory = false }));
    try testing.expectError(error.IsDir, fs.openFile(cwd, "d", .{ .mode = .read_write, .allow_directory = true }));
    const dh = try fs.openFile(cwd, "d", .{}); // read-only directory handle
    var rb: [4]u8 = undefined;
    try testing.expectError(error.IsDir, fs.readAt(dh, &[_][]u8{&rb}, 0));
    try testing.expectError(error.NotOpenForWriting, fs.writeAtFile(dh, "", &[_][]const u8{"x"}, 1, 0));
    const ro = try fs.openFile(cwd, "d/f", .{});
    try testing.expectError(error.NotOpenForWriting, fs.writeAtFile(ro, "", &[_][]const u8{"x"}, 1, 0));
    try testing.expectError(error.AccessDenied, fs.setLength(ro, 1));
    try testing.expectEqual(@as(usize, 4), try fs.readAt(ro, &[_][]u8{&rb}, 0));
    const wo = try fs.openFile(cwd, "d/f", .{ .mode = .write_only });
    try testing.expectError(error.NotOpenForReading, fs.readAt(wo, &[_][]u8{&rb}, 0));
    try testing.expectEqual(@as(usize, 1), try fs.writeAtFile(wo, "", &[_][]const u8{"J"}, 1, 0));
    // A closed handle is gone.
    fs.closeFiles(&.{wo});
    try testing.expectError(error.AccessDenied, fs.stat(wo));
    try testing.expectEqualStrings("Jello", h.readFile("d/f").?);
}

test "triage fs: a one-shot disk error on read or sync is reported once" {
    var sim: Sim = undefined;
    newSim(&sim, 112);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    try h.putFile("f", "hello");
    const f = try fs.openFile(Dir.cwd(), "f", .{ .mode = .read_write });
    var rb: [5]u8 = undefined;
    sim.applyFault(.{ .disk_error = .{ .host = h.id, .op = .read } });
    try testing.expectError(error.InputOutput, fs.readAt(f, &[_][]u8{&rb}, 0));
    try testing.expectEqual(@as(usize, 5), try fs.readAt(f, &[_][]u8{&rb}, 0));
    sim.applyFault(.{ .disk_error = .{ .host = h.id, .op = .sync } });
    try testing.expectError(error.InputOutput, fs.sync(f));
    try fs.sync(f);
}

test "triage fs: the capacity is spent by growth only, and a write that does not fit is cut at the limit" {
    var sim: Sim = undefined;
    newSim(&sim, 113);
    defer sim.deinit();
    const h = try sim.addHost(.{ .disk_bytes = 64 });
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("full", &(@as([64]u8, @splat('f'))));
    const full = try fs.openFile(cwd, "full", .{ .mode = .read_write });
    // On a full disk an overwrite is still fine; growth is not.
    try testing.expectEqual(@as(usize, 10), try fs.writeAtFile(full, "", &[_][]const u8{"0123456789"}, 1, 0));
    try testing.expectError(error.NoSpaceLeft, fs.writeAtFile(full, "", &[_][]const u8{"x"}, 1, 64));
    try fs.setLength(full, 0);
    try testing.expectEqual(@as(u64, 0), fs.used_bytes);
    // 10 bytes are stored; 100 more at offset 10 fit for 54 (64 - 10).
    try fs.setLength(full, 10);
    const got = try fs.writeAtFile(full, "", &[_][]const u8{&(@as([100]u8, @splat('n')))}, 1, 10);
    try testing.expectEqual(@as(usize, 54), got);
    try testing.expectEqual(@as(usize, 64), h.readFile("full").?.len);
    // setLength may grow by exactly what is left, and not by one more.
    var sim2: Sim = undefined;
    newSim(&sim2, 114);
    defer sim2.deinit();
    const h2 = try sim2.addHost(.{ .disk_bytes = 64 });
    const e = try h2.fs.createFile(cwd, "e", .{});
    try h2.fs.setLength(e, 64);
    try testing.expectError(error.FileTooBig, h2.fs.setLength(e, 65));
    try testing.expectEqual(@as(u64, 64), try h2.fs.length(e));
}

test "triage fs: seek and streaming reads follow the file position" {
    var sim: Sim = undefined;
    newSim(&sim, 115);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    try h.putFile("s", "abcdef");
    const f = try fs.openFile(Dir.cwd(), "s", .{});
    var b: [2]u8 = undefined;
    try fs.seekTo(f, 2);
    try testing.expectEqual(@as(usize, 2), try fs.readStreaming(f, &[_][]u8{&b}));
    try testing.expectEqualStrings("cd", &b);
    try testing.expectEqual(@as(usize, 2), try fs.readStreaming(f, &[_][]u8{&b}));
    try testing.expectEqualStrings("ef", &b);
    try fs.seekBy(f, -4); // 6 - 4
    try testing.expectEqual(@as(usize, 2), try fs.readStreaming(f, &[_][]u8{&b}));
    try testing.expectEqualStrings("cd", &b);
    try fs.seekTo(f, 3);
    try fs.seekBy(f, -3); // exactly the start
    try testing.expectEqual(@as(usize, 2), try fs.readStreaming(f, &[_][]u8{&b}));
    try testing.expectEqualStrings("ab", &b);
    try testing.expectError(error.Unseekable, fs.seekBy(f, -3)); // before it
    // At the end, a read into a buffer is end-of-stream, a read of nothing is 0.
    try fs.seekTo(f, 6);
    try testing.expectError(error.EndOfStream, fs.readStreaming(f, &[_][]u8{&b}));
    try testing.expectEqual(@as(usize, 0), try fs.readStreaming(f, &[_][]u8{&.{}}));
    // Streaming writes continue where the last one ended.
    const w = try fs.createFile(Dir.cwd(), "w", .{ .read = true });
    try testing.expectEqual(@as(usize, 2), try fs.writeStreaming(w, "", &[_][]const u8{"ab"}, 1));
    try testing.expectEqual(@as(usize, 2), try fs.writeStreaming(w, "", &[_][]const u8{"cd"}, 1));
    try testing.expectEqualStrings("abcd", h.readFile("w").?);
}

test "triage fs: the console keeps the first 64 KiB of what a host prints and still reports every byte written" {
    var sim: Sim = undefined;
    newSim(&sim, 116);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const chunk = try testing.allocator.alloc(u8, 60_000);
    defer testing.allocator.free(chunk);
    @memset(chunk, 'c');
    try testing.expectEqual(@as(usize, 60_000), try h.fs.writeStreaming(File.stdout(), "", &[_][]const u8{chunk}, 1));
    try testing.expectEqual(@as(usize, 10_000), try h.fs.writeStreaming(File.stderr(), "", &[_][]const u8{chunk[0..10_000]}, 1));
    try testing.expectEqual(@as(usize, 65_536), h.console().len);
    // Once it is full, a header is counted as written but kept no more than data is.
    try testing.expectEqual(@as(usize, 10_000), try h.fs.writeStreaming(File.stdout(), chunk[0..10_000], &.{}, 0));
    try testing.expectEqual(@as(usize, 65_536), h.console().len);
}

test "triage fs: a directory sync under journal durability commits every name on the host" {
    for (0..30) |seed| {
        var sim: Sim = undefined;
        sim.init(testing.allocator, .{ .seed = seed, .stack_size = 512 * 1024, .fs = .{ .durability = .journal } });
        defer sim.deinit();
        const h = try sim.addHost(.{});
        const fs = &h.fs;
        const cwd = Dir.cwd();
        try h.putFile("a/k", "1");
        fs.closeFiles(&.{try fs.createFile(cwd, "a/g", .{})}); // a name in "a", journaled
        const root = try fs.openDir(cwd, ".", .{});
        try fs.sync(asFile(root)); // sync of the ROOT: ext4-like, it carries everything
        sim.crash(h);
        try testing.expect(h.readFile("a/g") != null);
    }
}

test "triage fs: links, link text and real paths" {
    var sim: Sim = undefined;
    newSim(&sim, 117);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("x", "1");
    try h.putFile("top.txt", "t");
    try h.putFile("a/f", "1");
    // A name for a file that has none left is ENOENT.
    const open_x = try fs.openFile(cwd, "x", .{});
    try fs.deleteFile(cwd, "x");
    try testing.expectError(error.FileNotFound, fs.fileHardLink(open_x, cwd, "y"));
    try testing.expectError(error.FileNotFound, fs.symLink(cwd, "", "empty"));
    // readlink truncates to the buffer, as POSIX does.
    try fs.symLink(cwd, "abcd", "ln");
    var small: [2]u8 = undefined;
    try testing.expectEqual(@as(usize, 2), try fs.readLink(cwd, "ln", &small));
    try testing.expectEqualStrings("ab", &small);
    // realpath of directories reached by "." and "..", and of a file in the root.
    var out: [4096]u8 = undefined;
    var n = try fs.realPath(cwd, "a/..", &out);
    try testing.expectEqualStrings("/", out[0..n]);
    n = try fs.realPath(cwd, ".", &out);
    try testing.expectEqualStrings("/", out[0..n]);
    n = try fs.realPath(cwd, "top.txt", &out);
    try testing.expectEqualStrings("/top.txt", out[0..n]);
    n = try fs.realPath(cwd, "a", &out);
    try testing.expectEqualStrings("/a", out[0..n]);
    // The path of an open directory handle, the root included.
    const root = try fs.openDir(cwd, ".", .{});
    n = try fs.fileRealPath(asFile(root), &out);
    try testing.expectEqualStrings("/", out[0..n]);
    // Very deep trees: the path comes out whole or as NameTooLong, never as a crash.
    var deep: std.ArrayList(u8) = .empty;
    defer deep.deinit(testing.allocator);
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(testing.allocator);
    for (0..65) |i| {
        if (i > 0) try deep.append(testing.allocator, '/');
        try deep.append(testing.allocator, 'd');
        try want.appendSlice(testing.allocator, "/d");
    }
    _ = try fs.createDirPath(cwd, deep.items, .default_dir);
    if (fs.realPath(cwd, deep.items, &out)) |len| {
        try testing.expectEqualStrings(want.items, out[0..len]);
    } else |err| try testing.expectEqual(error.NameTooLong, err);
}

test "triage fs: listing reports each entry's inode and kind, restarts from the top and frees its names" {
    var sim: Sim = undefined;
    newSim(&sim, 118);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("a/f", "1");
    try fs.createDir(cwd, "a/sub", .default_dir);
    try fs.symLink(cwd, "f", "a/ln");
    const d = try fs.openDir(cwd, "a", .{});
    var rbuf: [Dir.Reader.min_buffer_len]u8 align(@alignOf(usize)) = undefined;
    var rd = Dir.Reader.init(d, &rbuf);
    var one: [1]Dir.Entry = undefined;
    try testing.expectEqual(@as(usize, 1), try fs.read(&rd, &one)); // half-read
    rd.state = .reset; // rewind
    var all: [8]Dir.Entry = undefined;
    const n = try fs.read(&rd, &all);
    try testing.expectEqual(@as(usize, 3), n);
    for (all[0..n]) |e| {
        var pb: [32]u8 = undefined;
        const path = try std.fmt.bufPrint(&pb, "a/{s}", .{e.name});
        const st = try fs.statFile(cwd, path, false);
        try testing.expectEqual(st.inode, e.inode);
        try testing.expectEqual(st.kind, e.kind);
    }
    try testing.expectEqual(@as(usize, 0), try fs.read(&rd, &all)); // finished stays finished
    // A directory closed in the middle of a listing releases its names.
    const d2 = try fs.openDir(cwd, "a", .{});
    var rd2 = Dir.Reader.init(d2, &rbuf);
    try testing.expectEqual(@as(usize, 1), try fs.read(&rd2, &one));
    fs.closeDirs(&.{d2});
}

test "triage fs: file locks convert, release exactly once and downgrade" {
    var sim: Sim = undefined;
    newSim(&sim, 119);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    const fs = &h.fs;
    const cwd = Dir.cwd();
    try h.putFile("lock", "");
    const a = try fs.openFile(cwd, "lock", .{});
    const b = try fs.openFile(cwd, "lock", .{});
    const c = try fs.openFile(cwd, "lock", .{});
    // flock converts: the only holder may turn its shared lock into an exclusive one.
    try fs.acquireLock(a, .shared, false);
    try fs.acquireLock(a, .exclusive, false);
    try testing.expectError(error.WouldBlock, fs.acquireLock(b, .shared, false));
    fs.unlock(a);
    fs.unlock(a); // a second unlock changes nothing
    try fs.acquireLock(b, .shared, false);
    fs.unlock(b);
    try fs.acquireLock(c, .exclusive, false); // nothing is left held
    fs.unlock(c);
    // Downgrading a handle that holds no lock does not give it one.
    fs.downgrade(a);
    try fs.acquireLock(b, .exclusive, false);
    fs.unlock(b);
    // exclusive -> shared: others may share, nobody may take it exclusively, and unlock frees it.
    try fs.acquireLock(a, .exclusive, false);
    fs.downgrade(a);
    try fs.acquireLock(b, .shared, false);
    fs.unlock(b);
    try testing.expectError(error.WouldBlock, fs.acquireLock(c, .exclusive, false));
    fs.unlock(a);
    try fs.acquireLock(c, .exclusive, false);
    // Locks taken when opening, and given back when that fails.
    try testing.expectError(error.WouldBlock, fs.openFile(cwd, "lock", .{ .lock = .shared, .lock_nonblocking = true }));
    try testing.expectError(error.WouldBlock, fs.createFile(cwd, "lock", .{ .lock = .exclusive, .lock_nonblocking = true, .truncate = false }));
    try testing.expectEqual(@as(u32, 3), fs.open.count()); // a, b, c: the failed opens left no handle behind
    fs.unlock(c);
    const d = try fs.openFile(cwd, "lock", .{ .lock = .exclusive, .lock_nonblocking = true });
    try testing.expectError(error.WouldBlock, fs.acquireLock(a, .shared, false));
    fs.closeFiles(&.{d});
    const e = try fs.createFile(cwd, "lock", .{ .lock = .exclusive, .lock_nonblocking = true, .truncate = false });
    try testing.expectError(error.WouldBlock, fs.acquireLock(a, .shared, false));
    fs.closeFiles(&.{e});
    try fs.acquireLock(a, .shared, false);
}

const Gate = struct { held: bool = false, down_at: i96 = -1, got: [2]i96 = .{ -1, -1 } };

fn dgHolder(io: Io, g: *Gate) !void {
    var a = try Dir.cwd().openFile(io, "lock", .{});
    defer a.close(io);
    try a.lock(io, .exclusive);
    g.held = true;
    try io.sleep(.fromMilliseconds(5), .awake);
    g.down_at = Io.Timestamp.now(io, .awake).nanoseconds;
    try a.downgradeLock(io);
    try io.sleep(.fromMilliseconds(50), .awake);
}

fn dgWaiter(io: Io, g: *Gate, i: usize) !void {
    var a = try Dir.cwd().openFile(io, "lock", .{});
    defer a.close(io);
    while (!g.held) try io.sleep(.fromMilliseconds(1), .awake);
    try a.lock(io, .shared);
    g.got[i] = Io.Timestamp.now(io, .awake).nanoseconds;
    try io.sleep(.fromMilliseconds(20), .awake); // keep the lock: the other waiter must not depend on this close
}

test "triage fs: downgrading an exclusive lock wakes every task waiting for a shared one at that instant" {
    var sim: Sim = undefined;
    newSim(&sim, 120);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.putFile("lock", "");
    var g: Gate = .{};
    try h.spawn(dgHolder, .{ h.io(), &g });
    try h.spawn(dgWaiter, .{ h.io(), &g, @as(usize, 0) });
    try h.spawn(dgWaiter, .{ h.io(), &g, @as(usize, 1) });
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expect(g.down_at > 0);
    try testing.expectEqual(g.down_at, g.got[0]);
    try testing.expectEqual(g.down_at, g.got[1]);
}

fn cancelWorker(io: Io, log: *?anyerror) void {
    Io.Timeout.sleep(.none, io) catch {};
    io.recancel(); // the request is pending again: the next cancelation point must see it
    Dir.cwd().access(io, "nothing", .{}) catch |err| {
        log.* = err;
    };
}

fn cancelParent(io: Io, log: *?anyerror) !void {
    var f = io.async(cancelWorker, .{ io, log });
    try io.sleep(.fromSeconds(1), .awake);
    f.cancel(io);
}

test "triage fs: a file system call is a cancelation point" {
    var sim: Sim = undefined;
    newSim(&sim, 121);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var log: ?anyerror = null;
    try h.spawn(cancelParent, .{ h.io(), &log });
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);
    try testing.expectEqual(@as(?anyerror, error.Canceled), log);
}

fn atomicMakePath(io: Io) !void {
    var af = try Dir.cwd().createFileAtomic(io, "n1/n2/file", .{ .make_path = true, .replace = true });
    defer af.deinit(io);
    try af.file.writePositionalAll(io, "hi", 0);
    try af.replace(io);
}

fn atomicCollide(io: Io, failed: *bool) !void {
    var af = Dir.cwd().createFileAtomic(io, "sub/target", .{}) catch {
        failed.* = true;
        return;
    };
    af.deinit(io);
}

test "triage fs: createFileAtomic makes missing directories on request, and never reuses an existing temporary name" {
    var sim: Sim = undefined;
    newSim(&sim, 122);
    defer sim.deinit();
    const h = try sim.addHost(.{});
    try h.spawn(atomicMakePath, .{h.io()});
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expectEqualStrings("hi", h.readFile("n1/n2/file").?);
    try testing.expectEqual(@as(u32, 0), h.fs.open.count());

    // The temporary name is drawn from the host's disk stream: plant a file under the next draw.
    var p = h.fs.prng;
    const tmp = std.fmt.hex(p.next());
    var pb: [64]u8 = undefined;
    const planted = try std.fmt.bufPrint(&pb, "sub/{s}", .{&tmp});
    try h.putFile(planted, "precious");
    var failed = false;
    try h.spawn(atomicCollide, .{ h.io(), &failed });
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);
    try testing.expectEqual(@as(?anyerror, null), h.failure);
    try testing.expect(failed); // O_EXCL: the name is taken
    try testing.expectEqualStrings("precious", h.readFile(planted).?); // and the file it names is untouched
    try testing.expectEqual(@as(u32, 0), h.fs.open.count()); // the directory opened for it is closed again
}

// ── simio triage 2026-12-16 (search group) ──────────────────────────────────

const TwoHosts = struct {
    seen_seed: u64 = 0,
    fail_setup: bool = false,
    skew: i64 = 0,
    delay: u64 = 0,
    down01: bool = true,
    down10: bool = true,
};

fn twoHostsSetup(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    const c: *TwoHosts = @ptrCast(@alignCast(ctx.?));
    c.seen_seed = sim.opts.seed;
    if (c.fail_setup) return error.SetupBroke;
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
}

fn twoHostsFinal(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    const c: *TwoHosts = @ptrCast(@alignCast(ctx.?));
    c.skew = sim.hosts.items[1].clock_skew_ns;
    c.delay = sim.net.edges.items[0].dir[0].delay_ns;
    c.down01 = !sim.net.edges.items[0].dir[0].up;
    c.down10 = !sim.net.edges.items[0].dir[1].up;
}

fn twoHostsCase(c: *TwoHosts) search.Case {
    return .{ .setup = twoHostsSetup, .final = twoHostsFinal, .ctx = c, .duration_ns = 10 * ns_per_ms };
}

test "triage search: a run simulates under the case's seed, and a replayed schedule is applied in the direction and unit it names" {
    var c: TwoHosts = .{};
    var case = twoHostsCase(&c);
    case.seed = 12345;
    var g = try search.run(testing.allocator, case, .{});
    g.deinit();
    try testing.expectEqual(@as(u64, 12345), c.seen_seed);

    // One event of each kind that carries a direction or a tick count; tick = 1000 ns.
    const events = [_]search.TraceEvent{
        .{ .time = 1, .kind = .{ .net = .{ .link_down = .{ .a = 0, .b = 1 } } } },
        .{ .time = 2, .kind = .{ .net = .{ .clock_jump = .{ .node = 1, .delta = 3 } } } },
        .{ .time = 3, .kind = .{ .net = .{ .delay_once = .{ .a = 0, .b = 1, .extra = 7 } } } },
    };
    const r = try search.replay(testing.allocator, case, &events, 1000);
    try testing.expectEqual(@as(?search.Violation, null), r.violation);
    try testing.expectEqual(@as(i64, 3000), c.skew); // 3 ticks of 1 us
    try testing.expectEqual(@as(u64, 7000), c.delay); // 7 ticks of 1 us, on 0 -> 1
    try testing.expect(c.down01 and !c.down10); // only the direction 0 -> 1
}

const Counts = struct { events: usize = 0, io: usize = 0, rot: usize = 0, ops: [3]usize = @splat(0), max_per_seed: usize = 0, sorted: bool = true, tie_disk_before_net: usize = 0, ties: usize = 0, rev_link: bool = false, link_ok: bool = true };

fn countSeeds(cfg: search.FaultConfig, seeds: usize) !Counts {
    var c: TwoHosts = .{};
    var out: Counts = .{};
    for (0..seeds) |seed| {
        var case = twoHostsCase(&c);
        case.seed = seed;
        var g = try search.run(testing.allocator, case, cfg);
        defer g.deinit();
        var n: usize = 0;
        var prev: ?search.TraceEvent = null;
        for (g.trace.events) |ev| {
            if (prev) |p| {
                if (p.time > ev.time) out.sorted = false;
                if (p.time == ev.time) {
                    out.ties += 1;
                    if (p.kind == .disk and ev.kind == .net) out.tie_disk_before_net += 1;
                }
            }
            prev = ev;
            switch (ev.kind) {
                .disk => |d| {
                    n += 1;
                    switch (d) {
                        .bit_rot => out.rot += 1,
                        .io_error => |e| {
                            out.io += 1;
                            out.ops[@backingInt(e.op)] += 1;
                        },
                    }
                },
                .net => |k| switch (k) {
                    .link_down, .link_up, .drop_once, .dup_once => |l| {
                        if (l.a == 1 and l.b == 0) out.rev_link = true;
                        if (l.a > 1 or l.b > 1) out.link_ok = false;
                    },
                    .delay_once => |l| {
                        if (l.a == 1 and l.b == 0) out.rev_link = true;
                        if (l.a > 1 or l.b > 1) out.link_ok = false;
                    },
                    else => {},
                },
            }
        }
        out.events += n;
        out.max_per_seed = @max(out.max_per_seed, n);
    }
    return out;
}

test "triage search: disk faults are drawn per the config: kinds, count bound, one-in-four rot, three ops, time order" {
    // io errors alone (rot off) are still faults.
    var c = try countSeeds(.{ .disk = .{ .max_events = 50, .io_errors = true, .bit_rot = false } }, 20);
    try testing.expect(c.events > 0 and c.rot == 0 and c.io == c.events);
    // rot alone.
    c = try countSeeds(.{ .disk = .{ .max_events = 50, .io_errors = false, .bit_rot = true } }, 20);
    try testing.expect(c.events > 0 and c.io == 0);
    // `max_events` is an inclusive bound: a bound of 1 gives 0 or 1 events, and sometimes 1.
    c = try countSeeds(.{ .disk = .{ .max_events = 1 } }, 40);
    try testing.expectEqual(@as(usize, 1), c.max_per_seed);
    try testing.expect(c.events > 0);
    // Both kinds on: about a quarter rot, io errors split evenly across read, write, sync.
    c = try countSeeds(.{ .disk = .{ .max_events = 1000 } }, 10);
    try testing.expect(c.events > 2000);
    const total: f64 = @floatFromInt(c.events);
    const rot_share = @as(f64, @floatFromInt(c.rot)) / total;
    try testing.expect(rot_share > 0.20 and rot_share < 0.30);
    for (c.ops) |k| {
        const share = @as(f64, @floatFromInt(k)) / @as(f64, @floatFromInt(c.io));
        try testing.expect(share > 0.28 and share < 0.39);
    }
    // The schedule is in time order; at one tick the network's faults, drawn first, stay first.
    try testing.expect(c.sorted);
    try testing.expect(c.ties > 0);
    try testing.expectEqual(@as(usize, 0), c.tie_disk_before_net);
    // Faults on a link name both of its directions, and only its hosts.
    try testing.expect(c.link_ok);
    c = try countSeeds(.{}, 40);
    try testing.expect(c.rev_link and c.link_ok);
}

fn boomSetup(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    const c: *TwoHosts = @ptrCast(@alignCast(ctx.?));
    if (c.fail_setup) return error.SetupBroke;
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    try a.spawn(boomTask, .{});
}

fn boomTask() !void {
    return error.Boom;
}

test "triage search: findFailing covers a one-seed range, none for an empty one; shrink keeps events whose replay cannot run" {
    var c: TwoHosts = .{};
    const case: search.Case = .{ .setup = boomSetup, .ctx = &c, .duration_ns = 10 * ns_per_ms };
    try testing.expect(try search.findFailing(testing.allocator, case, .{}, 5, 4) == null);
    var f = (try search.findFailing(testing.allocator, case, .{}, 5, 5)).?;
    defer f.deinit();
    try testing.expectEqual(@as(u64, 5), f.case.seed);
    try testing.expectEqual(error.Boom, f.violation.err);
    // With a schedule to shrink: a replay that cannot even be set up does not reproduce the failure,
    // so no event can be dropped.
    var withfaults = (try search.findFailing(testing.allocator, case, .{ .schedule = .{ .horizon = 30_000 }, .disk = .{ .max_events = 30 } }, 1, 1)).?;
    defer withfaults.deinit();
    try testing.expect(withfaults.trace.events.len > 0);
    c.fail_setup = true;
    var s = try search.shrink(testing.allocator, &withfaults);
    defer s.deinit();
    try testing.expectEqual(withfaults.trace.events.len, s.before);
    try testing.expectEqual(s.before, s.after);
}

test "triage search: a subset of a trace owns its partition cuts" {
    const gpa = testing.allocator;
    const cut = try gpa.dupe(netsim.NodeId, &.{ 1, 2, 3 });
    const events = [_]search.TraceEvent{
        .{ .time = 1, .kind = .{ .net = .{ .partition = .{ .id = 9, .cut = cut } } } },
    };
    var sub = try search.Trace.subset(gpa, &events, &.{0});
    defer sub.deinit();
    gpa.free(cut); // the source is gone; the copy must stand on its own
    try testing.expectEqualSlices(netsim.NodeId, &.{ 1, 2, 3 }, sub.events[0].kind.net.partition.cut);
}

const Flaky = struct { runs: usize = 0 };

fn flakySetup(sim: *Sim, ctx: ?*anyopaque) anyerror!void {
    const c: *Flaky = @ptrCast(@alignCast(ctx.?));
    c.runs += 1;
    const h = try sim.addHost(.{});
    try h.spawn(flakyTask, .{ h.io(), c.runs });
}

fn flakyTask(io: Io, run: usize) !void {
    // Only the first run waits for something that never comes: the code reads state simio does not control.
    if (run == 1) {
        var m: Io.Mutex = .init;
        m.lockUncancelable(io);
        m.lockUncancelable(io); // never returns: the task is blocked for good
    }
}

test "triage search: checkDeterminism reports runs that end differently" {
    var c: Flaky = .{};
    const case: search.Case = .{ .setup = flakySetup, .ctx = &c, .duration_ns = 10 * ns_per_ms };
    const quiet: search.FaultConfig = .{ .schedule = .{ .max_events = 0, .horizon = 100 } };
    try testing.expectError(error.Nondeterministic, search.checkDeterminism(testing.allocator, case, quiet));
}
