// SPDX-License-Identifier: MIT

//! Test runner that gives `std.testing.io` a second implementation: lalinsky/zio
//! (stackful coroutines on several OS threads with work stealing) instead of
//! `std.Io.Threaded`. `lane.sh setup` copies this file beside the zio sources
//! and makes the std overlay it needs (overlay.py). Run the binary directly; no
//! `--listen`. README.md here says how to read the verdicts.
//!
//!   LANE_TASK=1            run each test inside a spawned task, which can move
//!                          between OS threads; default: the main executor
//!   LANE_THREADS=1         run the body of every std.Thread the test starts as a task:
//!                          zio refuses some waits on a thread it did not start
//!   LANE_EXECUTORS=n       default 4; LANE_MS=n  per-test limit, default 20000
//!   LANE_TESTS=a,b         substrings of test names; LANE_SKIP=a,b the opposite

const builtin = @import("builtin");
const std = @import("std");
const testing = std.testing;
const zio = @import("zio/zio.zig");
const iocheck = @import("iocheck.zig");

pub const std_options: std.Options = .{ .logFn = log };
pub const zio_options: zio.Options = .{ .scheduling = .work_stealing, .debug_cancel = true };

// `testing.io` must be comptime-known, so it points at these, filled at start.
var rt: zio.Runtime = undefined;
var io_table: std.Io.VTable = undefined;
/// Read by the overlay's `std.testing` and `std.Io.Threaded`.
pub const testing_io: std.Io = .{ .userdata = @ptrCast(&rt), .vtable = &io_table };

extern "c" fn pthread_tryjoin_np(std.c.pthread_t, ?*?*anyopaque) c_int;

/// `std.Thread.join` of the overlay: polls, so the executor goes on running tasks.
pub fn laneJoin(handle: std.c.pthread_t) void {
    const old = testing_io.swapCancelProtection(.blocked);
    defer _ = testing_io.swapCancelProtection(old);
    while (pthread_tryjoin_np(handle, null) == @backingInt(std.c.E.BUSY))
        testing_io.sleep(.fromMilliseconds(1), .awake) catch {};
}

var threads_as_tasks = false;

/// What an OS thread of the tests runs (the overlay's `std.Thread.spawn`): with
/// LANE_THREADS=1 its body becomes a task and the thread only waits for it. zio's
/// own threads keep theirs.
pub fn laneThread(comptime callFn: anytype, comptime f: anytype, args: anytype) ?*anyopaque {
    const ours = comptime std.mem.find(u8, @typeName(@TypeOf(args)), "zio.") == null;
    if (ours and threads_as_tasks) {
        const body = struct {
            fn run(a: @TypeOf(args)) void {
                _ = callFn(f, a);
            }
        }.run;
        var h = rt.spawn(body, .{args}) catch |e| std.debug.panic("zio spawn: {t}", .{e});
        h.join();
        return null;
    }
    return callFn(f, args);
}

var fba_buffer: [8192]u8 = undefined;
var fba: std.heap.FixedBufferAllocator = .init(&fba_buffer);

const Config = struct { in_task: bool, threads: bool, executors: u8, limit_ms: u32 };

pub fn main(init: std.process.Init.Minimal) void {
    const env = init.environ;
    const filter = env.getPosix("LANE_TESTS") orelse "";
    const skip_filter = env.getPosix("LANE_SKIP") orelse "";
    const config: Config = .{
        .in_task = std.mem.eql(u8, env.getPosix("LANE_TASK") orelse "0", "1"),
        .threads = std.mem.eql(u8, env.getPosix("LANE_THREADS") orelse "0", "1"),
        .executors = std.fmt.parseInt(u8, env.getPosix("LANE_EXECUTORS") orelse "4", 10) catch 4,
        .limit_ms = std.fmt.parseInt(u32, env.getPosix("LANE_MS") orelse "20000", 10) catch 20000,
    };
    const args = init.args.toSlice(fba.allocator()) catch @panic("args");
    for (args[1..]) |arg| if (std.mem.startsWith(u8, arg, "--seed=")) {
        testing.random_seed = std.fmt.parseUnsigned(u32, arg["--seed=".len..], 0) catch 0;
    };

    const list = builtin.test_functions;
    var ok: usize = 0;
    var skip: usize = 0;
    var bad: usize = 0;
    for (list, 0..) |t, i| {
        if (filter.len != 0 and !selected(filter, t.name)) continue;
        if (skip_filter.len != 0 and selected(skip_filter, t.name)) continue;
        std.debug.print("{d}/{d} {s}...", .{ i + 1, list.len, t.name });
        const verdict = runOne(t.func, init, config);
        switch (verdict) {
            .ok => ok += 1,
            .skip => skip += 1,
            else => bad += 1,
        }
        switch (verdict) {
            .ok, .skip => std.debug.print("{t}\n", .{verdict}),
            else => std.debug.print("\nBAD {t} {s}\n", .{ verdict, t.name }),
        }
    }
    std.debug.print("LANE passed={d} skipped={d} bad={d}\n", .{ ok, skip, bad });
    if (bad != 0) std.process.exit(1);
}

const Verdict = enum(u8) { ok, skip, fail, leak, crash, hang };

/// One test in its own process, so a hang or a panic costs that test only.
fn runOne(func: *const fn () anyerror!void, init: std.process.Init.Minimal, config: Config) Verdict {
    const pid = std.c.fork();
    if (pid == 0) {
        _ = std.c.setpgid(0, 0);
        std.process.exit(@backingInt(child(func, init, config)));
    }
    var status: c_int = 0;
    var waited: u32 = 0;
    while (std.c.waitpid(pid, &status, 1) == 0) : (waited += 1) {
        if (waited > config.limit_ms) {
            _ = std.c.kill(-pid, .KILL);
            _ = std.c.waitpid(pid, &status, 0);
            return .hang;
        }
        _ = std.c.nanosleep(&.{ .sec = 0, .nsec = 1_000_000 }, null);
    }
    _ = std.c.kill(-pid, .KILL);
    const st: u32 = @bitCast(status);
    if (st & 0x7f != 0) return .crash;
    const code: u8 = @intCast((st >> 8) & 0xff);
    return if (code <= @backingInt(Verdict.leak)) @fromBackingInt(code) else .crash;
}

fn call(func: *const fn () anyerror!void) anyerror!void {
    return func();
}

fn child(func: *const fn () anyerror!void, init: std.process.Init.Minimal, config: Config) Verdict {
    testing.allocator_instance = .init(std.heap.page_allocator, .{ .canary = 0xc3a701ba, .check_write_after_free = true });
    testing.io_instance = .init(testing.allocator, .{ .argv0 = .init(init.args), .environ = init.environ });
    testing.log_level = .warn;
    testing.environ = init.environ;
    rt.initStatic(std.heap.smp_allocator, .{ .executors = .exact(config.executors) }) catch |e| std.debug.panic("zio init: {t}", .{e});
    io_table = iocheck.wrap(rt.io().vtable);
    threads_as_tasks = config.threads;
    const result = if (config.in_task) blk: {
        var h = rt.spawn(call, .{func}) catch |e| std.debug.panic("zio spawn: {t}", .{e});
        break :blk h.join();
    } else func();
    const verdict: Verdict = if (result) |_| .ok else |err| if (err == error.SkipZigTest) .skip else blk: {
        std.debug.print("FAIL ({t})\n", .{err});
        if (@errorReturnTrace()) |trace| std.debug.dumpErrorReturnTrace(trace);
        break :blk .fail;
    };
    rt.deinit();
    if (testing.allocator_instance.deinit() != 0 and verdict == .ok) return .leak;
    return verdict;
}

fn selected(filter: []const u8, name: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, filter, ',');
    while (it.next()) |want| if (std.mem.find(u8, name, want) != null) return true;
    return false;
}

pub fn log(
    comptime level: std.log.Level,
    comptime scope: @EnumLiteral(),
    comptime format: []const u8,
    args: anytype,
) void {
    if (@backingInt(level) <= @backingInt(testing.log_level)) {
        std.debug.print("[" ++ @tagName(scope) ++ "] (" ++ @tagName(level) ++ "): " ++ format ++ "\n", args);
    }
}

/// `std.testing.fuzz` outside fuzz mode: the corpus, then an empty input.
pub fn fuzz(
    context: anytype,
    comptime testOne: fn (context: @TypeOf(context), *std.testing.Smith) anyerror!void,
    options: testing.FuzzInputOptions,
) anyerror!void {
    for (options.corpus) |input| {
        var smith: testing.Smith = .{ .in = input };
        try testOne(context, &smith);
    }
    var smith: testing.Smith = .{ .in = "" };
    try testOne(context, &smith);
}
