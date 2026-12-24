// SPDX-License-Identifier: MIT

//! Test only: a dispatcher whose handlers have threads of their own of which one runs at a time, or
//! the test does. Handlers give the baton back when they wait (`std.Io` futexes are the only way they
//! do), when they `pause`, and when they return, so a run is a function of the order in which the test
//! calls `step`.

const std = @import("std");
const http = @import("http");
const mux = http.mux;
const Word = std.atomic.Value(u32);

pub const Baton = struct {
    gpa: std.mem.Allocator,
    runners: std.ArrayList(*Runner) = .empty,
    /// Null: the test runs.
    current: ?*Runner = null,
    home: Word = .init(0),
    /// Refuses this many tasks first.
    full: u32 = 0,
    /// The owner waited for a handler that waits for the owner.
    stuck: bool = false,

    pub const Runner = struct {
        b: *Baton,
        thread: std.Thread = undefined,
        word: Word = .init(0),
        task: ?mux.Task = null,
        /// It sleeps until somebody wakes this word.
        waits_on: ?*const u32 = null,
        cancelable: bool = false,
        canceled: bool = false,
        quit: bool = false,

        fn main(r: *Runner) void {
            while (true) {
                take(&r.word);
                if (r.quit) return;
                r.task.?.func(r.task.?.ctx);
                r.task = null;
                give(&r.b.home);
            }
        }

        pub fn runnable(r: *const Runner) bool {
            return r.task != null and r.waits_on == null;
        }
    };

    pub fn deinit(b: *Baton) void {
        for (b.runners.items) |r| {
            std.debug.assert(r.task == null);
            r.quit = true;
            give(&r.word);
            r.thread.join();
            b.gpa.destroy(r);
        }
        b.runners.deinit(b.gpa);
    }

    fn give(w: *Word) void {
        w.store(1, .release);
        mux.Gate.futexIo().futexWake(u32, &w.raw, 1);
    }

    fn take(w: *Word) void {
        while (w.load(.acquire) == 0) mux.Gate.futexIo().futexWaitUncancelable(u32, &w.raw, 0);
        w.store(0, .monotonic);
    }

    pub fn dispatcher(b: *Baton) mux.Dispatcher {
        return .{ .ctx = b, .spawn = spawn, .io = .{ .userdata = b, .vtable = &table } };
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const b: *Baton = @ptrCast(@alignCast(ctx));
        if (b.full != 0) {
            b.full -= 1;
            return false;
        }
        for (b.runners.items) |r| if (r.task == null) {
            r.task = task;
            return true;
        };
        const r = b.gpa.create(Runner) catch return false;
        r.* = .{ .b = b, .task = task };
        b.runners.append(b.gpa, r) catch {
            b.gpa.destroy(r);
            return false;
        };
        r.thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, Runner.main, .{r}) catch {
            _ = b.runners.pop();
            b.gpa.destroy(r);
            return false;
        };
        return true;
    }

    /// For the test: lets `r` run until it waits, pauses or returns.
    pub fn step(b: *Baton, r: *Runner) void {
        std.debug.assert(b.current == null and r.runnable());
        b.current = r;
        give(&r.word);
        take(&b.home);
        b.current = null;
    }

    /// Every handler that can run does, once. False: none can.
    pub fn round(b: *Baton) bool {
        var any = false;
        // A handler that returns lets the owner start another, not here.
        for (b.runners.items) |r| if (r.runnable()) {
            b.step(r);
            any = true;
        };
        return any;
    }

    /// Ends the wait of a handler with `error.Canceled`.
    pub fn cancel(r: *Runner) bool {
        if (r.task == null or r.waits_on == null or !r.cancelable) return false;
        r.waits_on = null;
        r.canceled = true;
        return true;
    }

    /// For a handler: somebody else's turn.
    pub fn pause(b: *Baton) void {
        const r = b.current orelse return;
        give(&b.home);
        take(&r.word);
    }

    const table: std.Io.VTable = blk: {
        var t = std.Io.failing.vtable.*;
        t.futexWait = wait;
        t.futexWaitUncancelable = waitUncancelable;
        t.futexWake = wake;
        break :blk t;
    };

    fn wait(ctx: ?*anyopaque, ptr: *const u32, expected: u32, _: std.Io.Timeout) std.Io.Cancelable!void {
        const b: *Baton = @ptrCast(@alignCast(ctx));
        if (@atomicLoad(u32, ptr, .acquire) != expected) return;
        const r = b.current orelse return b.ownerWaits(ptr, expected);
        r.waits_on = ptr;
        r.cancelable = true;
        b.pause();
        if (!r.canceled) return;
        r.canceled = false;
        return error.Canceled;
    }

    fn waitUncancelable(ctx: ?*anyopaque, ptr: *const u32, expected: u32) void {
        const b: *Baton = @ptrCast(@alignCast(ctx));
        if (@atomicLoad(u32, ptr, .acquire) != expected) return;
        const r = b.current orelse return b.ownerWaits(ptr, expected);
        r.waits_on = ptr;
        r.cancelable = false;
        b.pause();
    }

    fn ownerWaits(b: *Baton, ptr: *const u32, expected: u32) void {
        while (@atomicLoad(u32, ptr, .acquire) == expected) {
            if (b.round()) continue;
            @panic("the owner waits, and no handler can run");
        }
    }

    fn wake(ctx: ?*anyopaque, ptr: *const u32, most: u32) void {
        const b: *Baton = @ptrCast(@alignCast(ctx));
        var left = most;
        for (b.runners.items) |r| {
            if (left == 0) return;
            if (r.waits_on != ptr) continue;
            r.waits_on = null;
            left -= 1;
        }
    }
};
