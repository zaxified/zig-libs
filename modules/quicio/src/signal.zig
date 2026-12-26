// SPDX-License-Identifier: MIT

//! How other threads reach a worker that may be asleep: a word with an eventfd behind it, the marks
//! of its connections, and its list of tasks. No sockets here.
//!
//! Whoever wants something leaves it first and calls `ring` last; the worker calls `take` first and
//! looks last. `ring`, `take` and `fallAsleep` each read and write one word, so they have an order,
//! and each way round the wish is seen: `ring` before `fallAsleep` keeps the worker awake, after it
//! `ring` finds it asleep and writes to the eventfd.

const std = @import("std");
const linux = std.os.linux;
const Value = std.atomic.Value;
const Allocator = std.mem.Allocator;

pub const Signal = struct {
    word: Value(u32) align(std.atomic.cache_line) = .init(0),
    fd: linux.fd_t,
    /// The worker's: how much was written to the eventfd, or is about to be, less what was read.
    owed: i64 = 0,

    const pending = 1;
    const asleep = 2;

    pub const Error = error{ SystemResources, ProcessFdQuotaExceeded, SystemFdQuotaExceeded, Unexpected };

    pub fn init() Error!Signal {
        const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        return switch (linux.errno(rc)) {
            .SUCCESS => .{ .fd = @intCast(rc) },
            .MFILE => error.ProcessFdQuotaExceeded,
            .NFILE => error.SystemFdQuotaExceeded,
            .NOMEM, .NODEV => error.SystemResources,
            else => error.Unexpected,
        };
    }

    pub fn deinit(s: *Signal) void {
        _ = linux.close(s.fd);
    }

    /// Any thread, also a signal handler. A system call only for a worker that sleeps.
    pub fn ring(s: *Signal) void {
        if (s.word.fetchOr(pending, .acq_rel) != asleep) return;
        const one: u64 = 1;
        // It cannot be full: one is written for each sleep.
        _ = linux.write(s.fd, std.mem.asBytes(&one), 8);
    }

    /// The worker, before it looks at what others left. It need not know what ended its sleep, or whether it slept.
    pub fn take(s: *Signal) void {
        // Whoever rang first after `fallAsleep` writes, once. It may not have come that far: then what it writes
        // ends the next sleep, and is read after that. If it stayed there no sleep would ever last.
        if (s.word.swap(0, .acq_rel) == asleep | pending) s.owed += 1;
        if (s.owed > 0) s.drain();
    }

    /// The worker, when it has nothing to do. False: somebody rang since `take`, look again.
    pub fn fallAsleep(s: *Signal) bool {
        return s.word.cmpxchgStrong(0, asleep, .acq_rel, .acquire) == null;
    }

    /// The worker: takes what was written to the eventfd, if anything was. `take` does it when it has to.
    pub fn drain(s: *Signal) void {
        var n: u64 = undefined;
        if (linux.errno(linux.read(s.fd, std.mem.asBytes(&n), 8)) == .SUCCESS) s.owed -= @intCast(n);
    }
};

/// Which connections of a worker asked for a turn, by slot. A mark outlives its connection: whoever has
/// the slot next gets a turn for nothing.
pub const Marks = struct {
    cells: []Cell,
    top: Value(u32) align(std.atomic.cache_line) = .init(none),

    const Cell = struct { marked: Value(bool), next: u32 };
    const none = std.math.maxInt(u32);

    pub fn init(gpa: Allocator, n: u32) Allocator.Error!Marks {
        const cells = try gpa.alloc(Cell, n);
        @memset(cells, .{ .marked = .init(false), .next = none });
        return .{ .cells = cells };
    }

    pub fn deinit(m: *Marks, gpa: Allocator) void {
        gpa.free(m.cells);
    }

    /// Any thread. True: the worker has to be rung. False: somebody marked it before, and rings.
    pub fn mark(m: *Marks, slot: u32) bool {
        const cell = &m.cells[slot];
        // What the caller has left for the connection comes before this in the order of the mark, and
        // the worker's `swap` after it.
        if (cell.marked.swap(true, .acq_rel)) return false;
        var top = m.top.load(.monotonic);
        while (true) {
            cell.next = top;
            top = m.top.cmpxchgWeak(top, slot, .release, .monotonic) orelse return true;
        }
    }

    pub const Iterator = struct {
        m: *Marks,
        at: u32,

        /// The mark is gone before the slot is returned, so what comes from now on marks it anew.
        pub fn next(it: *Iterator) ?u32 {
            if (it.at == none) return null;
            const slot = it.at;
            const cell = &it.m.cells[slot];
            it.at = cell.next;
            _ = cell.marked.swap(false, .acq_rel);
            return slot;
        }
    };

    /// The worker. All that are marked now; go on until null.
    pub fn takeAll(m: *Marks) Iterator {
        return .{ .m = m, .at = m.top.swap(none, .acquire) };
    }
};

/// Work for one worker's thread, in the memory of those who want it. `Task` has a field
/// `next: ?*Task`.
pub fn Tasks(comptime Task: type) type {
    return struct {
        top: Value(?*Task) align(std.atomic.cache_line) = .init(null),

        const Self = @This();
        /// Stands for "takes no more".
        var closed: Task = undefined;

        /// Any thread. False: the worker is gone, `task` was not taken and stays the caller's.
        pub fn push(t: *Self, task: *Task) bool {
            var top = t.top.load(.monotonic);
            while (true) {
                if (top == &closed) return false;
                task.next = top;
                top = t.top.cmpxchgWeak(top, task, .release, .monotonic) orelse return true;
            }
        }

        /// The worker. Those there are, the oldest first, linked by `next`.
        pub fn takeAll(t: *Self) ?*Task {
            return inOrder(t.top.swap(null, .acquire));
        }

        /// The worker, at the end: as `takeAll`, and from here on `push` is false.
        pub fn close(t: *Self) ?*Task {
            return inOrder(t.top.swap(&closed, .acquire));
        }

        fn inOrder(top: ?*Task) ?*Task {
            var newest = if (top == &closed) null else top;
            var oldest: ?*Task = null;
            while (newest) |x| {
                newest = x.next;
                x.next = oldest;
                oldest = x;
            }
            return oldest;
        }
    };
}

test {
    _ = @import("signal_test.zig");
}
