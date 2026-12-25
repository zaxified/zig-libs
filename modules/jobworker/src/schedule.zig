// SPDX-License-Identifier: MIT

//! Cron entries that enqueue a job once for each due time, also across a
//! restart. No clock and no thread: the caller passes the wall time in.
//!
//! The last due time of each entry is stored in the queue's own store under
//! `w/cron/<name>`. One firing is two durable steps: the job is enqueued with
//! the `unique_key` `cron/<name>/<due>`, then the state is written. A crash
//! between them finds the key held by the job and only writes the state.

const std = @import("std");
const jobqueue = @import("jobqueue");
const Allocator = std.mem.Allocator;
const Cron = jobqueue.Cron;
const Queue = jobqueue.Queue;
const JobId = jobqueue.JobId;

/// The most cron entries one worker takes.
pub const max_entries: usize = 1024;
/// The longest `CronEntry.name`.
pub const max_name_len: usize = 256;

/// What happens to the due times that passed while no worker was running.
pub const Missed = enum {
    /// One job, for the latest of them (the default).
    one,
    /// No job, unless the latest is less than `none_tolerance_ns` old.
    none,
    /// One job for each, oldest first, at most `CronEntry.max_catch_up`: of a
    /// longer backlog the newest are kept.
    all,
};

/// With `Missed.none` a due time this recent is not a missed one: the worker
/// was merely late.
pub const none_tolerance_ns: i64 = std.time.ns_per_min;

/// A wall clock found this far behind an entry's last due time was wrong
/// before: the entry starts anew from now. The old last due time is kept: once
/// the clock has passed it, the due times up to it are not run again. A smaller
/// step back only waits, so that no due time fires twice.
pub const clock_error_ns: i64 = 24 * std.time.ns_per_hour;

/// A second run while the first is not finished.
pub const Overlap = enum {
    /// Enqueue whatever became of the previous job (the default).
    allow,
    /// Leave this run out while the previous job is ready, scheduled or
    /// running. A dead one does not count.
    skip,
};

/// Writes the payload of one run. `due_ns` is the due time (UTC), not the
/// time of the call. Called with the worker's lock held. An error leaves this
/// one run out (`Fired.what.failed`).
pub const PayloadFn = *const fn (ctx: ?*anyopaque, due_ns: i64, w: *std.Io.Writer) std.Io.Writer.Error!void;

pub const CronEntry = struct {
    /// The identity of the entry across restarts: unique in the worker, 1 to
    /// `max_name_len` bytes.
    name: []const u8,
    /// Five fields, see `jobqueue.Cron`. Another expression (or offset) under
    /// the same name starts anew: its due times count from then on.
    expr: []const u8,
    job_type: []const u8,
    payload: []const u8 = "",
    /// Non-null: builds the payload of each run in place of `payload`.
    payload_fn: ?PayloadFn = null,
    payload_ctx: ?*anyopaque = null,
    partition: []const u8 = "",
    priority: jobqueue.Priority = .normal,
    max_attempts: u32 = 5,
    missed: Missed = .one,
    max_catch_up: u16 = 100,
    overlap: Overlap = .allow,
    /// The expression is read in UTC plus this many seconds (3600 = UTC+1),
    /// the whole year round: daylight saving is not known here.
    utc_offset_s: i32 = 0,
};

pub const AddError = error{
    /// The expression does not parse, or no date ever matches it.
    InvalidCron,
    /// Empty or longer than `max_name_len`.
    InvalidName,
    /// An entry with this name is already there.
    DuplicateName,
    /// `max_entries` are there.
    TooManyEntries,
    /// `utc_offset_s` is a day or more.
    InvalidOffset,
    /// `payload` is longer than the queue takes.
    PayloadTooLarge,
};

/// What one step of the schedule did.
pub const Fired = struct {
    /// Borrowed from the schedule until its next `step`.
    name: []const u8,
    /// The due time it is about (UTC, wall ns).
    due_ns: i64,
    what: union(enum) {
        enqueued: JobId,
        /// `Overlap.skip`, and the previous job still lives.
        overlap: JobId,
        /// `Missed.none`: no job for this due time.
        missed,
        /// The clock was more than `clock_error_ns` behind the last due time;
        /// the entry counts from now on.
        clock_reset,
        /// No job for this due time and none will be: `payload_fn` returned an
        /// error, or its payload is longer than the queue takes.
        failed: error{ PayloadFailed, PayloadTooLarge },
    },
    /// Non-null: due times from this one up to `due_ns` got no job.
    dropped_from_ns: ?i64 = null,
};

const Entry = struct {
    arena: std.heap.ArenaAllocator.State,
    spec: CronEntry,
    cron: Cron,
    /// Every due time up to and including this one is dealt with.
    last_ns: i64,
    last_job: u64 = 0,
    /// `Missed.all`: due times up to this one were already bounded.
    catch_until_ns: i64 = std.math.minInt(i64),
    /// The last due time before the clock was reset backwards: the due times
    /// up to it are done once the clock passes it again. Stored beside the
    /// state (`w/cron-floor/<name>`), as `floor_stored` says.
    floor_ns: ?i64 = null,
    floor_stored: ?i64 = null,
    /// `last_ns` is ahead of the stored state.
    dirty: bool = false,
    removed: bool = false,

    fn offset(e: *const Entry) i64 {
        return @as(i64, e.spec.utc_offset_s) * std.time.ns_per_s;
    }

    fn after(e: *const Entry, t: i64) ?i64 {
        const off = e.offset();
        return (e.cron.next(t +| off) orelse return null) -| off;
    }
};

/// The latest due time in (`after_ns`, `until_ns`], or null. A bisection over
/// whole minutes: about 25 calls of `Cron.next` for a gap of ten years.
fn latestDue(e: *const Entry, after_ns: i64, until_ns: i64) ?i64 {
    const first = e.after(after_ns) orelse return null;
    if (first > until_ns) return null;
    // Local minutes. `next` is strict and looks at whole minutes only.
    const off = e.offset();
    var lo = @divFloor(first +| off, std.time.ns_per_min) - 1; // next(lo) <= until
    var hi = @divFloor(until_ns +| off, std.time.ns_per_min); // next(hi) > until
    while (hi - lo > 1) {
        const mid = lo + @divFloor(hi - lo, 2);
        const n = e.after((mid *| std.time.ns_per_min) -| off);
        if (n != null and n.? <= until_ns) lo = mid else hi = mid;
    }
    return e.after((lo *| std.time.ns_per_min) -| off);
}

const key_prefix = "w/cron/";
const floor_prefix = "w/cron-floor/";
const state_version: u8 = 1;
const state_fixed = 1 + 8 + 8 + 4;

pub const Schedule = struct {
    entries: std.ArrayList(*Entry) = .empty,
    /// Some entry's `dirty` or `removed` may be set.
    dirty: bool = false,

    pub fn deinit(s: *Schedule, gpa: Allocator) void {
        for (s.entries.items) |e| destroy(gpa, e);
        s.entries.deinit(gpa);
        s.* = undefined;
    }

    fn destroy(gpa: Allocator, e: *Entry) void {
        e.arena.promote(gpa).deinit();
        gpa.destroy(e);
    }

    pub fn count(s: *const Schedule) usize {
        var n: usize = 0;
        for (s.entries.items) |e| n += @intFromBool(!e.removed);
        return n;
    }

    fn find(s: *const Schedule, name: []const u8) ?*Entry {
        for (s.entries.items) |e| if (!e.removed and std.mem.eql(u8, e.spec.name, name)) return e;
        return null;
    }

    /// Copies the entry. One not known to the store counts from `now_ns` on,
    /// and that is written at once: due times missed before its first run are
    /// then missed ones too.
    pub fn add(s: *Schedule, gpa: Allocator, q: *Queue, spec: CronEntry, now_ns: i64) !void {
        if (spec.name.len == 0 or spec.name.len > max_name_len) return AddError.InvalidName;
        if (@abs(spec.utc_offset_s) >= std.time.s_per_day) return AddError.InvalidOffset;
        if (s.find(spec.name) != null) return AddError.DuplicateName;
        if (s.count() >= max_entries) return AddError.TooManyEntries;
        const cron = try Cron.parse(spec.expr);
        if (cron.next(0) == null) return AddError.InvalidCron;
        if (spec.job_type.len > jobqueue.max_field_len or spec.partition.len > jobqueue.max_field_len)
            return error.FieldTooLarge;
        if (spec.payload_fn == null and spec.payload.len > @min(q.opts.max_payload, std.math.maxInt(u32)))
            return AddError.PayloadTooLarge;

        try s.entries.ensureUnusedCapacity(gpa, 1);
        const e = try gpa.create(Entry);
        errdefer gpa.destroy(e);
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        var copy = spec;
        copy.name = try a.dupe(u8, spec.name);
        copy.expr = try a.dupe(u8, spec.expr);
        copy.job_type = try a.dupe(u8, spec.job_type);
        copy.payload = try a.dupe(u8, spec.payload);
        copy.partition = try a.dupe(u8, spec.partition);
        e.* = .{ .arena = undefined, .spec = copy, .cron = cron, .last_ns = now_ns };

        const known = try load(gpa, q, e);
        // A floor without its state belongs to another expression: `store`
        // deletes it.
        if (!known or e.floor_stored == null) try store(gpa, q, e);
        e.arena = arena.state;
        s.entries.appendAssumeCapacity(e);
    }

    /// Forget the entry and its stored state. False = no such entry.
    pub fn remove(s: *Schedule, q: *Queue, name: []const u8) !bool {
        const e = s.find(name) orelse return false;
        var fb: [floor_prefix.len + max_name_len]u8 = undefined;
        if (e.floor_stored != null) try q.db.delete(floorKey(&fb, name));
        var kb: [key_prefix.len + max_name_len]u8 = undefined;
        try q.db.delete(stateKey(&kb, name));
        // Freed by the next `flush`: a `Fired` may still point into it.
        e.removed = true;
        s.dirty = true;
        return true;
    }

    /// The earliest time `step` has something to do, or null without entries.
    pub fn nextDue(s: *const Schedule) ?i64 {
        var best: ?i64 = null;
        for (s.entries.items) |e| {
            if (e.removed) continue;
            const due = e.after(e.last_ns) orelse continue;
            best = if (best) |b| @min(b, due) else due;
        }
        return best;
    }

    /// Write the states that an error kept from the store, and free removed
    /// entries.
    pub fn flush(s: *Schedule, gpa: Allocator, q: *Queue) !void {
        if (!s.dirty) return;
        var i: usize = 0;
        while (i < s.entries.items.len) {
            const e = s.entries.items[i];
            if (e.removed) {
                _ = s.entries.swapRemove(i);
                destroy(gpa, e);
                continue;
            }
            if (e.dirty) try store(gpa, q, e);
            i += 1;
        }
        s.dirty = false;
    }

    /// Deal with one due time, or null when none has come. Call it until it
    /// returns null. After an error nothing is lost: the next call takes up
    /// where this one stopped. No other job may be acknowledged between an
    /// error and that call (the engine holds everything back), or a run whose
    /// state was not written could be enqueued twice.
    pub fn step(s: *Schedule, gpa: Allocator, q: *Queue, now_ns: i64) !?Fired {
        try s.flush(gpa, q);
        for (s.entries.items) |e| {
            if (e.last_ns -| now_ns > clock_error_ns) {
                e.floor_ns = @max(e.floor_ns orelse e.last_ns, e.last_ns);
                try s.settle(gpa, q, e, now_ns, e.last_job);
                return .{ .name = e.spec.name, .due_ns = now_ns, .what = .clock_reset };
            }
            // While the clock is short of the floor, the floor does nothing:
            // the clock may have been wrong when it was set.
            if (e.floor_ns) |floor| if (now_ns >= floor) {
                e.floor_ns = null;
                try s.settle(gpa, q, e, @max(e.last_ns, floor), e.last_job);
            };
            const first = e.after(e.last_ns) orelse continue;
            if (first > now_ns) continue;
            return try s.fire(gpa, q, e, first, now_ns);
        }
        return null;
    }

    fn fire(s: *Schedule, gpa: Allocator, q: *Queue, e: *Entry, first: i64, now_ns: i64) !Fired {
        var due = first;
        var dropped: ?i64 = null;
        switch (e.spec.missed) {
            .one => due = latestDue(e, e.last_ns, now_ns).?,
            .none => {
                due = latestDue(e, e.last_ns, now_ns).?;
                if (now_ns -| due >= none_tolerance_ns) {
                    try s.settle(gpa, q, e, due, e.last_job);
                    return .{ .name = e.spec.name, .due_ns = due, .what = .missed, .dropped_from_ns = first };
                }
            },
            .all => if (first > e.catch_until_ns) {
                // The oldest of the newest `max_catch_up`.
                const latest = latestDue(e, e.last_ns, now_ns).?;
                due = latest;
                for (1..@max(1, e.spec.max_catch_up)) |_| {
                    due = latestDue(e, e.last_ns, due - 1) orelse break;
                }
                e.catch_until_ns = latest;
            },
        }
        if (due != first) dropped = first;

        if (e.spec.overlap == .skip and e.last_job != 0) {
            const prev: JobId = @fromBackingInt(@intCast(e.last_job));
            if (q.status(prev)) |st| if (st != .dead) {
                try s.settle(gpa, q, e, due, e.last_job);
                return .{ .name = e.spec.name, .due_ns = due, .what = .{ .overlap = prev }, .dropped_from_ns = first };
            };
        }

        var watched: Watched = .{ .child = gpa };
        var made: std.Io.Writer.Allocating = .init(watched.allocator());
        defer made.deinit();
        const payload = if (e.spec.payload_fn) |f| p: {
            f(e.spec.payload_ctx, due, &made.writer) catch {
                // The writer gives the same error for no memory, and that is
                // not the entry's fault.
                if (watched.failed) return error.OutOfMemory;
                return s.fail(gpa, q, e, due, first, error.PayloadFailed);
            };
            break :p made.written();
        } else e.spec.payload;

        // The key holds the due time. Under `.skip` it holds the job before
        // this one instead: after a crash between the two writes the state
        // still names that one, whatever the due time is by then.
        var kb: [5 + max_name_len + 7 + 20]u8 = undefined;
        var after = e.last_job;
        const id = while (true) {
            const key = switch (e.spec.overlap) {
                .allow => std.mem.print(&kb, "cron/{s}/{d}", .{ e.spec.name, due }) catch unreachable,
                .skip => std.mem.print(&kb, "cron/{s}/after/{d}", .{ e.spec.name, after }) catch unreachable,
            };
            break q.enqueue(e.spec.job_type, payload, .{
                .partition = e.spec.partition,
                .priority = e.spec.priority,
                .max_attempts = e.spec.max_attempts,
                .unique_key = key,
            }) catch |err| switch (err) {
                error.DuplicateJob => {
                    // Enqueued before a crash that came before the state was written.
                    const holder = q.findUnique(key).?;
                    if (e.spec.overlap == .allow) break holder;
                    // A dead one does not count: the key after it.
                    if (q.status(holder).? == .dead) {
                        after = @backingInt(holder);
                        continue;
                    }
                    try s.settle(gpa, q, e, due, @backingInt(holder));
                    return .{ .name = e.spec.name, .due_ns = due, .what = .{ .overlap = holder }, .dropped_from_ns = first };
                },
                error.PayloadTooLarge => return s.fail(gpa, q, e, due, first, error.PayloadTooLarge),
                else => |x| return x,
            };
        };
        try s.settle(gpa, q, e, due, @backingInt(id));
        return .{ .name = e.spec.name, .due_ns = due, .what = .{ .enqueued = id }, .dropped_from_ns = dropped };
    }

    /// A failure that is this entry's alone: the due time is passed over like
    /// a run that was made, so it is reported once and nothing else waits.
    fn fail(s: *Schedule, gpa: Allocator, q: *Queue, e: *Entry, due: i64, first: i64, why: error{ PayloadFailed, PayloadTooLarge }) !Fired {
        try s.settle(gpa, q, e, due, e.last_job);
        return .{ .name = e.spec.name, .due_ns = due, .what = .{ .failed = why }, .dropped_from_ns = first };
    }

    /// In memory first: the job is enqueued, whatever the write below says.
    fn settle(s: *Schedule, gpa: Allocator, q: *Queue, e: *Entry, last_ns: i64, job: u64) !void {
        e.last_ns = last_ns;
        e.last_job = job;
        e.dirty = true;
        s.dirty = true;
        try s.flush(gpa, q);
    }
};

/// Passes allocations on and remembers one that failed.
const Watched = struct {
    child: Allocator,
    failed: bool = false,

    fn allocator(w: *Watched) Allocator {
        return .{ .ptr = w, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(p: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const w: *Watched = @ptrCast(@alignCast(p));
        return w.child.rawAlloc(len, alignment, ra) orelse {
            w.failed = true;
            return null;
        };
    }
    fn resize(p: *anyopaque, m: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
        const w: *Watched = @ptrCast(@alignCast(p));
        return w.child.rawResize(m, alignment, len, ra);
    }
    fn remap(p: *anyopaque, m: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const w: *Watched = @ptrCast(@alignCast(p));
        return w.child.rawRemap(m, alignment, len, ra);
    }
    fn free(p: *anyopaque, m: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const w: *Watched = @ptrCast(@alignCast(p));
        w.child.rawFree(m, alignment, ra);
    }
};

fn floorKey(buf: *[floor_prefix.len + max_name_len]u8, name: []const u8) []const u8 {
    return std.mem.print(buf, floor_prefix ++ "{s}", .{name}) catch unreachable;
}

fn stateKey(buf: *[key_prefix.len + max_name_len]u8, name: []const u8) []const u8 {
    return std.mem.print(buf, key_prefix ++ "{s}", .{name}) catch unreachable;
}

// [0] version, [1..9) last due i64 LE, [9..17) last job u64 LE, [17..21) offset
// i32 LE, then the expression.

fn store(gpa: Allocator, q: *Queue, e: *Entry) !void {
    const buf = try gpa.alloc(u8, state_fixed + e.spec.expr.len);
    defer gpa.free(buf);
    buf[0] = state_version;
    std.mem.writeInt(i64, buf[1..9], e.last_ns, .little);
    std.mem.writeInt(u64, buf[9..17], e.last_job, .little);
    std.mem.writeInt(i32, buf[17..21], e.spec.utc_offset_s, .little);
    @memcpy(buf[state_fixed..], e.spec.expr);
    // A new floor before the state it goes with, a lifted one after it: a
    // crash between the two leaves a floor at or below the last due time.
    var fb: [floor_prefix.len + max_name_len]u8 = undefined;
    if (e.floor_ns) |floor| if (e.floor_stored != floor) {
        var v: [8]u8 = undefined;
        std.mem.writeInt(i64, &v, floor, .little);
        try q.db.put(floorKey(&fb, e.spec.name), &v);
        e.floor_stored = floor;
    };
    var kb: [key_prefix.len + max_name_len]u8 = undefined;
    try q.db.put(stateKey(&kb, e.spec.name), buf);
    if (e.floor_ns == null and e.floor_stored != null) {
        try q.db.delete(floorKey(&fb, e.spec.name));
        e.floor_stored = null;
    }
    e.dirty = false;
}

/// True when the store knows this entry with this expression and offset.
fn load(gpa: Allocator, q: *Queue, e: *Entry) !bool {
    var fb: [floor_prefix.len + max_name_len]u8 = undefined;
    if (try q.db.get(gpa, floorKey(&fb, e.spec.name))) |v| {
        defer gpa.free(v);
        if (v.len != 8) return error.CorruptRecord;
        e.floor_stored = std.mem.readInt(i64, v[0..8], .little);
    }
    var kb: [key_prefix.len + max_name_len]u8 = undefined;
    const v = (try q.db.get(gpa, stateKey(&kb, e.spec.name))) orelse return false;
    defer gpa.free(v);
    if (v.len < state_fixed or v[0] != state_version) return error.CorruptRecord;
    if (std.mem.readInt(i32, v[17..21], .little) != e.spec.utc_offset_s) return false;
    if (!std.mem.eql(u8, v[state_fixed..], e.spec.expr)) return false;
    e.last_ns = std.mem.readInt(i64, v[1..9], .little);
    e.last_job = std.mem.readInt(u64, v[9..17], .little);
    e.floor_ns = e.floor_stored;
    return true;
}

test "the latest due time by bisection is the one a walk finds" {
    const exprs = [_][]const u8{ "* * * * *", "*/7 * * * *", "0 3 * * *", "15 14 1 * *", "0 0 * 1 *", "5 4 * * MON", "0 0 29 2 *", "59 23 31 12 *", "0 12 13 * FRI" };
    var prng: std.Random.DefaultPrng = .init(7);
    const r = prng.random();
    const min = std.time.ns_per_min;
    const hour = 60 * min;
    const day = 24 * hour;
    var found: usize = 0;
    for (exprs) |x| for (0..60) |i| {
        const cron = try Cron.parse(x);
        const off: i64 = r.intRangeAtMost(i64, -14 * 60, 14 * 60) * min;
        const span: i64 = switch (i % 3) {
            0 => r.intRangeAtMost(i64, 0, 3 * hour),
            1 => r.intRangeAtMost(i64, 0, 40 * day),
            else => r.intRangeAtMost(i64, 0, 900 * day),
        };
        if (i % 3 == 2 and (x[0] == '*' and x.len == 9)) continue; // a million minutes
        const from = 1_700_000_000 * std.time.ns_per_s + r.intRangeAtMost(i64, 0, 400 * day);
        const e: Entry = .{
            .arena = .init,
            .spec = .{ .name = "", .expr = "", .job_type = "", .utc_offset_s = @intCast(@divExact(off, std.time.ns_per_s)) },
            .cron = cron,
            .last_ns = 0,
        };
        var want: ?i64 = null;
        var t = from;
        while (true) {
            t = (cron.next(t + off) orelse break) - off;
            if (t > from + span) break;
            want = t;
        }
        try std.testing.expectEqual(want, latestDue(&e, from, from + span));
        found += @intFromBool(want != null);
    };
    try std.testing.expect(found > 200);
}
