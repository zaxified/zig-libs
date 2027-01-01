// SPDX-License-Identifier: MIT

//! A shared client session (`h2_client.Session.Sync`) whose server takes nothing
//! for a while: one call is held in its write, and the others are not. The
//! counterpart of `h2_send_test.zig`, over the same pipes, so that "full" is
//! exact.

const std = @import("std");
const testing = std.testing;
const http = @import("root.zig");
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const h2_client = @import("h2_client.zig");
const h2_upstream = @import("h2_upstream.zig");
const testkit = @import("testkit");
const send_test = @import("h2_send_test.zig");
const Pipe = send_test.Pipe;
const patience_ms = send_test.patience_ms;
const Session = h2_client.Session;
const Error = h2_client.Error;
const gpa = testing.allocator;

/// More than a turn sends, and more than the pipe holds.
const long = 100_000;
/// "Never" for a test that passes.
const far_ms = 10 * patience_ms;

/// A session over two pipes, and its server, on the test's one thread. In place.
const Rig = struct {
    threaded: std.Io.Threaded,
    io: std.Io,
    to_server: Pipe,
    to_client: Pipe,
    buf: [32 * 1024]u8,
    /// `to_client`, by the clock of `Sync.read_deadline`.
    timed: std.Io.Reader,
    s: Session,
    sync: Session.Sync,
    server: h2.Connection,
    wire: std.ArrayList(u8),
    events: std.ArrayList(h2.Event),
    /// What came, in its order: 'H' a head, 'D' DATA, 'R' a reset, each with
    /// its stream.
    seen: std.ArrayList(struct { what: u8, id: u31, n: usize = 0, end: bool = false }),
    credits: usize,
    pongs: usize,
    goaway: ?h2.ErrorCode,
    reader: ?std.Io.Future(void),
    tasks: std.Io.Group,

    fn start(r: *Rig, timed: bool, own_reader: bool) !void {
        r.threaded = .init(gpa, .{});
        errdefer r.threaded.deinit();
        r.io = r.threaded.io();
        r.to_server = .init(r.io, 1 << 20, &.{});
        r.to_client = .init(r.io, 1 << 20, &.{});
        r.timed = .{ .vtable = &.{ .stream = timedRead }, .buffer = &r.buf, .seek = 0, .end = 0 };
        errdefer r.to_server.deinit();
        errdefer r.to_client.deinit();
        r.sync = .init(r.io);
        r.s = try .init(gpa, &r.timed, &r.to_server.writer, .{});
        errdefer r.s.deinit();
        r.sync.timed_writes = timed;
        r.sync.own_reader = own_reader;
        r.sync.write_failed = .{ .ctx = r, .func = endTransport };
        r.s.share(&r.sync);
        r.server = .init(gpa, .server, .{ .settings = .{ .initial_window_size = 1 << 30 } });
        r.wire = .empty;
        r.events = .empty;
        r.seen = .empty;
        r.credits = 0;
        r.pongs = 0;
        r.goaway = null;
        r.reader = null;
        r.tasks = .init;
        errdefer r.server.deinit();
        errdefer r.wire.deinit(gpa);
        try r.server.sendPreface(&r.wire);
        try r.server.sendWindowUpdate(&r.wire, 0, 1 << 30);
        try r.tell();
        // The windows are there before the first call.
        r.sync.lock();
        defer r.sync.unlock();
        while (r.s.conn.conn_send_window < 1 << 30) try r.s.poll();
        try r.take();
    }

    fn stop(r: *Rig) void {
        r.to_client.end(.closed);
        r.to_server.end(.cut);
        if (r.reader) |*f| f.await(r.io);
        r.tasks.await(r.io) catch {};
        r.s.deinit();
        r.server.deinit();
        r.wire.deinit(gpa);
        for (r.events.items) |*ev| ev.deinit(gpa);
        r.events.deinit(gpa);
        r.seen.deinit(gpa);
        r.to_server.deinit();
        r.to_client.deinit();
        r.threaded.deinit();
    }

    fn timedRead(in_: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const r: *Rig = @alignCast(@fieldParentPtr("timed", in_));
        for (0..patience_ms) |_| {
            {
                r.to_client.mutex.lockUncancelable(r.io);
                defer r.to_client.mutex.unlock(r.io);
                if (r.to_client.data.items.len != 0 or r.to_client.closed) break;
            }
            if (r.sync.read_deadline) |d| if (d.durationFromNow(r.io).raw.nanoseconds <= 0) {
                r.sync.read_timed_out = true;
                return error.ReadFailed;
            };
            r.io.sleep(.fromMilliseconds(1), .awake) catch return error.ReadFailed;
        }
        return r.to_client.reader.vtable.stream(&r.to_client.reader, w, limit);
    }

    /// The owner's part: a read of the transport returns.
    fn endTransport(ctx: *anyopaque) void {
        const r: *Rig = @ptrCast(@alignCast(ctx));
        r.to_client.end(.closed);
    }

    /// The task of `Sync.own_reader`.
    fn read(r: *Rig) !void {
        r.reader = try r.io.concurrent(reading, .{r});
    }

    fn reading(r: *Rig) void {
        r.sync.lock();
        defer r.sync.unlock();
        while (true) r.s.poll() catch return;
    }

    /// The server sends what it has staged.
    fn tell(r: *Rig) !void {
        try r.to_client.writer.writeAll(r.wire.items);
        r.wire.clearRetainingCapacity();
    }

    /// The server takes what is there.
    fn take(r: *Rig) !void {
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(gpa);
        {
            r.to_server.mutex.lockUncancelable(r.io);
            defer r.to_server.mutex.unlock(r.io);
            std.mem.swap(std.ArrayList(u8), &got, &r.to_server.data);
        }
        if (got.items.len == 0) return;
        var chunk: []const u8 = got.items;
        // Frames may be behind those one round gives out.
        try r.server.recv(chunk, &r.wire, &r.events);
        chunk = "";
        for (r.events.items) |*ev| {
            switch (ev.*) {
                .headers => |h| try r.seen.append(gpa, .{ .what = 'H', .id = h.stream_id }),
                .data => |d| try r.seen.append(gpa, .{ .what = 'D', .id = d.stream_id, .n = d.data.len, .end = d.end_stream }),
                .stream_reset => |x| {
                    try testing.expectEqual(h2.ErrorCode.cancel, x.code);
                    try r.seen.append(gpa, .{ .what = 'R', .id = x.stream_id });
                },
                .window_update => r.credits += 1,
                .ping_ack => r.pongs += 1,
                .goaway => |g| r.goaway = g.code,
                else => {},
            }
            ev.deinit(gpa);
        }
        r.events.clearRetainingCapacity();
    }

    /// Take until `done`.
    fn takeUntil(r: *Rig, done: *const std.atomic.Value(bool)) !void {
        for (0..patience_ms) |_| {
            const over = done.load(.acquire);
            try r.take();
            if (over) return;
            try r.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// Octets of DATA on `id`, after a head and before the reset, if one came.
    fn received(r: *Rig, id: u31) !usize {
        var n: usize = 0;
        var head = false;
        var reset = false;
        for (r.seen.items) |e| if (e.id == id) {
            try testing.expect(!reset); // nothing follows it
            switch (e.what) {
                'H' => head = true,
                'R' => reset = true,
                else => {
                    try testing.expect(head);
                    n += e.n;
                },
            }
        };
        return n;
    }

    fn wasReset(r: *Rig, id: u31) bool {
        for (r.seen.items) |e| if (e.id == id and e.what == 'R') return true;
        return false;
    }

    fn open(r: *Rig, deadline_ms: ?i64) !u31 {
        r.sync.lock();
        defer r.sync.unlock();
        const id = try r.s.openStream(.post, "/", .{ .authority = "t", .deadline = if (deadline_ms) |ms| r.in(ms) else null });
        return id;
    }

    fn in(r: *Rig, ms: i64) std.Io.Clock.Timestamp {
        return .fromNow(r.io, .{ .raw = .fromMilliseconds(ms), .clock = .awake });
    }

    /// Until a call reads the transport for all.
    fn waitReading(r: *Rig) !void {
        for (0..patience_ms) |_| {
            r.sync.lock();
            const reads = r.sync.reading;
            r.sync.unlock();
            if (reads) return;
            try r.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// Until `n` tasks are there (`Sync.waiting`, `Sync.following`).
    fn waitFor(r: *Rig, where: enum { waiting, following }, n: u32) !void {
        for (0..patience_ms) |_| {
            r.sync.lock();
            const there = switch (where) {
                .waiting => r.sync.waiting,
                .following => r.sync.following,
            };
            r.sync.unlock();
            if (there == n) return;
            try r.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// The server takes `cap` octets and no more, until a `take`.
    fn hold(r: *Rig, cap: usize) void {
        r.to_server.mutex.lockUncancelable(r.io);
        r.to_server.cap = cap;
        r.to_server.mutex.unlock(r.io);
        r.to_server.full.store(false, .release);
    }

    /// One stream whose DATA is stuck in the pipe, as if the server read nothing.
    fn stick(r: *Rig, up: *Job) !void {
        try r.take();
        r.hold(4096);
        try up.begin(r);
        try r.to_server.waitFull();
    }

    fn expectNoViolation(r: *Rig) !void {
        try testing.expectEqual(null, r.server.violation);
        r.sync.lock();
        defer r.sync.unlock();
        try testing.expectEqual(null, r.s.broken);
    }
};

/// What one call does on a task of its own.
const Job = struct {
    id: u31,
    does: enum { send, head, body, open } = .send,
    len: usize = long,
    rig: *Rig = undefined,
    future: ?std.Io.Future(void) = null,
    canceling: ?std.Io.Future(void) = null,
    err: ?Error = null,
    /// `StreamOptions.written` of `open`.
    written: bool = false,
    done: std.atomic.Value(bool) = .init(false),

    fn begin(j: *Job, r: *Rig) !void {
        j.rig = r;
        j.future = try r.io.concurrent(run, .{j});
    }

    fn run(j: *Job) void {
        const r = j.rig;
        defer j.done.store(true, .release);
        r.sync.lock();
        defer r.sync.unlock();
        j.work() catch |err| {
            j.err = err;
        };
    }

    fn work(j: *Job) Error!void {
        const s = &j.rig.s;
        switch (j.does) {
            .send => {
                const bytes = try gpa.alloc(u8, j.len);
                defer gpa.free(bytes);
                @memset(bytes, 'x');
                try s.sendData(j.id, bytes, true);
            },
            .head => _ = try s.awaitHead(j.id),
            .body => {
                var one: [1]u8 = undefined;
                while (try s.readBody(j.id, &one) != 0) {}
            },
            .open => j.id = try s.openStream(.post, "/", .{ .authority = "t", .wait_sent = true, .written = &j.written }),
        }
    }

    /// Cancel it on another task: it may need the server to come out.
    fn cancel(j: *Job) !void {
        j.canceling = try j.rig.io.concurrent(cancelNow, .{j});
    }

    fn cancelNow(j: *Job) void {
        j.future.?.cancel(j.rig.io);
    }

    fn wait(j: *Job) !void {
        for (0..patience_ms) |_| {
            if (j.done.load(.acquire)) return;
            try j.rig.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    fn deinit(j: *Job) void {
        // A test that failed before its server took all there is ends now, not
        // when the pipe has no more patience.
        if (!j.done.load(.acquire) and j.future != null) {
            j.rig.to_client.end(.closed);
            j.rig.to_server.end(.cut);
        }
        // One task at a time may wait for `future`, and `done` comes before
        // the canceling one is through with it.
        if (j.canceling) |*c| return c.await(j.rig.io);
        if (j.future) |*f| f.await(j.rig.io);
    }
};

const ok = [_]hpack.Field{.{ .name = ":status", .value = "200" }};

test "turns: while one call's write is stuck another one opens, gets its answer and keeps its deadline" {
    for ([_]bool{ false, true }) |own_reader| {
        var r: Rig = undefined;
        try r.start(true, own_reader);
        defer r.stop();
        if (own_reader) try r.read();
        const answered = try r.open(null);
        var up: Job = .{ .id = try r.open(null) };
        defer up.deinit();
        try r.stick(&up);

        // An answer comes in.
        try r.server.sendHeaders(&r.wire, answered, &ok, false);
        try r.tell();
        var head: Job = .{ .id = answered, .does = .head };
        defer head.deinit();
        try head.begin(&r);
        try head.wait();
        try testing.expectEqual(null, head.err);

        // Calls that begin now: one that waits for its answer, one that sends.
        var late: [2]Job = .{ .{ .id = try r.open(30), .does = .head }, .{ .id = try r.open(30), .len = 1000 } };
        defer for (&late) |*j| j.deinit();
        for (&late) |*j| try j.begin(&r);
        for (&late) |*j| {
            try j.wait();
            try testing.expectEqual(@as(?Error, error.Timeout), j.err);
        }
        try testing.expect(!up.done.load(.acquire));

        try r.takeUntil(&up.done);
        try testing.expectEqual(null, up.err);
        try testing.expectEqual(long, try r.received(up.id));
        try testing.expect(r.wasReset(late[0].id) and r.wasReset(late[1].id));
        try r.expectNoViolation();
    }
}

test "turns: a call canceled in its write cuts no frame, and what others left with it goes out" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    try r.read();
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.stick(&up);
    // Nobody waits for these two frames but the server.
    const other = try r.open(null);
    r.sync.lock();
    r.s.ping();
    r.sync.unlock();
    try up.cancel();
    try r.io.sleep(.fromMilliseconds(30), .awake); // the request reaches the write
    try testing.expect(!up.done.load(.acquire)); // it is not cut
    try r.takeUntil(&up.done);
    try testing.expectEqual(@as(?Error, error.Canceled), up.err);
    try testing.expect(try r.received(up.id) < long);
    try testing.expect(r.wasReset(up.id));
    try testing.expectEqual(0, try r.received(other));
    // The connection lives: the other call has its answer.
    try r.server.sendHeaders(&r.wire, other, &ok, true);
    try r.tell();
    var head: Job = .{ .id = other, .does = .head };
    defer head.deinit();
    try head.begin(&r);
    try head.wait();
    try testing.expectEqual(null, head.err);
    try r.expectNoViolation();
}

test "turns: a long body that never waits for anything is canceled all the same" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    var up: Job = .{ .id = try r.open(null), .len = 32 << 20 };
    defer up.deinit();
    try r.stick(&up);
    try up.cancel();
    try r.takeUntil(&up.done);
    try testing.expectEqual(@as(?Error, error.Canceled), up.err);
    try testing.expect(try r.received(up.id) < 32 << 20);
    try r.expectNoViolation();
}

test "turns: a write that fails is the end for every call at once" {
    for ([_]bool{ false, true }) |canceled| {
        var r: Rig = undefined;
        // Without a clock over the writes a cancelation may end one.
        try r.start(false, false);
        defer r.stop();
        const ids = [_]u31{ try r.open(far_ms), try r.open(far_ms), try r.open(far_ms) };
        var up: Job = .{ .id = try r.open(null) };
        defer up.deinit();
        try r.stick(&up);
        var others: [3]Job = .{
            .{ .id = ids[0], .does = .head }, // reads for all
            .{ .id = ids[1], .does = .head },
            .{ .id = ids[2] }, // has DATA staged
        };
        defer for (&others) |*j| j.deinit();
        try others[0].begin(&r);
        try r.waitReading();
        for (others[1..]) |*j| try j.begin(&r);
        try r.io.sleep(.fromMilliseconds(20), .awake); // until they wait
        if (canceled) try up.cancel() else r.to_server.end(.fail);
        try up.wait();
        try testing.expectEqual(@as(?Error, error.WriteFailed), up.err);
        try others[1].wait();
        try others[2].wait();
        try testing.expectEqual(@as(?Error, error.ConnectionClosed), others[1].err);
        try testing.expectEqual(@as(?Error, error.ConnectionClosed), others[2].err);
        try testing.expectEqual(0, r.to_server.after_failure);
        // The one that reads is woken by its transport, which the owner ends.
        try others[0].wait();
        try testing.expectEqual(@as(?Error, error.ConnectionClosed), others[0].err);
        try testing.expectError(error.ConnectionClosed, r.open(null));
        try testing.expectEqual(0, r.to_server.after_failure);
    }
}

test "turns: a call whose own write is canceled hears of that, not of a lost connection" {
    // The answer to a PING, written by the call that reads for all. An owner
    // that took this for a stale connection would dial again, and the
    // cancelation would be gone (`Client`, `error.ConnectionClosed`).
    for ([_]@FieldType(Job, "does"){ .head, .body }) |does| {
        var r: Rig = undefined;
        try r.start(false, false);
        defer r.stop();
        const id = try r.open(null);
        var other: Job = .{ .id = try r.open(null), .does = .head };
        defer other.deinit();
        try r.take();
        if (does == .body) try r.server.sendHeaders(&r.wire, id, &ok, false);
        r.to_server.mutex.lockUncancelable(r.io);
        r.to_server.cap = 0;
        r.to_server.mutex.unlock(r.io);
        r.to_server.full.store(false, .release);
        var reads: Job = .{ .id = id, .does = does };
        defer reads.deinit();
        try reads.begin(&r);
        try r.waitReading();
        try other.begin(&r);
        try r.server.sendPing(&r.wire, @splat('p'));
        try r.tell();
        try r.to_server.waitFull();
        try reads.cancel();
        try reads.wait();
        try testing.expectEqual(@as(?Error, error.WriteFailed), reads.err);
        // It was the task that receives; one that sends on this stream was not
        // canceled.
        r.sync.lock();
        const sent = r.s.sendData(id, "x", false);
        r.sync.unlock();
        try testing.expectError(error.ConnectionClosed, sent);
        try other.wait();
        try testing.expectEqual(@as(?Error, error.ConnectionClosed), other.err);
    }
}

test "turns: a request that waited behind a write that failed was never sent, and its call hears of it" {
    var r: Rig = undefined;
    // As a pool of connections without a clock over its writes.
    try r.start(false, false);
    defer r.stop();
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.stick(&up);
    // One has opened, and reads for all; one is to return only when it is out.
    var get: Job = .{ .id = try r.open(null), .does = .head };
    defer get.deinit();
    try get.begin(&r);
    try r.waitReading();
    var opens: Job = .{ .id = 0, .does = .open, .written = true };
    defer opens.deinit();
    try opens.begin(&r);
    try r.io.sleep(.fromMilliseconds(20), .awake); // until it waits
    try testing.expect(!opens.done.load(.acquire));
    try up.cancel();
    // The server says nothing and closes nothing.
    for ([_]*Job{ &up, &get, &opens }) |j| try j.wait();
    try testing.expectEqual(@as(?Error, error.WriteFailed), up.err);
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), get.err);
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), opens.err);
    try testing.expect(!opens.written);
    r.sync.lock();
    defer r.sync.unlock();
    try testing.expect(r.s.neverSent(get.id));
    try testing.expect(!r.s.neverSent(up.id));
    try testing.expect(!r.s.neverSent(77));
    try testing.expectEqual(2, r.s.streams.count()); // that of `opens` is gone
}

test "turns: a head whose own write failed may have been seen, and one that waits for its turn is out when the call returns" {
    for ([_]bool{ false, true }) |fails| {
        var r: Rig = undefined;
        try r.start(false, false);
        defer r.stop();
        try r.take();
        r.to_server.mutex.lockUncancelable(r.io);
        r.to_server.cap = 4;
        r.to_server.mutex.unlock(r.io);
        r.to_server.full.store(false, .release);
        var opens: Job = .{ .id = 0, .does = .open };
        defer opens.deinit();
        try opens.begin(&r);
        try r.to_server.waitFull();
        if (fails) {
            r.to_server.end(.fail);
            try opens.wait();
            try testing.expectEqual(@as(?Error, error.WriteFailed), opens.err);
            try testing.expect(opens.written);
        } else {
            try testing.expect(!opens.done.load(.acquire));
            try r.takeUntil(&opens.done);
            try testing.expectEqual(null, opens.err);
            try testing.expectEqual('H', r.seen.items[0].what);
            try testing.expectEqual(opens.id, r.seen.items[0].id);
        }
    }
}

test "turns: a request told as never sent does not go out after all" {
    // The connection is lost to a read while a write is under way and goes on.
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    try r.read();
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.stick(&up);
    var get: Job = .{ .id = try r.open(null), .does = .head };
    defer get.deinit();
    try get.begin(&r);
    r.to_client.end(.closed);
    try get.wait();
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), get.err);
    r.sync.lock();
    const never = r.s.neverSent(get.id);
    r.sync.unlock();
    try testing.expect(never);
    try r.takeUntil(&up.done);
    try r.take();
    for (r.seen.items) |e| try testing.expect(e.id != get.id);
}

/// Takes one octet of a stream in each turn of sending, so that there is credit
/// to send for as long as there are octets; more once the sender has done enough
/// and the turn may still be waited for, as a reader does that goes on.
const Trickle = struct {
    r: *Rig,
    id: u31,
    until: *const std.atomic.Value(bool),
    err: ?Error = null,

    fn run(t: *Trickle) void {
        const sy = &t.r.sync;
        sy.lock();
        defer sy.unlock();
        var last: u64 = sy.taken - 1;
        while (!t.until.load(.acquire)) {
            if (sy.taken == last and (!sy.relief or sy.no_relief == last)) {
                sy.unlock();
                defer sy.lock();
                t.r.io.sleep(.fromMicroseconds(200), .awake) catch return;
                continue;
            }
            last = sy.taken;
            var one: [1]u8 = undefined;
            const n = t.r.s.readBody(t.id, &one) catch |err| {
                t.err = err;
                return;
            };
            if (n == 0 or t.r.s.unreadLen(t.id) == 0) return;
        }
    }
};

test "turns: a sender does not send the credit of others for ever" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    const talks = try r.open(null);
    var up: Job = .{ .id = try r.open(null), .len = 100 };
    defer up.deinit();
    try r.take();
    try r.server.sendHeaders(&r.wire, talks, &ok, false);
    try r.server.sendData(&r.wire, talks, &@as([200]u8, @splat('y')), false);
    try r.tell();
    r.sync.lock();
    while (r.s.unreadLen(talks) == 0) try r.s.poll();
    r.sync.unlock();
    try r.take();
    r.to_server.mutex.lockUncancelable(r.io);
    r.to_server.cap = 16; // so that a turn takes a `take` or two, less than `relief_ms`
    r.to_server.mutex.unlock(r.io);
    r.to_server.full.store(false, .release);
    try up.begin(&r);
    try r.to_server.waitFull();
    var t: Trickle = .{ .r = &r, .id = talks, .until = &up.done };
    var trickle = try r.io.concurrent(Trickle.run, .{&t});
    const over = r.takeUntil(&up.done);
    var gone: std.atomic.Value(bool) = .init(false);
    var ends = try r.io.concurrent(awaitThen, .{ &trickle, r.io, &gone });
    const rest = r.takeUntil(&gone);
    if (rest) |_| {} else |_| r.to_server.end(.cut);
    ends.await(r.io);
    try over;
    try rest;
    try testing.expectEqual(null, up.err);
    try testing.expectEqual(null, t.err);
    r.sync.lock();
    defer r.sync.unlock();
    // 100 octets were its own turn; it took two for others, and then those whose
    // end no reader was waiting for (`flushMore`).
    try testing.expect(r.s.unreadLen(talks) > 50);
    try testing.expectEqual(0, r.s.wire.items.len);
    try testing.expectEqual(0, r.s.credit);
}

test "turns: who reads goes on reading while a write stands still, also when the sender has done enough" {
    // The server is busy writing, and takes nothing before that is read.
    var r: Rig = undefined;
    try r.start(true, false);
    defer r.stop();
    const talks = try r.open(null);
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.stick(&up);
    r.sync.lock();
    r.sync.relief = true; // as in a later turn of a sender
    r.sync.unlock();
    var body: Job = .{ .id = talks, .does = .body };
    defer body.deinit();
    try body.begin(&r);
    try r.server.sendHeaders(&r.wire, talks, &ok, false);
    for (0..5) |i| {
        try r.server.sendPing(&r.wire, @splat('p')); // an answer is staged
        try r.server.sendData(&r.wire, talks, "yy", i == 4);
        try r.tell();
        try r.io.sleep(.fromMilliseconds(2), .awake);
    }
    try body.wait();
    try testing.expectEqual(null, body.err);
    try testing.expect(!up.done.load(.acquire));
    try r.takeUntil(&up.done);
    try testing.expectEqual(null, up.err);
    try r.take();
    try r.expectNoViolation();
}

test "turns: a call that was canceled leaves the sending to one that was not" {
    // No clock over the writes: only a cancelation would end one, and that of
    // the first call is used up.
    for ([_]bool{ false, true }) |sends| {
        var r: Rig = undefined;
        try r.start(false, false);
        defer r.stop();
        var reads: Job = .{ .id = try r.open(null), .does = .head };
        defer reads.deinit();
        var goes: Job = .{ .id = try r.open(null), .does = if (sends) .send else .head, .len = 10 };
        defer goes.deinit();
        var stays: Job = .{ .id = try r.open(null), .does = .head };
        defer stays.deinit();
        try r.take();
        r.hold(0);
        try reads.begin(&r);
        try r.waitReading();
        try stays.begin(&r);
        try r.waitFor(.following, 1);
        r.sync.lock();
        r.sync.sending = sends; // another task's turn
        r.sync.unlock();
        try goes.begin(&r);
        try (if (sends) r.waitFor(.waiting, 1) else r.waitFor(.following, 2));
        {
            r.sync.lock();
            defer r.sync.unlock();
            try goes.cancel();
            try r.io.sleep(.fromMilliseconds(30), .awake); // it left its wait, for the lock
            try r.s.conn.sendPing(&r.s.wire, @splat(0));
            r.sync.sending = false;
        }
        try goes.wait();
        try testing.expectEqual(@as(?Error, error.Canceled), goes.err);
        try r.to_server.waitFull(); // the other one writes
        try testing.expect(!stays.done.load(.acquire));
        for ([_]*Job{ &reads, &stays }) |j| try r.server.sendHeaders(&r.wire, j.id, &ok, true);
        r.hold(1 << 20);
        try r.tell();
        for ([_]*Job{ &reads, &stays }) |j| {
            try j.wait();
            try testing.expectEqual(null, j.err);
        }
        try r.take();
        try testing.expectEqual(sends, r.wasReset(goes.id));
        try testing.expectEqual(@as(usize, if (sends) 10 else 0), try r.received(goes.id));
        try r.expectNoViolation();
    }
}

test "turns: a head that waits for its turn does not wait for a server that will not look at it" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    try r.read();
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.stick(&up);
    var opens: Job = .{ .id = 0, .does = .open, .written = true };
    defer opens.deinit();
    try opens.begin(&r);
    try r.waitFor(.waiting, 1);
    try r.server.sendGoaway(&r.wire, .no_error, "");
    try r.tell();
    try opens.wait();
    try testing.expectEqual(@as(?Error, error.StreamRefused), opens.err);
    try testing.expect(!opens.written);
    try testing.expect(!up.done.load(.acquire));
    try r.takeUntil(&up.done);
    try testing.expectEqual(null, up.err);
}

fn awaitThen(f: *std.Io.Future(void), io: std.Io, gone: *std.atomic.Value(bool)) void {
    f.await(io);
    gone.store(true, .release);
}

/// A transport during whose next write another call finds its stream reset.
const Resets = struct {
    out: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    s: *Session,
    other: u31 = 0,
    got: ?anyerror = null,

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const x: *Resets = @alignCast(@fieldParentPtr("out", w));
        if (x.other != 0) {
            const id = x.other;
            x.other = 0;
            x.s.sync.?.lock();
            defer x.s.sync.?.unlock();
            _ = x.s.awaitHead(id) catch |err| {
                x.got = err;
            };
        }
        return std.Io.Writer.countSplat(data, splat);
    }
};

test "turns: the code of a reset is that of the call's own stream" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    // SETTINGS, REFUSED_STREAM for stream 1, CANCEL for stream 3.
    const answer = "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
        "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x07" ++
        "\x00\x00\x04\x03\x00\x00\x00\x00\x03\x00\x00\x00\x08";
    for ([_]bool{ false, true }) |body| {
        var in: std.Io.Reader = .fixed(if (body) answer[0..9] ++ "\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88" ++ answer[9..] else answer);
        var s: Session = undefined;
        var x: Resets = .{ .s = &s };
        s = try .init(gpa, &in, &x.out, .{});
        defer s.deinit();
        var sync: Session.Sync = .init(threaded.io());
        s.share(&sync);
        sync.lock();
        defer sync.unlock();
        const mine = try s.openStream(.get, "/", .{ .authority = "t" });
        x.other = 0;
        const other = try s.openStream(.get, "/", .{ .authority = "t" });
        try s.poll();
        x.other = other;
        try s.conn.sendPing(&s.wire, @splat(0)); // something is staged
        if (body) {
            var one: [1]u8 = undefined;
            try testing.expectError(error.StreamReset, s.readBody(mine, &one));
        } else try testing.expectError(error.StreamReset, s.awaitHead(mine));
        try testing.expectEqual(@as(?anyerror, error.StreamReset), x.got);
        try testing.expectEqual(@as(?h2.ErrorCode, .refused_stream), s.last_reset_code);
    }
}

test "turns: a request there is no memory for leaves nothing behind, and sends what was left to it" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    var i: usize = 0;
    while (true) : (i += 1) {
        var failing: std.testing.FailingAllocator = .init(gpa, .{});
        var in: std.Io.Reader = .fixed("");
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var s: Session = try .init(failing.allocator(), &in, &out.writer, .{});
        defer s.deinit();
        var sync: Session.Sync = .init(threaded.io());
        s.share(&sync);
        sync.lock();
        defer sync.unlock();
        try s.conn.sendPing(&s.wire, @splat(0)); // left by a sender that saw this call wait
        failing.fail_index = failing.alloc_index + i;
        failing.resize_fail_index = failing.resize_index;
        // Two blocks of frames, and an entry for the dynamic table.
        const value: [20_000]u8 = @splat('v');
        const headers = [_]http.Header{ .{ .name = "x-big", .value = &value }, .{ .name = "x-kept", .value = "once" } };
        const first = s.openStream(.post, "/", .{ .authority = "t", .headers = &headers });
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        if (first) |_| {
            try testing.expect(i > 5);
            return;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
        try testing.expectEqual(0, s.streams.count());
        try testing.expectEqual(0, s.conn.streams.count());
        try testing.expectEqual(0, s.wire.items.len);
        // The server understands what comes next.
        const id = try s.openStream(.post, "/", .{ .authority = "t", .headers = &headers });
        var server: h2.Connection = .init(gpa, .server, .{});
        defer server.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        defer for (events.items) |*ev| ev.deinit(gpa);
        try server.recv(out.written(), &wire, &events);
        var pings: usize = 0;
        for (events.items) |ev| switch (ev) {
            .ping => pings += 1,
            .headers => |h| {
                try testing.expectEqual(id, h.stream_id);
                const last = h.headers.fields[h.headers.fields.len - 1];
                try testing.expectEqualStrings("x-kept", last.name);
                try testing.expectEqualStrings("once", last.value);
            },
            else => {},
        };
        try testing.expectEqual(1, pings);
    }
}

test "turns: a server that asks and takes nothing is told to calm down" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    try r.read();
    const talks = try r.open(null);
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.stick(&up);
    try r.server.sendHeaders(&r.wire, talks, &ok, false);
    // An answer to PING is 17 octets. DATA between them: `h2` has a guard of
    // its own over frames that bring nothing.
    for (0..5000) |i| {
        try r.server.sendPing(&r.wire, @splat('p'));
        if (i % 500 == 0) try r.server.sendData(&r.wire, talks, "x", false);
    }
    // Before the client hears of it: after that nothing opens any more.
    var head: Job = .{ .id = try r.open(null), .does = .head };
    defer head.deinit();
    try r.tell();
    try head.begin(&r);
    try head.wait();
    try testing.expectEqual(@as(?Error, error.ProtocolError), head.err);
    r.sync.lock();
    const staged = r.s.wire.items.len;
    r.sync.unlock();
    try testing.expect(staged < 100 * 1024);
    try testing.expect(!up.done.load(.acquire));
    try r.takeUntil(&up.done);
    try testing.expectEqual(@as(?Error, error.ProtocolError), up.err);
    try testing.expectEqual(@as(?h2.ErrorCode, .enhance_your_calm), r.goaway);
}

test "turns: DATA of a call that gives up is counted once against the windows, and nothing follows its reset" {
    for ([_]bool{ false, true }) |canceled| {
        var r: Rig = undefined;
        try r.start(true, true);
        defer r.stop();
        try r.read();
        var up: Job = .{ .id = try r.open(null) };
        defer up.deinit();
        const given_up = try r.open(null);
        try r.stick(&up);
        var gives_up: Job = .{ .id = given_up, .len = 40_000 };
        defer gives_up.deinit();
        try gives_up.begin(&r);
        // Its first piece is staged beside the other call's, and only then it ends.
        try r.waitFor(.waiting, 1);
        if (canceled) try gives_up.cancel() else {
            r.sync.lock();
            defer r.sync.unlock();
            r.s.setDeadline(given_up, r.in(0));
        }
        try gives_up.wait();
        try testing.expectEqual(@as(?Error, if (canceled) error.Canceled else error.Timeout), gives_up.err);
        try testing.expect(!up.done.load(.acquire));
        try r.takeUntil(&up.done);
        try testing.expectEqual(null, up.err);
        try testing.expectEqual(16 * 1024, try r.received(given_up));
        try testing.expect(r.wasReset(given_up));
        try testing.expectEqual(long, try r.received(up.id));
        try r.expectNoViolation();
        // Both sides count the same.
        r.sync.lock();
        defer r.sync.unlock();
        try testing.expectEqual(r.server.conn_recv_window, r.s.conn.conn_send_window);
    }
}

test "turns: credit owed while another call sends is one frame, not one for each read" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    try r.read();
    const talks = try r.open(null);
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.stick(&up);
    const before = r.credits;
    try r.server.sendHeaders(&r.wire, talks, &ok, false);
    try r.server.sendData(&r.wire, talks, &@as([300]u8, @splat('y')), false);
    try r.tell();
    r.sync.lock();
    for (0..300) |_| {
        var one: [1]u8 = undefined;
        try testing.expectEqual(1, try r.s.readBody(talks, &one));
    }
    r.sync.unlock();
    try testing.expect(!up.done.load(.acquire));
    try r.takeUntil(&up.done);
    try r.take();
    try testing.expectEqual(2, r.credits - before); // the connection's and the stream's
    try testing.expectEqual(r.s.conn.conn_recv_window, r.server.conn_send_window);
    try r.expectNoViolation();
}

test "turns: with a reader of its own no call reads, not even before that one's first turn" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    const reads = r.sync.reads;
    var late: Job = .{ .id = try r.open(30), .does = .head };
    defer late.deinit();
    try late.begin(&r);
    try late.wait();
    try testing.expectEqual(@as(?Error, error.Timeout), late.err);
    var given_up: Job = .{ .id = try r.open(null), .does = .head };
    defer given_up.deinit();
    var stays: Job = .{ .id = try r.open(null), .does = .head };
    defer stays.deinit();
    try given_up.begin(&r);
    try stays.begin(&r);
    try given_up.cancel();
    try given_up.wait();
    try testing.expectEqual(@as(?Error, error.Canceled), given_up.err);
    try testing.expectEqual(reads, r.sync.reads);
    // The other one has its answer once somebody reads.
    try r.take();
    try r.server.sendHeaders(&r.wire, stays.id, &ok, true);
    try r.tell();
    try r.read();
    try stays.wait();
    try testing.expectEqual(null, stays.err);
    try r.expectNoViolation();
}

test "turns: when the reader of a session is gone, so is the session" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    try r.read();
    var waits: Job = .{ .id = try r.open(null), .does = .head };
    defer waits.deinit();
    try waits.begin(&r);
    r.reader.?.cancel(r.io); // the pipe answers with a failed read
    r.reader = null;
    try waits.wait();
    try testing.expectEqual(@as(?Error, error.ConnectionClosed), waits.err);
}

/// A server over TCP that takes the first head of its first connection and
/// nothing more, and never closes it. Later connections are answered: 200 to
/// every request, over HTTP/2 or HTTP/1.1.
pub const Deaf = struct {
    io: std.Io,
    listener: std.Io.net.Server,
    tasks: std.Io.Group = .init,
    /// Request heads seen on the first connection, and on later ones.
    first: std.atomic.Value(u32) = .init(0),
    later: std.atomic.Value(u32) = .init(0),
    /// Not deaf after all: it reads the first connection to its end, gives each
    /// stream there 1000 octets of window, and says what the test says (`say`).
    narrow: bool,
    narrow_stream: std.Io.net.Stream = undefined,
    saying: std.Io.Mutex = .init,

    pub fn start(d: *Deaf, io: std.Io) !void {
        return d.startAs(io, false);
    }

    pub fn startAs(d: *Deaf, io: std.Io, narrow: bool) !void {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        d.* = .{ .narrow = narrow, .io = io, .listener = addr.listen(io, .{}) catch |err|
            return testkit.loopbackSkip("loopback listen failed ({t})", .{err}) };
        errdefer d.listener.deinit(io);
        try d.tasks.concurrent(io, accept, .{d});
    }

    pub fn stop(d: *Deaf) void {
        d.tasks.cancel(d.io);
        d.listener.deinit(d.io);
    }

    pub fn port(d: *const Deaf) u16 {
        return d.listener.socket.address.getPort();
    }

    fn accept(d: *Deaf) std.Io.Cancelable!void {
        var deaf = true;
        while (true) {
            const stream = d.listener.accept(d.io) catch return;
            d.tasks.concurrent(d.io, serve, .{ d, stream, deaf }) catch return stream.close(d.io);
            deaf = false;
        }
    }

    fn serve(d: *Deaf, stream: std.Io.net.Stream, deaf: bool) std.Io.Cancelable!void {
        defer stream.close(d.io);
        d.talk(stream, deaf) catch return;
        if (deaf and !d.narrow) while (true) try d.io.sleep(.fromSeconds(1), .awake);
    }

    fn talk(d: *Deaf, stream: std.Io.net.Stream, deaf: bool) !void {
        var in_buf: [16 * 1024]u8 = undefined;
        var r = stream.reader(d.io, &in_buf);
        var w = stream.writer(d.io, &.{});
        const in = &r.interface;
        if ((try in.peekGreedy(4))[1] != 'R') { // not "PRI "
            while (!std.mem.endsWith(u8, try in.takeDelimiterInclusive('\n'), "\r\n") or (try in.peek(2))[0] != '\r') {}
            _ = d.later.fetchAdd(1, .acq_rel);
            try w.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            _ = try in.discardRemaining();
            return;
        }
        const narrow = deaf and d.narrow;
        if (narrow) d.narrow_stream = stream;
        var conn: h2.Connection = .init(gpa, .server, .{ .settings = .{ .initial_window_size = if (narrow) 1000 else 1 << 30 } });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        try conn.sendPreface(&wire);
        try conn.sendWindowUpdate(&wire, 0, 1 << 30);
        while (true) {
            if (narrow) try d.say(wire.items) else try w.interface.writeAll(wire.items);
            wire.clearRetainingCapacity();
            const bytes = try in.peekGreedy(1);
            defer events.clearRetainingCapacity();
            defer for (events.items) |*ev| ev.deinit(gpa);
            try conn.recv(bytes, &wire, &events);
            in.toss(bytes.len);
            for (events.items) |ev| {
                const id, const end = switch (ev) {
                    .headers => |h| .{ h.stream_id, h.end_stream },
                    .data => |x| .{ x.stream_id, x.end_stream },
                    else => continue,
                };
                if (ev == .headers) _ = (if (deaf) &d.first else &d.later).fetchAdd(1, .acq_rel);
                if (narrow) continue;
                if (deaf) return;
                if (end) try conn.sendHeaders(&wire, id, &ok, true);
            }
        }
    }

    /// On the first connection of a `narrow` one, once a request has come there.
    pub fn say(d: *Deaf, octets: []const u8) !void {
        d.saying.lockUncancelable(d.io);
        defer d.saying.unlock(d.io);
        var w = d.narrow_stream.writer(d.io, &.{});
        try w.interface.writeAll(octets);
    }

    /// Until the first connection has brought a request.
    pub fn waitFirst(d: *Deaf) !void {
        return d.waitFirsts(1);
    }

    pub fn waitFirsts(d: *Deaf, n: u32) !void {
        for (0..patience_ms) |_| {
            if (d.first.load(.acquire) >= n) return;
            try d.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// Until `n` requests have come over later connections.
    pub fn waitLater(d: *Deaf, n: u32) !void {
        for (0..patience_ms / 4) |_| {
            if (d.later.load(.acquire) >= n) return;
            try d.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    pub fn fill(d: *Deaf, client: std.Io.net.Stream) !void {
        return fillSocket(d.io, client);
    }

    /// Until the client's writing on `sync` stands still: its socket is full.
    pub fn waitStuck(d: *Deaf, sync: *Session.Sync) !void {
        var last: u64 = 0;
        var still: usize = 0;
        for (0..patience_ms) |_| {
            sync.lock();
            const turn = if (sync.sending) sync.taken else 0;
            sync.unlock();
            still = if (turn != 0 and turn == last) still + 1 else 0;
            last = turn;
            if (still == 100) return;
            try d.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }
};

/// Leave no room in a client's socket, whose server does not read. A write that
/// waits there already is no hindrance; one that is canceled may else find the
/// little that is left enough.
pub fn fillSocket(io: std.Io, client: std.Io.net.Stream) !void {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    // A buffer the kernel sizes by itself grows again as ACKs come, also after
    // it was full: a write that was canceled then finds room, and the
    // connection lives (seen under load). A size of our own stays.
    const small: c_int = 4096;
    if (linux.errno(linux.setsockopt(client.socket.handle, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&small), @sizeOf(c_int))) != .SUCCESS)
        return error.TestUnexpectedResult;
    const junk: [4096]u8 = @splat(0);
    var still: usize = 0;
    var refused: usize = 0;
    while (still < 50) {
        const rc = linux.sendto(client.socket.handle, &junk, junk.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => still = 0,
            .AGAIN => {
                // Full for now: the last segment queued takes no more. That
                // is not yet full for good (`staysFull`).
                still = if (try staysFull(client.socket.handle)) still + 1 else 0;
                refused += 1;
                if (refused == patience_ms) return error.TestTimedOut;
                try io.sleep(.fromMilliseconds(1), .awake);
            },
            else => return error.TestUnexpectedResult,
        }
    }
}

/// Whether a socket that refused a write refuses the next ones too, as long as
/// its peer does not read: the peer's window is shut and nothing that left is
/// still to be acknowledged.
///
/// A refusal alone does not say it, however many in a row (50 over 50 ms were
/// taken for it until 2027-01-01, and a third of the runs of 32 side by side on
/// two processors then found room). On a busy machine the writes here pile up
/// into one segment while the peer's end is behind; the kernel sends a segment
/// only whole, so one larger than the window the peer has left waits, with that
/// window open. About 200 ms later the kernel's timer for a peer that takes
/// nothing cuts off as much as the window holds and sends it, and what stays
/// queued has room again (seen: 45056 octets queued and none sent when the
/// writes were refused, 4096 and a canceled call's 13 left 160 ms later).
fn staysFull(fd: std.posix.fd_t) !bool {
    const linux = std.os.linux;
    var queued: c_int = 0;
    var not_sent: c_int = 0;
    if (linux.errno(linux.ioctl(fd, linux.SIOCOUTQ, @intFromPtr(&queued))) != .SUCCESS) return error.TestUnexpectedResult;
    if (linux.errno(linux.ioctl(fd, linux.SIOCOUTQNSD, @intFromPtr(&not_sent))) != .SUCCESS) return error.TestUnexpectedResult;
    if (queued != not_sent) return false;
    return try peerWindow(fd) == 0;
}

/// The window a socket's peer last announced, in octets (`tcpi_snd_wnd` of
/// the kernel's `struct tcp_info`, Linux 5.4 and later; std has no such type).
fn peerWindow(fd: std.posix.fd_t) !u32 {
    const linux = std.os.linux;
    const at = 228; // 8 octets of flags, 24 u32, 4 u64, 6 u32, 4 u64, 2 u32, 2 u64, 3 u32
    var info: [at + 4]u8 align(8) = undefined;
    var len: linux.socklen_t = info.len;
    if (linux.errno(linux.getsockopt(fd, linux.IPPROTO.TCP, linux.TCP.INFO, &info, &len)) != .SUCCESS) return error.TestUnexpectedResult;
    if (len != info.len) return error.SkipZigTest; // a kernel that does not say
    return std.mem.readInt(u32, info[at..][0..4], @import("builtin").cpu.arch.endian());
}

const Calls = struct {
    pool: *h2_upstream.Pool,
    backend: h2_upstream.Backend,

    const parts: h2_upstream.RequestParts = .{ .method = .get, .path = "/", .authority = "t" };

    fn upload(c: *Calls, bytes: []const u8) anyerror!void {
        var p = parts;
        p.method = .post;
        const call = try c.pool.beginStream(c.backend, p);
        defer c.pool.finish(call);
        try c.pool.sendBody(&call, bytes, true);
    }

    fn whole(c: *Calls, method: http.Method, body: ?[]const u8) anyerror!u16 {
        var p = parts;
        p.method = method;
        p.body = body;
        var res = try c.pool.roundtrip(c.backend, p);
        defer res.deinit(gpa);
        return res.status;
    }

    fn streamed(c: *Calls) anyerror!u16 {
        var p = parts;
        p.method = .post;
        const call = try c.pool.beginStream(c.backend, p);
        defer c.pool.finish(call);
        try c.pool.sendBody(&call, "body", true);
        return (try c.pool.awaitHead(&call)).status;
    }
};

test "turns: h2_upstream.Pool makes the calls again that waited behind a canceled upload" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try gpa.alloc(u8, 32 << 20);
    defer gpa.free(much);
    @memset(much, 'm');
    for ([_]bool{ false, true }) |in_begin| {
        var server: Deaf = undefined;
        try server.start(io);
        defer server.stop();
        var client = @import("Client.zig").init(io, gpa, .{});
        defer client.deinit();
        var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
        defer pool.deinit();
        var c: Calls = .{ .pool = &pool, .backend = .{ .host = "127.0.0.1", .port = server.port() } };

        var up = if (in_begin) try io.concurrent(uploadWhole, .{ &c, much }) else try io.concurrent(Calls.upload, .{ &c, much });
        defer up.cancel(io) catch {};
        for (0..patience_ms) |_| {
            if (pool.liveSessionCount() == 1) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        try testing.expectEqual(1, pool.liveSessionCount());
        const sync = &pool.entries.items[0].current.?.sync;
        try server.waitStuck(sync);
        try server.fill(pool.entries.items[0].current.?.hs.owned.?.stream);
        var get = try io.concurrent(Calls.whole, .{ &c, .get, null });
        defer _ = get.cancel(io) catch {};
        var post = try io.concurrent(Calls.whole, .{ &c, .post, "body" });
        defer _ = post.cancel(io) catch {};
        var streamed = try io.concurrent(Calls.streamed, .{&c});
        defer _ = streamed.cancel(io) catch {};
        try io.sleep(.fromMilliseconds(30), .awake); // until they wait
        const canceled = up.cancel(io);
        try server.waitLater(3);
        for ([_]*std.Io.Future(anyerror!u16){ &get, &post, &streamed }) |f| try testing.expectEqual(200, try f.await(io));
        // Not a WriteFailed that `begin` would take for a dead connection.
        try testing.expectError(error.Canceled, canceled);
        try testing.expectEqual(2, pool.dialCount());
        try testing.expectEqual(1, server.first.load(.acquire));
        try testing.expectEqual(3, server.later.load(.acquire));
    }
}

fn uploadWhole(c: *Calls, bytes: []const u8) anyerror!void {
    _ = try c.whole(.post, bytes);
}

/// A transport that stages a PING, as another task would, during each of its
/// next `more` writes.
const Beside = struct {
    out: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    s: *Session,
    got: usize = 0,
    more: usize = 0,

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const b: *Beside = @alignCast(@fieldParentPtr("out", w));
        b.got += std.Io.Writer.countSplat(data, splat);
        if (b.more != 0) {
            b.more -= 1;
            b.s.sync.?.lock();
            defer b.s.sync.?.unlock();
            b.s.ping();
        }
        return std.Io.Writer.countSplat(data, splat);
    }
};

test "turns: what is left with a sender during its last write goes out too" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    for ([_]bool{ false, true }) |waits| for (0..4) |more| {
        var in: std.Io.Reader = .fixed("");
        var s: Session = undefined;
        var b: Beside = .{ .s = &s };
        s = try .init(gpa, &in, &b.out, .{});
        defer s.deinit();
        var sync: Session.Sync = .init(threaded.io());
        s.share(&sync);
        sync.lock();
        defer sync.unlock();
        const id = try s.openStream(.post, "/", .{ .authority = "t" });
        b.got = 0;
        b.more = more;
        if (waits) try s.sendData(id, "0123456789", false) else s.ping();
        try testing.expectEqual(0, s.wire.items.len);
        try testing.expectEqual(@as(usize, if (waits) 19 else 17) + more * 17, b.got);
    };
}

/// A transport for `leaves`: what happens beside its writes is told by hand.
const Crowded = struct {
    out: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    s: *Session,
    /// `s.sync`, once `s` is there to ask.
    sync: ?*Session.Sync = null,
    /// The answer to stream 1 comes in, a PING is staged behind it.
    answer: bool = false,
    /// This write is over when two senders wait; a PING is staged in the next.
    gather: bool = false,
    ping: bool = false,

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const c: *Crowded = @alignCast(@fieldParentPtr("out", w));
        const n = std.Io.Writer.countSplat(data, splat);
        const sy = c.sync orelse return n;
        sy.lock();
        defer sy.unlock();
        if (c.ping or c.answer) c.s.ping();
        c.ping = false;
        if (c.answer) {
            c.answer = false;
            c.s.poll() catch return error.WriteFailed;
        }
        if (c.gather) {
            c.gather = false;
            c.ping = true;
            c.until(&sy.waiting, 2) catch return error.WriteFailed;
        }
        return n;
    }

    /// Locked.
    fn until(c: *Crowded, count: *const u32, want: u32) !void {
        const sy = c.s.sync.?;
        for (0..patience_ms) |_| {
            if (count.* == want) return;
            sy.unlock();
            defer sy.lock();
            sy.io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        return error.TestTimedOut;
    }

    fn follow(s: *Session, id: u31) Error!void {
        s.sync.?.lock();
        defer s.sync.?.unlock();
        _ = try s.awaitHead(id);
    }

    fn send(s: *Session, id: u31) Error!void {
        s.sync.?.lock();
        defer s.sync.?.unlock();
        try s.sendData(id, "0123456789", false);
    }
};

test "turns: a sender leaves the rest to one that waits, and that one has all it came for" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // SETTINGS, then ":status 200" with END_STREAM on stream 1.
    const answer = "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ "\x00\x00\x01\x01\x05\x00\x00\x00\x01\x88";
    // Who gets the lock first is the scheduler's: some rounds, not one.
    for (0..40) |i| {
        var in: std.Io.Reader = .fixed(answer);
        var s: Session = undefined;
        var c: Crowded = .{ .s = &s };
        s = try .init(gpa, &in, &c.out, .{});
        defer s.deinit();
        var sync: Session.Sync = .init(io);
        sync.own_reader = true;
        s.share(&sync);
        c.sync = &sync;
        sync.lock();
        const ids = [_]u31{ try s.openStream(.post, "/", .{ .authority = "t" }), try s.openStream(.post, "/", .{ .authority = "t" }), try s.openStream(.post, "/", .{ .authority = "t" }) };
        sync.unlock();
        if (i % 2 == 0) {
            var follower = try io.concurrent(Crowded.follow, .{ &s, ids[0] });
            sync.lock();
            const there = c.until(&sync.following, 1);
            c.answer = true;
            sync.unlock();
            const sent = Crowded.send(&s, ids[1]);
            try follower.await(io);
            try there;
            try sent;
        } else {
            c.gather = true;
            var senders: [2]std.Io.Future(Error!void) = undefined;
            for (&senders, ids[1..]) |*f, id| f.* = try io.concurrent(gathered, .{ &c, &s, id });
            const sent = Crowded.send(&s, ids[0]);
            for (&senders) |*f| try f.await(io);
            try sent;
        }
        sync.lock();
        defer sync.unlock();
        try testing.expectEqual(0, s.wire.items.len);
    }
}

/// Sends once the first sender is in its write.
fn gathered(c: *Crowded, s: *Session, id: u31) Error!void {
    for (0..patience_ms) |_| {
        s.sync.?.lock();
        const begun = !c.gather;
        s.sync.?.unlock();
        if (begun) break;
        s.sync.?.io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    return Crowded.send(s, id);
}

test "turns: whoever leaves looks whether something is left to send" {
    // Frames that nobody waits for, staged in the middle of others' turns. The
    // one the sender leaves them to may have come for something else, and has it.
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    try r.read();
    const Caller = struct {
        rig: *Rig,
        err: ?Error = null,
        /// Frames were staged and nobody was there to send them.
        left_behind: bool = false,

        const rounds = 60;

        fn run(c: *@This()) std.Io.Cancelable!void {
            for (0..rounds) |_| {
                c.round() catch |e| {
                    c.err = e;
                    return;
                };
                std.Thread.yield() catch {};
                c.look();
            }
        }

        fn round(c: *@This()) Error!void {
            const s = &c.rig.s;
            c.rig.sync.lock();
            defer c.rig.sync.unlock();
            const id = try s.openStream(.post, "/", .{ .authority = "t" });
            defer s.release(id);
            try s.sendData(id, "0123456789", false);
            try s.sendData(id, "0123456789", true);
            _ = try s.awaitHead(id);
        }

        fn look(c: *@This()) void {
            const sy = &c.rig.sync;
            sy.lock();
            defer sy.unlock();
            if (!sy.sending and sy.waiting == 0 and sy.following == 0 and c.rig.s.wire.items.len != 0) c.left_behind = true;
        }
    };
    var callers: [6]Caller = @splat(.{ .rig = &r });
    for (&callers) |*c| try r.tasks.concurrent(r.io, Caller.run, .{c});
    var answered: usize = 0;
    const until = r.in(patience_ms);
    while (answered < callers.len * Caller.rounds) {
        const from = r.seen.items.len;
        try r.take();
        for (r.seen.items[from..]) |e| if (e.end) {
            try r.server.sendPing(&r.wire, @splat('p'));
            // DATA too: `h2` ends a connection that brings nothing but PINGs.
            try r.server.sendHeaders(&r.wire, e.id, &ok, false);
            try r.server.sendData(&r.wire, e.id, "x", true);
            try r.server.sendPing(&r.wire, @splat('q'));
            answered += 1;
        };
        if (r.wire.items.len != 0) try r.tell();
        if (until.durationFromNow(r.io).raw.nanoseconds <= 0) break;
        std.Thread.yield() catch {};
    }
    if (answered < callers.len * Caller.rounds) r.to_client.end(.closed);
    try r.tasks.await(r.io);
    for (callers) |c| {
        try testing.expectEqual(null, c.err);
        try testing.expect(!c.left_behind);
    }
    // Every answer goes out without another call.
    for (0..patience_ms) |_| {
        try r.take();
        if (r.pongs == 2 * answered) break;
        try r.io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectEqual(2 * answered, r.pongs);
    try r.expectNoViolation();
}

/// A connection of an `h2_upstream.Pool` whose server takes `limit` octets.
const Link = struct {
    io: std.Io,
    in: Pipe,
    in_buf: [4096]u8 = undefined,
    out: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    mutex: std.Io.Mutex = .init,
    got: std.ArrayList(u8) = .empty,
    limit: usize = std.math.maxInt(usize),
    /// Octets of the write that waits, its end not counted in `got`.
    pending: usize = 0,
    /// Writes fail.
    broken: bool = false,
    /// What becomes of it when it is dialed: writes fail, or it takes this many
    /// octets more.
    then: union(enum) { nothing, broken, takes: usize } = .nothing,
    canceled: bool = false,
    /// A write that was canceled goes on (`resume_write`).
    resumes: bool = false,
    /// Counts the questions of the clock (`unsent`): something always moves.
    trickles: bool = false,
    asked: usize = 0,

    fn drain(w: *std.Io.Writer, data: []const []const u8, _: usize) std.Io.Writer.Error!usize {
        const l: *Link = @alignCast(@fieldParentPtr("out", w));
        const d = data[0];
        while (d.len != 0) {
            {
                l.mutex.lockUncancelable(l.io);
                defer l.mutex.unlock(l.io);
                if (l.broken) return error.WriteFailed;
                const n = @min(d.len, l.limit - l.got.items.len);
                l.pending = d.len - n;
                if (n != 0) {
                    l.got.appendSlice(gpa, d[0..n]) catch return error.WriteFailed;
                    return n;
                }
            }
            l.io.sleep(.fromMilliseconds(1), .awake) catch {
                l.canceled = true;
                return error.WriteFailed;
            };
        }
        return 0;
    }

    fn ended(ctx: *anyopaque) void {
        const l: *Link = @ptrCast(@alignCast(ctx));
        l.in.end(.closed);
    }

    fn wasCanceled(ctx: *anyopaque) bool {
        const l: *Link = @ptrCast(@alignCast(ctx));
        return l.canceled;
    }

    fn goesOn(ctx: *anyopaque) bool {
        const l: *Link = @ptrCast(@alignCast(ctx));
        defer l.canceled = false;
        return l.canceled;
    }

    fn unsent(ctx: *anyopaque) ?usize {
        const l: *Link = @ptrCast(@alignCast(ctx));
        l.asked += 1;
        return l.asked;
    }

    fn readWasCanceled(ctx: *anyopaque) bool {
        const l: *Link = @ptrCast(@alignCast(ctx));
        defer l.in.read_canceled = false;
        return l.in.read_canceled;
    }

    fn say(l: *Link, octets: []const u8) !void {
        try l.in.writer.writeAll(octets);
    }

    /// Until `n` heads have come.
    fn waitHeads(l: *Link, n: usize) !void {
        for (0..patience_ms) |_| {
            if ((try l.seen()).heads == n) return;
            try l.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// Take `n` octets more than there are and than wait, and no more.
    fn allow(l: *Link, n: usize) void {
        l.mutex.lockUncancelable(l.io);
        defer l.mutex.unlock(l.io);
        l.limit = l.got.items.len + l.pending + n;
    }

    /// Take what comes.
    fn free(l: *Link) void {
        l.mutex.lockUncancelable(l.io);
        defer l.mutex.unlock(l.io);
        l.limit = std.math.maxInt(usize);
    }

    /// Until a write waits, with all taken that may be.
    fn waitHeld(l: *Link) !void {
        for (0..patience_ms) |_| {
            l.mutex.lockUncancelable(l.io);
            const held = l.got.items.len == l.limit and l.pending != 0;
            l.mutex.unlock(l.io);
            if (held) return;
            try l.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// Requests for "/order" that this server has whole.
    fn orders(l: *Link) !usize {
        return (try l.seen()).orders;
    }

    fn seen(l: *Link) !struct { orders: usize = 0, resets: usize = 0, heads: usize = 0 } {
        l.mutex.lockUncancelable(l.io);
        defer l.mutex.unlock(l.io);
        var c: h2.Connection = .init(gpa, .server, .{ .settings = .{ .initial_window_size = 1 << 30 } });
        defer c.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        defer for (events.items) |*ev| ev.deinit(gpa);
        try c.sendPreface(&wire);
        try c.sendWindowUpdate(&wire, 0, 1 << 30);
        try c.recv(l.got.items, &wire, &events);
        var orders_n: usize = 0;
        var resets: usize = 0;
        var heads: usize = 0;
        var order: u31 = 0; // the one whose body is not over
        for (events.items) |ev| switch (ev) {
            .headers => |h| {
                heads += 1;
                for (h.headers.fields) |f| if (std.mem.eql(u8, f.value, "/order")) {
                    if (h.end_stream) orders_n += 1 else order = h.stream_id;
                };
            },
            .data => |x| if (x.end_stream and x.stream_id == order) {
                orders_n += 1;
            },
            .stream_reset => resets += 1,
            else => {},
        };
        return .{ .orders = orders_n, .resets = resets, .heads = heads };
    }
};

/// A pool, and the connections it dials. In place.
const Links = struct {
    links: [2]Link,
    dialed: usize = 0,
    /// Of an `order`.
    headers: []const http.Header = &.{},
    client: Client,
    pool: h2_upstream.Pool,

    const Client = @import("Client.zig");
    const backend: h2_upstream.Backend = .{ .host = "x", .port = 1 };

    fn start(all: *Links, io: std.Io) !void {
        return all.startAs(io, 1 << 30);
    }

    /// Each stream of the first connection has `window` octets.
    fn startAs(all: *Links, io: std.Io, window: u31) !void {
        all.dialed = 0;
        all.headers = &.{};
        for (&all.links, 0..) |*l, i| {
            l.* = .{ .io = io, .in = undefined };
            l.in = .init(io, 1 << 20, &l.in_buf);
            var c: h2.Connection = .init(gpa, .server, .{ .settings = .{ .initial_window_size = if (i == 0) window else 1 << 30 } });
            defer c.deinit();
            var wire: std.ArrayList(u8) = .empty;
            defer wire.deinit(gpa);
            try c.sendPreface(&wire);
            try c.sendWindowUpdate(&wire, 0, 1 << 30);
            try l.in.writer.writeAll(wire.items);
        }
        all.client = .init(io, gpa, .{});
        all.pool = .init(gpa, .{ .client = &all.client, .dialer = .{ .ctx = all, .dialFn = dial } });
    }

    fn stop(all: *Links) void {
        for (&all.links) |*l| l.limit = std.math.maxInt(usize);
        all.pool.deinit();
        all.client.deinit();
        for (&all.links) |*l| {
            l.in.deinit();
            l.got.deinit(gpa);
        }
    }

    fn dial(ctx: ?*anyopaque, _: h2_upstream.Backend) Client.Error!*Client.H2Session {
        const all: *Links = @ptrCast(@alignCast(ctx.?));
        const l = &all.links[all.dialed];
        all.dialed += 1;
        const hs = try Client.connectH2Over(gpa, &l.in.reader, &l.out, "t", .{});
        hs.end_transport = .{ .ctx = l, .func = Link.ended };
        hs.write_canceled = .{ .ctx = l, .func = Link.wasCanceled };
        hs.read_canceled = .{ .ctx = l, .func = Link.readWasCanceled };
        if (l.resumes) hs.resume_write = .{ .ctx = l, .func = Link.goesOn };
        if (l.trickles) hs.unsent = .{ .ctx = l, .func = Link.unsent };
        while (hs.session.conn.conn_send_window < 1 << 30) hs.session.poll() catch return error.ConnectionClosed;
        switch (l.then) {
            .nothing => {},
            .broken => l.broken = true,
            .takes => |n| l.allow(n),
        }
        return hs;
    }

    /// Until one task waits for its turn on the first connection. Octets of what
    /// is staged.
    fn waitStaged(all: *Links) !usize {
        const shared = all.pool.entries.items[0].current.?;
        for (0..patience_ms) |_| {
            shared.sync.lock();
            const n = if (shared.sync.waiting == 1) shared.hs.session.wire.items.len else 0;
            shared.sync.unlock();
            if (n != 0) return n;
            try all.client.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// Until a call reads the first connection for all, and `n` follow it.
    fn waitReading(all: *Links, n: u32) !void {
        const sync = &all.pool.entries.items[0].current.?.sync;
        for (0..patience_ms) |_| {
            sync.lock();
            const there = sync.reading and sync.following == n;
            sync.unlock();
            if (there) return;
            try all.client.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// Streams the first connection's session still knows.
    fn streams(all: *Links) usize {
        const shared = all.pool.entries.items[0].current.?;
        shared.sync.lock();
        defer shared.sync.unlock();
        return shared.hs.session.streams.count();
    }

    fn whole(all: *Links, method: http.Method, path: []const u8, body: ?[]const u8) h2_upstream.Error!u16 {
        var res = try all.pool.roundtrip(backend, .{ .method = method, .path = path, .authority = "t", .body = body });
        defer res.deinit(gpa);
        return res.status;
    }

    fn order(all: *Links, method: http.Method, body: ?[]const u8) h2_upstream.Error!void {
        const call = try all.pool.begin(backend, .{ .method = method, .path = "/order", .authority = "t", .body = body, .headers = all.headers });
        all.pool.finish(call);
    }
};

test "turns: h2_upstream.Pool does not make a request again that the server may have, unless its method allows it" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(much);
    @memset(much, 'm');
    for ([_]?http.Method{ .post, .get, null }) |m| {
        const method = m orelse .post;
        var all: Links = undefined;
        try all.start(io);
        defer all.stop();
        // The caller allows it, whatever the method.
        if (m == null) all.headers = &.{.{ .name = "Idempotency-Key", .value = "k" }};
        const l = &all.links[0];
        const upload = try all.pool.beginStream(Links.backend, .{ .method = .post, .path = "/up", .authority = "t" });
        defer all.pool.finish(upload);
        l.allow(10_000);
        var up = try io.concurrent(h2_upstream.Pool.sendBody, .{ &all.pool, &upload, much, true });
        defer up.cancel(io) catch {};
        try l.waitHeld();
        var order = try io.concurrent(Links.order, .{ &all, method, null });
        defer order.cancel(io) catch {};
        // The upload's first piece goes out, the order behind it, and 100 octets
        // of the upload's next piece, in one turn with the order.
        l.allow(try all.waitStaged() + 100);
        try l.waitHeld();
        try testing.expectError(error.Canceled, up.cancel(io));
        const got = order.await(io);
        try testing.expectEqual(1, try l.orders());
        if (m == .post) {
            try testing.expectError(error.RequestLost, got);
            try testing.expectEqual(1, all.dialed);
        } else {
            try got;
            try testing.expectEqual(1, try all.links[1].orders());
        }
    }
}

test "turns: h2_upstream.Pool hears of its caller's cancelation in the second attempt and over a dialer's stream" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ false, true }) |second| {
        var all: Links = undefined;
        try all.start(io);
        defer all.stop();
        const l = &all.links[@intFromBool(second)];
        if (second) all.links[0].then = .broken;
        l.then = .{ .takes = 3 };
        var order = try io.concurrent(Links.order, .{ &all, .get, null });
        defer order.cancel(io) catch {};
        try l.waitHeld();
        try testing.expectError(error.Canceled, order.cancel(io));
        try testing.expectEqual(@as(usize, if (second) 2 else 1), all.dialed);
    }
}

test "turns: a request with a body waits once for its turn" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.start(io);
    defer all.stop();
    const l = &all.links[0];
    const upload = try all.pool.beginStream(Links.backend, .{ .method = .post, .path = "/up", .authority = "t" });
    defer all.pool.finish(upload);
    l.allow(10_000);
    const piece: [40_000]u8 = @splat('m');
    var up = try io.concurrent(h2_upstream.Pool.sendBody, .{ &all.pool, &upload, &piece, true });
    defer up.cancel(io) catch {};
    try l.waitHeld();
    const sync = &all.pool.entries.items[0].current.?.sync;
    const turn = sync.taken;
    var call: h2_upstream.Error!h2_upstream.Call = undefined;
    var order = try io.concurrent(struct {
        fn run(p: *h2_upstream.Pool, out: *h2_upstream.Error!h2_upstream.Call) void {
            out.* = p.begin(Links.backend, .{ .method = .post, .path = "/order", .authority = "t", .body = "body" });
        }
    }.run, .{ &all.pool, &call });
    _ = all.waitStaged() catch {};
    l.allow(1 << 20);
    order.await(io);
    try up.await(io);
    sync.lock();
    const turns = sync.taken - turn;
    sync.unlock();
    all.pool.finish(try call);
    try testing.expectEqual(1, turns); // the head and the body
}

test "turns: h2_upstream.Pool.complete resets the stream of a call that was canceled" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.start(io);
    defer all.stop();
    const Whole = struct {
        fn run(p: *h2_upstream.Pool) h2_upstream.Error!void {
            var res = try p.roundtrip(Links.backend, .{ .method = .get, .path = "/order", .authority = "t" });
            res.deinit(gpa);
        }
    };
    var reads = try io.concurrent(Whole.run, .{&all.pool});
    defer reads.cancel(io) catch {};
    while (try all.links[0].orders() != 1) try io.sleep(.fromMilliseconds(1), .awake);
    var follows = try io.concurrent(Whole.run, .{&all.pool});
    defer follows.cancel(io) catch {};
    const sync = &all.pool.entries.items[0].current.?.sync;
    for (0..patience_ms) |_| {
        sync.lock();
        const there = sync.following;
        sync.unlock();
        if (there == 1) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectError(error.Canceled, follows.cancel(io));
    try testing.expectEqual(1, (try all.links[0].seen()).resets);
}

test "turns: a cancelation is still there after a reader waited to send its credit" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    const talks = try r.open(null);
    try r.take();
    try r.server.sendHeaders(&r.wire, talks, &ok, false);
    try r.server.sendData(&r.wire, talks, "yy", false);
    try r.tell();
    r.sync.lock();
    while (r.s.unreadLen(talks) == 0) try r.s.poll();
    // Another task's turn, and it has done enough.
    r.sync.sending = true;
    r.sync.relief = true;
    r.sync.unlock();
    defer {
        r.sync.lock();
        r.sync.sending = false;
        r.sync.relief = false;
        r.sync.unlock();
    }
    const Reads = struct {
        fn run(rig: *Rig, id: u31) !usize {
            rig.io.sleep(.fromMilliseconds(far_ms), .awake) catch rig.io.recancel();
            var one: [1]u8 = undefined;
            {
                rig.sync.lock();
                defer rig.sync.unlock();
                if (try rig.s.readBody(id, &one) != 1) return error.TestUnexpectedResult;
            }
            rig.io.checkCancel() catch return 1;
            return 0;
        }
    };
    var reads = try r.io.concurrent(Reads.run, .{ &r, talks });
    try testing.expectEqual(1, try reads.cancel(r.io));
}

/// A response without a body, its `:status` one octet of HPACK.
fn answerTo(comptime id: u8, comptime status: u16) *const [10]u8 {
    return &.{ 0, 0, 1, 1, 5, 0, 0, 0, id, switch (status) {
        200 => 0x88,
        400 => 0x8c,
        else => unreachable,
    } };
}

fn resetOf(comptime id: u8, comptime code: h2.ErrorCode) *const [13]u8 {
    return &.{ 0, 0, 4, 3, 0, 0, 0, 0, id, 0, 0, 0, @intCast(@backingInt(code)) };
}

/// GOAWAY that counts the streams up to `last` in, and gives no error.
fn goawayAt(comptime last: u8) *const [17]u8 {
    return &.{ 0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, last, 0, 0, 0, 0 };
}

const five_thousand: [5000]u8 = @splat('b');

test "turns: h2_upstream.Pool ends a call that was canceled while it read for all, and no other" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Both would be made again if the connection looked lost: a part of the PUT
    // and nothing of the POST's end is there.
    for ([_]http.Method{ .put, .post }) |method| {
        var all: Links = undefined;
        try all.startAs(io, 1000);
        defer all.stop();
        var order = try io.concurrent(Links.order, .{ &all, method, @as(?[]const u8, &five_thousand) });
        defer order.cancel(io) catch {};
        try waitDialed(&all, 1);
        try all.waitReading(0);
        var beside = try io.concurrent(Links.whole, .{ &all, .post, "/beside", null });
        defer _ = beside.cancel(io) catch {};
        try all.waitReading(1);
        // A read that stops inside of a frame, too.
        try all.links[0].say(answerTo(3, 200)[0..5]);
        try testing.expectError(error.Canceled, order.cancel(io));
        try all.waitReading(0);
        try all.links[0].say(answerTo(3, 200)[5..]);
        try testing.expectEqual(200, try beside.await(io));
        try testing.expectEqual(1, all.dialed);
        try testing.expectEqual(1, all.pool.liveSessionCount());
        try testing.expectEqual(1, (try all.links[0].seen()).resets);
    }
}

fn waitDialed(all: *Links, n: usize) !void {
    for (0..patience_ms) |_| {
        if (all.pool.liveSessionCount() == n) return;
        try all.client.io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

test "turns: a read of h2_upstream.Pool's own socket that is canceled leaves the connection to the others" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server: Deaf = undefined;
    try server.startAs(io, true);
    defer server.stop();
    var client = @import("Client.zig").init(io, gpa, .{});
    defer client.deinit();
    var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
    defer pool.deinit();
    var c: Calls = .{ .pool = &pool, .backend = .{ .host = "127.0.0.1", .port = server.port() } };
    var reads = try io.concurrent(Calls.whole, .{ &c, .get, null });
    defer _ = reads.cancel(io) catch {};
    try server.waitFirsts(1);
    const sync = &pool.entries.items[0].current.?.sync;
    try waitSync(io, sync, 0);
    var follows = try io.concurrent(Calls.whole, .{ &c, .post, null });
    defer _ = follows.cancel(io) catch {};
    try server.waitFirsts(2);
    try waitSync(io, sync, 1);
    try server.say(answerTo(3, 200)[0..5]);
    try io.sleep(.fromMilliseconds(20), .awake); // the half of a frame is read
    try testing.expectError(error.Canceled, reads.cancel(io));
    try server.say(answerTo(3, 200)[5..]);
    try testing.expectEqual(200, try follows.await(io));
    try testing.expectEqual(1, pool.dialCount());
    try testing.expectEqual(0, server.later.load(.acquire));
}

fn waitSync(io: std.Io, sync: *Session.Sync, following: u32) !void {
    for (0..patience_ms) |_| {
        sync.lock();
        const there = sync.reading and sync.following == following;
        sync.unlock();
        if (there) return;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

test "turns: h2_upstream.Pool makes a request again whose body waits for a server that refused it" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // The connection stays open; or another call reads for all, and it is over in
    // the same read: a frame that RFC 9113 forbids (§6.5, SETTINGS of a stream).
    for ([_]bool{ false, true }) |over| {
        var all: Links = undefined;
        try all.startAs(io, 1000);
        defer all.stop();
        const l = &all.links[0];
        var beside: ?std.Io.Future(h2_upstream.Error!u16) = null;
        defer if (beside) |*b| {
            _ = b.cancel(io) catch {};
        };
        if (over) {
            beside = try io.concurrent(Links.whole, .{ &all, .post, "/beside", null });
            try waitDialed(&all, 1);
            try all.waitReading(0);
        }
        var order = try io.concurrent(Links.order, .{ &all, .post, @as(?[]const u8, &five_thousand) });
        defer order.cancel(io) catch {};
        try waitDialed(&all, 1);
        try all.waitReading(@intFromBool(over));
        try l.say(if (over) goawayAt(1) ++ [_]u8{ 0, 0, 0, 4, 0, 0, 0, 0, 1 } else goawayAt(0));
        try finishes(io, &all.links[1]);
        try order.await(io);
        try testing.expectEqual(2, all.dialed);
        try testing.expectEqual(0, try l.orders());
        if (!over) try testing.expectEqual(1, (try l.seen()).resets);
    }
}

/// Until a whole "/order" is there.
fn finishes(io: std.Io, l: *Link) !void {
    for (0..patience_ms / 4) |_| {
        if (try l.orders() == 1) return;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

test "turns: h2_upstream.Pool makes a request again once that was reset as refused, on the same connection" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // While its body waits for credit, and while its answer is waited for.
    for ([_]?[]const u8{ &five_thousand, null }) |body| for ([_]bool{ false, true }) |twice| {
        var all: Links = undefined;
        try all.startAs(io, 1000);
        defer all.stop();
        const l = &all.links[0];
        var order = try io.concurrent(Links.whole, .{ &all, .post, "/order", body });
        defer _ = order.cancel(io) catch {};
        try waitDialed(&all, 1);
        try all.waitReading(0);
        try l.say(resetOf(1, .refused_stream));
        try l.waitHeads(2);
        if (twice) {
            try l.say(resetOf(3, .refused_stream));
            try testing.expectError(error.StreamReset, order.await(io));
        } else {
            try l.say(&[_]u8{ 0, 0, 4, 8, 0, 0, 0, 0, 3, 0, 0, 0x40, 0 }); // credit
            if (body != null) try finishes(io, l);
            try l.say(answerTo(3, 200));
            try testing.expectEqual(200, try order.await(io));
        }
        try testing.expectEqual(2, (try l.seen()).heads);
        try testing.expectEqual(1, all.dialed);
        try testing.expectEqual(1, all.pool.liveSessionCount());
        try testing.expectEqual(0, all.streams());
    };
}

test "turns: a request whose body the server resets leaves no stream behind, and is not made again" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.startAs(io, 1000);
    defer all.stop();
    var order = try io.concurrent(Links.whole, .{ &all, .put, "/order", @as(?[]const u8, &five_thousand) });
    defer _ = order.cancel(io) catch {};
    try waitDialed(&all, 1);
    try all.waitReading(0);
    try all.links[0].say(resetOf(1, .internal_error));
    try testing.expectError(error.StreamReset, order.await(io));
    try testing.expectEqual(0, all.streams());
    try testing.expectEqual(1, (try all.links[0].seen()).heads);
    try testing.expectEqual(1, all.dialed);
}

test "turns: an answer that comes before the end of the request's body is the result" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // RFC 9113 §8.1: "no error", it only wants no more of the body. Or the
    // connection ends there.
    for ([_]bool{ true, false }) |reset| {
        var all: Links = undefined;
        try all.startAs(io, 1000);
        defer all.stop();
        var order = try io.concurrent(Links.whole, .{ &all, .post, "/order", @as(?[]const u8, &five_thousand) });
        defer _ = order.cancel(io) catch {};
        try waitDialed(&all, 1);
        try all.waitReading(0);
        const l = &all.links[0];
        if (reset) {
            try l.say(answerTo(1, 400) ++ resetOf(1, .no_error));
        } else {
            try l.say(answerTo(1, 400));
            l.in.end(.closed);
        }
        try testing.expectEqual(400, try order.await(io));
        try testing.expectEqual(1, all.dialed);
    }
}

test "turns: a call canceled while it sends the reset of a refused request is not made again" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.startAs(io, 1000);
    defer all.stop();
    var order = try io.concurrent(Links.order, .{ &all, .post, @as(?[]const u8, &five_thousand) });
    defer order.cancel(io) catch {};
    try waitDialed(&all, 1);
    try all.waitReading(0);
    const l = &all.links[0];
    l.allow(0);
    defer l.allow(1 << 20); // a test that fails ends
    try l.say(goawayAt(0));
    try l.waitHeld();
    try testing.expectError(error.Canceled, order.cancel(io));
    try testing.expectEqual(1, all.dialed);
}

test "turns: h2_upstream.Pool dials again after a session that failed for lack of memory" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.start(io);
    defer all.stop();
    try all.order(.get, null);
    const shared = all.pool.entries.items[0].current.?;
    shared.sync.lock();
    shared.hs.session.broken = error.OutOfMemory;
    shared.sync.unlock();
    try testing.expectError(error.OutOfMemory, all.order(.get, null));
    try all.order(.get, null);
    try testing.expectEqual(2, all.dialed);
}

test "turns: reads of octets that are here wait once for a turn that stands still" {
    var r: Rig = undefined;
    try r.start(true, true);
    defer r.stop();
    const talks = try r.open(null);
    var up: Job = .{ .id = try r.open(null) };
    defer up.deinit();
    try r.take();
    const reads = 400;
    try r.server.sendHeaders(&r.wire, talks, &ok, false);
    try r.server.sendData(&r.wire, talks, &@as([reads]u8, @splat('y')), false);
    try r.tell();
    r.sync.lock();
    while (r.s.unreadLen(talks) == 0) try r.s.poll();
    r.sync.unlock();
    try r.stick(&up);
    r.sync.lock();
    r.sync.relief = true;
    const from = std.Io.Clock.awake.now(r.io);
    var one: [1]u8 = undefined;
    for (0..reads) |_| try testing.expectEqual(1, try r.s.readBody(talks, &one));
    const took = from.durationTo(std.Io.Clock.awake.now(r.io)).toMilliseconds();
    r.sync.unlock();
    try r.takeUntil(&up.done);
    // One wait for each would be five times that.
    try testing.expect(took < reads);
}

/// Lets a call go that would never return, and says so.
pub const Rescue = struct {
    late: std.atomic.Value(bool) = .init(false),
    task: std.Io.Future(void) = undefined,

    /// Longer than a call on its way out may take, on a busy machine too.
    const wait_ms = 10_000;

    pub fn start(r: *Rescue, io: std.Io, ctx: anytype, comptime letGo: fn (@TypeOf(ctx)) void) !void {
        r.* = .{};
        r.task = try io.concurrent(struct {
            fn run(rescue: *Rescue, i: std.Io, c: @TypeOf(ctx)) void {
                i.sleep(.fromMilliseconds(wait_ms), .awake) catch return;
                rescue.late.store(true, .release);
                letGo(c);
            }
        }.run, .{ r, io, ctx });
    }

    pub fn wasLate(r: *Rescue, io: std.Io) bool {
        r.task.cancel(io);
        return r.late.load(.acquire);
    }
};

/// The head of a response whose body follows, and two octets of that.
const begun_answer = [_]u8{ 0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88 };
const two_octets = [_]u8{ 0, 0, 2, 0, 0, 0, 0, 0, 1, 'y', 'y' };

test "turns: whoever ends a call of h2_upstream.Pool returns, also when the server takes nothing" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Way = enum { canceled, left_to_it, finish, tunnel, close };
    for (std.enums.values(Way)) |way| {
        errdefer std.debug.print("{t}\n", .{way});
        var all: Links = undefined;
        try all.start(io);
        defer all.stop();
        const l = &all.links[0];
        var rescue: Rescue = undefined;
        switch (way) {
            .canceled, .left_to_it => {
                var get = try io.concurrent(Links.whole, .{ &all, .get, "/", null });
                defer _ = get.cancel(io) catch {};
                try waitDialed(&all, 1);
                try all.waitReading(0);
                if (way == .left_to_it) {
                    const shared = all.pool.entries.items[0].current.?;
                    shared.sync.lock();
                    defer shared.sync.unlock();
                    try shared.hs.session.conn.sendPing(&shared.hs.session.wire, @splat(1));
                }
                l.allow(0);
                try rescue.start(io, l, Link.free);
                try testing.expectError(error.Canceled, get.cancel(io));
            },
            .finish, .tunnel => {
                const call = try all.pool.beginStream(Links.backend, .{ .method = .post, .path = "/", .authority = "t" });
                l.allow(0);
                try rescue.start(io, l, Link.free);
                if (way == .tunnel) all.pool.cancelTunnel(&call);
                all.pool.finish(call);
            },
            .close => {
                try all.order(.get, null);
                l.allow(0);
                try rescue.start(io, l, Link.free);
                all.pool.deinit();
                all.pool = .init(gpa, .{ .client = &all.client, .dialer = .{ .ctx = &all, .dialFn = Links.dial } });
            },
        }
        try testing.expect(!rescue.wasLate(io));
        try testing.expectEqual(0, all.pool.liveSessionCount());
        try all.order(.get, null);
        try testing.expectEqual(2, all.dialed);
    }
}

test "turns: without room for one more task the reset of a canceled call is not written, and the connection ends" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.start(io);
    defer all.stop();
    var get = try io.concurrent(Links.whole, .{ &all, .get, "/", null });
    defer _ = get.cancel(io) catch {};
    try waitDialed(&all, 1);
    try all.waitReading(0);
    threaded.concurrent_limit = .nothing;
    const got = get.cancel(io);
    threaded.concurrent_limit = .unlimited;
    try testing.expectError(error.Canceled, got);
    try testing.expectEqual(0, (try all.links[0].seen()).resets);
    try testing.expectEqual(0, all.pool.liveSessionCount());
}

test "turns: a reader hears of the cancelation that ended the write of its credit" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Reads = struct {
        fn run(p: *h2_upstream.Pool, call: *const h2_upstream.Call, whole: bool) anyerror!usize {
            if (whole) {
                var res = try p.complete(call.*);
                defer res.deinit(gpa);
                return res.body.len;
            }
            var one: [1]u8 = undefined;
            return p.readBody(call, &one);
        }
    };
    for ([_]bool{ false, true }) |whole| {
        var all: Links = undefined;
        try all.start(io);
        defer all.stop();
        const l = &all.links[0];
        const call = try all.pool.beginStream(Links.backend, .{ .method = .get, .path = "/", .authority = "t" });
        defer if (!whole) all.pool.finish(call);
        try l.say(&begun_answer);
        _ = try all.pool.awaitHead(&call);
        l.allow(0);
        try l.say(&two_octets);
        var reads = try io.concurrent(Reads.run, .{ &all.pool, &call, whole });
        defer _ = reads.cancel(io) catch {};
        try l.waitHeld();
        try testing.expectError(error.Canceled, reads.cancel(io));
    }
}

test "turns: a reset as refused behind the head of a response makes h2_upstream.Pool repeat nothing" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.start(io);
    defer all.stop();
    var post = try io.concurrent(Links.whole, .{ &all, .post, "/order", null });
    defer _ = post.cancel(io) catch {};
    try waitDialed(&all, 1);
    try all.links[0].waitHeads(1);
    try all.links[0].say(&begun_answer ++ resetOf(1, .refused_stream));
    // A second one would wait for its answer.
    var rescue: Rescue = undefined;
    try rescue.start(io, &all.links[0], struct {
        fn end(l: *Link) void {
            Link.ended(l);
        }
    }.end);
    const got = post.await(io);
    try testing.expect(!rescue.wasLate(io));
    try testing.expectError(error.StreamReset, got);
    try testing.expectEqual(1, try all.links[0].orders());
}

test "turns: a stream that only the server has ended is released with an end, not a reset" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.start(io);
    defer all.stop();
    const l = &all.links[0];
    const call = try all.pool.beginStream(Links.backend, .{ .method = .post, .path = "/order", .authority = "t" });
    defer all.pool.finish(call);
    try l.say(answerTo(1, 200));
    _ = try all.pool.awaitHead(&call);
    {
        call.shared.sync.lock();
        defer call.shared.sync.unlock();
        call.shared.hs.session.releaseEnding(call.sid);
    }
    try testing.expectEqual(0, all.streams());
    const seen = try l.seen();
    try testing.expectEqual(1, seen.orders);
    try testing.expectEqual(0, seen.resets);
}

/// A backend whose connect takes until the test ends it.
const SlowDial = struct {
    io: std.Io,
    dialing: std.atomic.Value(u32) = .init(0),
    over: std.Io.Event = .unset,

    fn dial(ctx: ?*anyopaque, _: h2_upstream.Backend) Links.Client.Error!*Links.Client.H2Session {
        const d: *SlowDial = @ptrCast(@alignCast(ctx.?));
        _ = d.dialing.fetchAdd(1, .acq_rel);
        d.over.wait(d.io) catch return error.Canceled;
        return error.ConnectFailed;
    }

    fn end(d: *SlowDial) void {
        d.over.set(d.io);
    }
};

test "turns: a call canceled while another one connects for it does not wait for that" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var dialer: SlowDial = .{ .io = io };
    var client = Links.Client.init(io, gpa, .{});
    defer client.deinit();
    var pool = h2_upstream.Pool.init(gpa, .{ .client = &client, .dialer = .{ .ctx = &dialer, .dialFn = SlowDial.dial } });
    defer pool.deinit();
    var c: Calls = .{ .pool = &pool, .backend = Links.backend };
    var first = try io.concurrent(Calls.whole, .{ &c, .get, null });
    defer _ = first.cancel(io) catch {};
    while (dialer.dialing.load(.acquire) == 0) try io.sleep(.fromMilliseconds(1), .awake);
    var second = try io.concurrent(Calls.whole, .{ &c, .get, null });
    defer _ = second.cancel(io) catch {};
    try io.sleep(.fromMilliseconds(20), .awake); // until it waits
    var rescue: Rescue = undefined;
    try rescue.start(io, &dialer, SlowDial.end);
    const got = second.cancel(io);
    try testing.expect(!rescue.wasLate(io));
    try testing.expectError(error.Canceled, got);
    try testing.expectEqual(1, dialer.dialing.load(.acquire));
}

/// A client's socket that its server does not read.
pub const FullSocket = struct {
    io: std.Io,
    stream: std.Io.net.Stream,

    pub fn cut(s: *FullSocket) void {
        s.stream.shutdown(s.io, .both) catch {};
    }
};

test "turns: a full socket holds neither a canceled call nor the end of a session" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Client = Links.Client;
    {
        var server: Deaf = undefined;
        try server.start(io);
        defer server.stop();
        var client = Client.init(io, gpa, .{});
        defer client.deinit();
        var pool = h2_upstream.Pool.init(gpa, .{ .client = &client });
        defer pool.deinit();
        var c: Calls = .{ .pool = &pool, .backend = .{ .host = "127.0.0.1", .port = server.port() } };
        var get = try io.concurrent(Calls.whole, .{ &c, .get, null });
        defer _ = get.cancel(io) catch {};
        try server.waitFirst();
        const shared = pool.entries.items[0].current.?;
        try waitSync(io, &shared.sync, 0);
        var socket: FullSocket = .{ .io = io, .stream = shared.hs.owned.?.stream };
        try server.fill(socket.stream);
        var rescue: Rescue = undefined;
        try rescue.start(io, &socket, FullSocket.cut);
        const got = get.cancel(io);
        try testing.expect(!rescue.wasLate(io));
        try testing.expectError(error.Canceled, got);
        try testing.expectEqual(0, pool.liveSessionCount());
    }
    // A session with one owner, whose last words are a reset and a GOAWAY.
    for ([_]bool{ false, true }) |reset| {
        var server: Deaf = undefined;
        try server.start(io);
        defer server.stop();
        var client = Client.init(io, gpa, .{});
        defer client.deinit();
        const hs = try client.connectH2c("127.0.0.1", server.port(), .{});
        const sid = try hs.request(.get, "/", .{});
        try server.waitFirst();
        var socket: FullSocket = .{ .io = io, .stream = hs.owned.?.stream };
        try server.fill(socket.stream);
        var rescue: Rescue = undefined;
        try rescue.start(io, &socket, FullSocket.cut);
        if (reset) hs.session.cancel(sid, .cancel);
        hs.close();
        try testing.expect(!rescue.wasLate(io));
    }
}

test "turns: a canceled write goes on to the end of what it began, and only its call ends" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try gpa.alloc(u8, 200_000);
    defer gpa.free(much);
    @memset(much, 'm');
    // With one that waits for its turn, which has to be told.
    for ([_]bool{ false, true }) |beside| {
        errdefer std.debug.print("beside {}\n", .{beside});
        var all: Links = undefined;
        try all.start(io);
        defer all.stop();
        const l = &all.links[0];
        l.resumes = true;
        const call = try all.pool.beginStream(Links.backend, .{ .method = .post, .path = "/", .authority = "t" });
        l.allow(30_000);
        var up = try io.concurrent(h2_upstream.Pool.sendBody, .{ &all.pool, &call, much, true });
        defer up.cancel(io) catch {};
        try l.waitHeld();
        var order: ?std.Io.Future(h2_upstream.Error!void) = null;
        defer if (order) |*o| o.cancel(io) catch {};
        if (beside) {
            order = try io.concurrent(Links.order, .{ &all, .get, null });
            _ = try all.waitStaged();
        }
        var later = try io.concurrent(struct {
            fn run(link: *Link) void {
                link.io.sleep(.fromMilliseconds(300), .awake) catch {};
                link.free();
            }
        }.run, .{l});
        defer later.await(io);
        try testing.expectError(error.Canceled, up.cancel(io));
        all.pool.finish(call);
        if (order) |*o| try o.await(io);
        try all.order(.get, null);
        // Every frame is whole, or this fails.
        const seen = try l.seen();
        try testing.expectEqual(@as(usize, if (beside) 2 else 1), seen.orders);
        try testing.expect(seen.resets != 0);
        try testing.expectEqual(1, all.dialed);
    }
}

test "turns: the last words have an end also when the server takes an octet now and then" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var all: Links = undefined;
    try all.start(io);
    defer all.stop();
    const l = &all.links[0];
    l.trickles = true;
    const call = try all.pool.beginStream(Links.backend, .{ .method = .post, .path = "/", .authority = "t" });
    {
        call.shared.sync.lock();
        defer call.shared.sync.unlock();
        call.shared.hs.session.away_max_ms = 2000;
    }
    l.allow(0);
    var rescue: Rescue = undefined;
    try rescue.start(io, l, Link.free);
    all.pool.finish(call);
    try testing.expect(!rescue.wasLate(io));
    try testing.expectEqual(0, all.pool.liveSessionCount());
    // Not at the first second, in which nothing was taken but something left.
    try testing.expect(l.asked > 12);
}

test "turns: an answer that is there when the write of the body fails is the result" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const much = try gpa.alloc(u8, 200_000);
    defer gpa.free(much);
    @memset(much, 'm');
    for ([_]bool{ true, false }) |answered| {
        errdefer std.debug.print("answered {}\n", .{answered});
        var all: Links = undefined;
        try all.start(io);
        defer all.stop();
        const l = &all.links[0];
        l.then = .{ .takes = 30_000 };
        var post = try io.concurrent(Links.whole, .{ &all, .post, "/order", much });
        defer _ = post.cancel(io) catch {};
        try waitDialed(&all, 1);
        try l.waitHeld();
        if (answered) try l.say(answerTo(1, 200));
        l.mutex.lockUncancelable(io);
        l.broken = true;
        l.mutex.unlock(io);
        if (answered) {
            try testing.expectEqual(200, try post.await(io));
        } else try testing.expectError(error.RequestLost, post.await(io));
        try testing.expectEqual(1, all.dialed);
        try testing.expectEqual(0, all.pool.liveSessionCount());
    }
}

test "turns: when the clock ends a write of a session with one owner, nobody was canceled" {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server: Deaf = undefined;
    try server.start(io);
    defer server.stop();
    var client = Links.Client.init(io, gpa, .{});
    defer client.deinit();
    const hs = try client.connectH2c("127.0.0.1", server.port(), .{});
    defer hs.close();
    const sid = try hs.request(.get, "/", .{});
    try server.waitFirst();
    try server.fill(hs.owned.?.stream);
    hs.session.cancel(sid, .cancel);
    try testing.expectError(error.WriteFailed, hs.request(.get, "/", .{}));
    try testing.expect(!hs.writeCanceled());
}
