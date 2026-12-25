// SPDX-License-Identifier: MIT

//! A shared client session (`h2_client.Session.Sync`) whose server takes nothing
//! for a while: one call is held in its write, and the others are not. The
//! counterpart of `h2_send_test.zig`, over the same pipes, so that "full" is
//! exact.

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const h2_client = @import("h2_client.zig");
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

    /// One stream whose DATA is stuck in the pipe, as if the server read nothing.
    fn stick(r: *Rig, up: *Job) !void {
        try r.take();
        r.to_server.mutex.lockUncancelable(r.io);
        r.to_server.cap = 4096;
        r.to_server.mutex.unlock(r.io);
        r.to_server.full.store(false, .release);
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
    does: enum { send, head, body } = .send,
    len: usize = long,
    rig: *Rig = undefined,
    future: ?std.Io.Future(void) = null,
    canceling: ?std.Io.Future(void) = null,
    err: ?Error = null,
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
        for (0..patience_ms) |_| {
            r.sync.lock();
            const reads = r.sync.reading;
            r.sync.unlock();
            if (reads) break;
            try r.io.sleep(.fromMilliseconds(1), .awake);
        }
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
        // The one that reads is woken by its transport.
        r.to_client.end(.closed);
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
        for (0..patience_ms) |_| {
            r.sync.lock();
            const there = r.sync.reading;
            r.sync.unlock();
            if (there) break;
            try r.io.sleep(.fromMilliseconds(1), .awake);
        }
        try other.begin(&r);
        try r.server.sendPing(&r.wire, @splat('p'));
        try r.tell();
        try r.to_server.waitFull();
        try reads.cancel();
        try reads.wait();
        try testing.expectEqual(@as(?Error, error.WriteFailed), reads.err);
        r.to_client.end(.closed);
        try other.wait();
        try testing.expectEqual(@as(?Error, error.ConnectionClosed), other.err);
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
        const given_up = try r.open(if (canceled) null else 30);
        try r.stick(&up);
        var gives_up: Job = .{ .id = given_up, .len = 40_000 };
        defer gives_up.deinit();
        try gives_up.begin(&r);
        if (canceled) {
            // Its first piece is staged beside the other call's.
            for (0..patience_ms) |_| {
                r.sync.lock();
                const waits = r.sync.waiting;
                r.sync.unlock();
                if (waits != 0) break;
                try r.io.sleep(.fromMilliseconds(1), .awake);
            }
            try gives_up.cancel();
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
