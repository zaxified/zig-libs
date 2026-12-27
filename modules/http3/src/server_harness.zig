// SPDX-License-Identifier: MIT

//! Test only: a `ServerConnection` against a client session, over either test transport. Handlers run
//! when the test says (`Tasks`), on its own thread, or on threads of their own.

const std = @import("std");
const http = @import("http");
const transport = @import("transport.zig");
const session = @import("session.zig");
const server = @import("server.zig");
const harness = @import("session_harness.zig");
const mux = http.mux;

pub const StreamId = transport.StreamId;
pub const both = harness.both;
pub const Seen = harness.Seen;
pub const Field = harness.Field;
pub const field = harness.field;
pub const get = harness.get;
pub const post = harness.post;
pub const second = std.time.ns_per_s;

/// The dispatcher of the tests.
pub const Tasks = struct {
    gpa: std.mem.Allocator,
    /// Null: `work` runs them.
    threads: bool = false,
    io: ?std.Io = null,
    /// Refuses this many tasks first.
    full: u32 = 0,
    refused: u32 = 0,
    queue: std.ArrayList(mux.Task) = .empty,
    running: std.atomic.Value(u32) = .init(0),

    pub fn deinit(t: *Tasks) void {
        std.debug.assert(t.queue.items.len == 0);
        while (t.running.load(.acquire) != 0) std.Thread.yield() catch {};
        t.queue.deinit(t.gpa);
    }

    pub fn dispatcher(t: *Tasks) mux.Dispatcher {
        return .{ .ctx = t, .spawn = spawn, .io = t.io };
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const t: *Tasks = @ptrCast(@alignCast(ctx));
        if (t.full != 0) {
            t.full -= 1;
            t.refused += 1;
            return false;
        }
        if (!t.threads) {
            t.queue.append(t.gpa, task) catch return false;
            return true;
        }
        _ = t.running.fetchAdd(1, .acq_rel);
        const thread = std.Thread.spawn(.{}, run, .{ t, task }) catch {
            _ = t.running.fetchSub(1, .acq_rel);
            return false;
        };
        thread.detach();
        return true;
    }

    fn run(t: *Tasks, task: mux.Task) void {
        task.func(task.ctx);
        _ = t.running.fetchSub(1, .acq_rel);
    }

    /// Runs the oldest task.
    pub fn one(t: *Tasks) bool {
        if (t.queue.items.len == 0) return false;
        const task = t.queue.orderedRemove(0);
        task.func(task.ctx);
        return true;
    }

    pub fn work(t: *Tasks) bool {
        var any = false;
        while (t.one()) any = true;
        return any;
    }
};

/// `HTTP3_LATE=<n>`: a handler that has said that it began gives up its time n times before it goes on.
/// Shows a test that takes "it began" for "it has read".
pub fn late() void {
    const text = std.testing.environ.getPosix("HTTP3_LATE") orelse return;
    const n = std.fmt.parseInt(u32, text, 10) catch @panic("HTTP3_LATE");
    for (0..n) |_| std.Thread.yield() catch {};
}

/// For a loop that waits for a thread: it ends by the wall clock. A number of turns says nothing on a
/// machine that has other work for its cores. See `Rig.within`.
pub const Watchdog = struct {
    started: std.Io.Timestamp,

    pub fn start() Watchdog {
        return .{ .started = std.Io.Clock.awake.now(std.testing.io) };
    }

    fn over(w: *const Watchdog) bool {
        return w.started.durationTo(std.Io.Clock.awake.now(std.testing.io)).toMilliseconds() >= 20_000;
    }
};

pub fn Rig(comptime T: type) type {
    return struct {
        const Self = @This();
        pub const Conn = server.ServerConnection(T);
        pub const H = harness.Harness(T);

        h: H,
        conn: Conn,
        tasks: Tasks,
        wakes: std.atomic.Value(u32) = .init(0),
        turn_was: server.Turn = .wait,
        /// The handlers that were queued are run between the turns.
        auto: bool = true,
        /// The connection is left alone.
        asleep: bool = false,
        /// Of `sleepyTurn`: there is a reason to drive, and what was seen when it was last looked for.
        awake: bool = true,
        wakes_seen: u32 = 0,
        kernel_seen: u64 = 0,

        pub const Setup = struct {
            options: server.Options,
            client: ?session.Limits = .{},
            config: T.Config = .{ .stream_buffer = 64 * 1024, .connection_buffer = 256 * 1024 },
            seed: u64 = 1,
            gpa: ?std.mem.Allocator = null,
            /// Of the transport, the client and the harness.
            rest_gpa: std.mem.Allocator = std.testing.allocator,
            threads: bool = false,
            io: ?std.Io = null,
            max_handlers: u32 = 8,
            /// Instead of `Tasks`.
            dispatcher: ?mux.Dispatcher = null,
        };

        pub fn init(r: *Self, setup: Setup) !void {
            const gpa = setup.rest_gpa;
            r.wakes = .init(0);
            r.auto = true;
            r.asleep = false;
            r.awake = true;
            r.wakes_seen = 0;
            r.kernel_seen = 0;
            r.turn_was = .wait;
            r.tasks = .{ .gpa = gpa, .threads = setup.threads, .io = setup.io };
            try r.h.init(gpa, .{ .client = setup.client, .server = null, .seed = setup.seed, .config = setup.config });
            r.h.end(.server).outside = true;
            if (setup.threads) r.h.tick = 0;
            var o = setup.options;
            var d = setup.dispatcher orelse r.tasks.dispatcher();
            d.max_concurrent_handlers = setup.max_handlers;
            if (o.dispatcher) |given| d.stall_timeout_ms = given.stall_timeout_ms;
            o.dispatcher = d;
            if (o.wake == null) {
                o.wake = woken;
                o.wake_ctx = r;
            }
            try r.conn.init(setup.gpa orelse gpa, o);
        }

        fn woken(ctx: ?*anyopaque) void {
            const r: *Self = @ptrCast(@alignCast(ctx));
            _ = r.wakes.fetchAdd(1, .release);
        }

        pub fn deinit(r: *Self) void {
            // What was queued still has to return before the connection may go.
            if (r.tasks.queue.items.len != 0) {
                r.conn.abandon();
                _ = r.tasks.work();
            }
            r.conn.deinit();
            r.tasks.deinit();
            r.h.deinit();
        }

        pub fn drive(r: *Self) server.Turn {
            r.turn_was = r.conn.drive(r.h.t(.server), r.h.now);
            return r.turn_was;
        }

        /// One round: the client, the network, the server, its handlers.
        pub fn turn(r: *Self) !bool {
            var progress = try r.h.turn();
            if (!r.asleep) {
                if (r.conn.wanted()) progress = true;
                if (r.drive() == .again) progress = true;
            }
            if (r.auto and r.tasks.work()) progress = true;
            return progress;
        }

        /// `turn` drives the server whether it has a reason or not, so nothing it does can show that a
        /// wake was lost. Here the owner sleeps: it drives when octets of the client came, when
        /// `Options.wake` was called, after `.again`, and at the deadline. It does not learn that a
        /// client made room for octets: an answer has to fit into the transport.
        pub fn sleepyTurn(r: *Self) !bool {
            var progress = try r.h.serve(.client);
            if (r.h.pair.step()) r.awake = true;
            if (T == @import("socket_model.zig").SocketModel) {
                if (r.h.pair.client.in_kernel != r.kernel_seen) r.awake = true;
            }
            const wakes = r.wakes.load(.acquire);
            if (wakes != r.wakes_seen) r.awake = true;
            r.wakes_seen = wakes;
            if (r.conn.nextDeadline()) |at| if (at <= r.h.now) {
                r.awake = true;
            };
            if (!r.awake) return progress;
            progress = true;
            // As the loop in `server.zig` has it: a look at `wanted` before the owner sleeps.
            r.awake = r.drive() == .again or r.conn.wanted();
            if (T == @import("socket_model.zig").SocketModel) r.kernel_seen = r.h.pair.client.in_kernel;
            return progress;
        }

        /// In a loop that waits for a thread, each time around. After 20 s: how things stand, and an
        /// error.
        pub fn within(r: *Self, w: *const Watchdog) !void {
            if (!w.over()) return;
            r.dump();
            return error.NeverHappens;
        }

        /// Until nothing moves and no handler runs.
        pub fn run(r: *Self) !void {
            var quiet: u32 = 0;
            var busy: u32 = 0;
            var waits: ?Watchdog = null;
            while (quiet < 4) {
                if (try r.turn()) {
                    quiet = 0;
                    waits = null;
                    busy += 1;
                    if (busy == 2_000_000) return error.NeverEnds;
                } else if (r.tasks.running.load(.acquire) != 0) {
                    quiet = 0;
                    if (waits) |*w| try r.within(w) else waits = .start();
                    std.Thread.yield() catch {};
                } else quiet += 1;
            }
        }

        /// Turns until `flag` is at least `n`: a handler on a thread got that far.
        pub fn until(r: *Self, flag: *const std.atomic.Value(u32), n: u32) !void {
            const w: Watchdog = .start();
            while (flag.load(.acquire) < n) {
                try r.within(&w);
                if (!try r.turn()) std.Thread.yield() catch {};
            }
        }

        /// Turns until the handler of `id` has read octets, and all there are: now it waits for more.
        pub fn hungry(r: *Self, id: StreamId) !void {
            const w: Watchdog = .start();
            while (true) {
                try r.within(&w);
                _ = try r.turn();
                {
                    r.conn.gate.lock();
                    defer r.conn.gate.unlock();
                    if (r.conn.jobs.getPtr(@backingInt(id))) |job| if (r.conn.find(@backingInt(id))) |o| {
                        if (o.reads != 0 and job.owed == 0) return;
                    };
                }
                std.Thread.yield() catch {};
            }
        }

        /// Lets `ns` pass, then runs.
        pub fn wait(r: *Self, ns: u64) !void {
            r.h.now += ns;
            try r.run();
        }

        pub fn request(r: *Self, fields: []const harness.Field, end: bool) !StreamId {
            const id = try r.h.ses(.client).request(r.h.t(.client), fields, end, r.h.now);
            _ = r.h.seen(.client, id);
            return id;
        }

        pub fn send(r: *Self, id: StreamId, bytes: []const u8, end: bool) !void {
            var at: usize = 0;
            var stuck: u32 = 0;
            var waits: ?Watchdog = null;
            while (true) {
                const n = try r.h.ses(.client).sendData(r.h.t(.client), id, bytes[at..], end, r.h.now);
                at += n;
                if (at == bytes.len) return;
                stuck = if (n == 0) stuck + 1 else 0;
                if (r.tasks.threads) {
                    // A handler on a thread makes room when it gets to run.
                    if (n != 0) waits = null else if (waits) |*w| try r.within(w) else waits = .start();
                    std.Thread.yield() catch {};
                } else if (stuck == 1000) return error.PeerTakesNothing;
                _ = try r.turn();
            }
        }

        pub fn seen(r: *Self, id: StreamId) *harness.Seen {
            return r.h.seen(.client, id);
        }

        /// Everything this connection counts is back, and no bound was passed.
        pub fn sound(r: *Self) !void {
            const c = &r.conn;
            c.gate.lock();
            defer c.gate.unlock();
            var staged: usize = 0;
            for (c.outs.items) |o| {
                staged += o.held;
                try std.testing.expectEqual(o.interim.items.len + o.send_interim.items.len + o.staged.items.len + o.tail.items.len + (o.sending.items.len - o.sent) + o.send_tail.items.len + o.taken, o.held);
            }
            try std.testing.expectEqual(staged, c.staged_total);
            var unread: usize = 0;
            for (c.jobs.values()) |*job| unread += job.owed;
            try std.testing.expectEqual(unread, c.unread_total);
            // One told to sleep until a time that is past would never sleep.
            if (r.turn_was == .wait and !c.left) if (c.nextDeadline()) |at| if (at <= c.now) return error.DeadlinePassed;
            if (c.look_every != 0 and r.turn_was == .wait and !c.left and !c.want.load(.acquire)) for (c.outs.items) |o| {
                const job = c.jobs.getPtr(o.id) orelse continue;
                if (o.look_at == null and o.awaits and job.owed == 0 and !job.tunnel and !o.over and !o.read_over) return error.NobodyLooks;
            };
            // An owner told to sleep without a limit: whatever is open waits for a handler, for the
            // application or for the peer's next octet, never for this server.
            if (r.turn_was != .wait or c.left or c.want.load(.acquire) or c.nextDeadline() != null) return;
            if (c.phase != .serving and c.phase != .final and c.phase != .closing) return error.DrainWithoutDeadline;
            if (c.phase == .final and c.outs.items.len == 0) return error.DrainWithoutDeadline;
            if (c.opts.write_timeout == 0 or c.opts.delivery_timeout == 0) return;
            for (c.outs.items) |o| {
                if (c.jobs.contains(o.id) or (o.detached and !o.fin and !o.ended) or (o.over and o.read_over)) continue;
                return error.NothingEndsIt;
            }
        }

        /// For a test that failed.
        pub fn dump(r: *Self) void {
            const c = &r.conn;
            const p = std.debug.print;
            p("  server: phase {t}, left {}, want {}, look {}, attended {}, attentive {}, inflight {}, staged {}, unread {}, reads_wait {}, deadline {?d}, now {d}\n", .{ c.phase, c.left, c.wanted(), c.look, c.attended, c.attentive, c.gate.inflight, c.staged_total, c.unread_total, c.reads_wait, c.nextDeadline(), r.h.now });
            for (c.outs.items) |o| p("  out {d}: over {}, read_over {}, ended {}, fin {}, fin_given {}, dirty {}, blocked {}, waits {}, held {d}, staged {d}, room_wanted {}, more_body {}, held_back {}, detached {}, reads {d}, job {}\n", .{ o.id, o.over, o.read_over, o.ended, o.fin, o.fin_given, o.dirty, o.blocked, o.sent < o.sending.items.len, o.held, o.staged.items.len, o.room_wanted, o.more_body, o.held_back, o.detached, o.reads, c.jobs.contains(o.id) });
            for (c.jobs.keys(), c.jobs.values()) |id, *j| p("  job {d}: complete {}, dispatched {}, streaming {}, rst {}, owed {d}, over_cap {}\n", .{ id, j.complete, j.dispatched, j.streaming, j.rst, j.owed, j.over_cap });
            if (T != @import("socket_model.zig").SocketModel) return;
            const pair = &r.h.pair;
            p("  sockets: message {d}, stream {d}, connection {d}; in the kernel {d} and {d}, starved {} and {}\n", .{ pair.options.message, pair.options.stream_buffer, pair.options.connection_buffer, pair.client.in_kernel, pair.server.in_kernel, pair.client.starved, pair.server.starved });
            for (pair.streams.values()) |s| for (&s.halves, 0..) |*h, i| if (h.exists) p("  {d} from {s}: {d} in the kernel, {d} unread, fin {} given {}, short {}, read_over {}, stop {?d}, reset {?d}\n", .{ @backingInt(s.id), if (i == 0) "client" else "server", h.data.items.len, h.buffer.items.len, h.fin, h.fin_given, h.short, h.read_over, h.stop, h.reset });
        }

        /// The connection holds nothing of any request.
        pub fn empty(r: *Self) !void {
            try r.sound();
            const c = &r.conn;
            try std.testing.expectEqual(@as(usize, 0), c.outs.items.len);
            try std.testing.expectEqual(@as(usize, 0), c.jobs.count());
            try std.testing.expectEqual(@as(usize, 0), c.staged_total);
            try std.testing.expectEqual(@as(usize, 0), c.unread_total);
            try std.testing.expectEqual(@as(usize, 0), c.session.live());
            try std.testing.expect(c.idle());
            try r.h.blameless();
        }
    };
}
