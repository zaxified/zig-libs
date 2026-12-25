// SPDX-License-Identifier: MIT

//! A server for HTTP/3: sockets, connections and the threads of the handlers behind one `Server`. What a
//! connection does is `ServerConnection`'s; who carries its octets is the engine's, and there is one,
//! `user_engine.zig`. Nothing in this file knows how a connection comes to be: an engine of the
//! kernel's is one more member of `Options.Engine` and `Server.engine`.

const std = @import("std");
const http = @import("http");
const tlsserver = @import("tlsserver");
const tlsresume = @import("tlsresume");
const workerpool = @import("workerpool");
const server = @import("server.zig");
const UserEngine = @import("user_engine.zig").Engine;

const mux = http.mux;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const second = std.time.ns_per_s;

pub const Options = struct {
    /// Handler, context, limits, clocks and hooks, as `ServerConnection` takes them. Here is different:
    /// - `dispatcher` null: a pool of threads of the server's own (`handlers`).
    /// - `now` null: the clock of the server's `io`.
    /// - `peer`, `wake`, `wake_ctx` and `draining` are the server's: set, they are `InvalidOptions`.
    /// Hooks run on the threads that drive connections, several at once with several `workers`, and must
    /// not block.
    http: server.Options,
    /// Certificate, tickets and the rest, as `http.Server` takes them, borrowed until `deinit`. One
    /// configuration serves both: `random`, `alpn_protocols`, `quic` and `early_data` are not read here.
    tls: *const tlsserver.Config,
    /// Port 0: a free one, see `Server.address`. A port somebody has is `AddressInUse`.
    address: Io.net.IpAddress,
    /// False with the address `[::]`: clients of IPv4 too, shown as `::ffff:a.b.c.d`. Null: as the
    /// system has it.
    ip6_only: ?bool = null,
    /// Threads that drive connections, 1 to 256. Each has its own connections.
    workers: u16 = 1,
    handlers: Handlers = .{},
    connections: Connections = .{},
    /// Null: none is taken.
    early_data: ?EarlyData = null,
    engine: Engine = .{ .user = .{} },

    /// The server's own pool. Not used with `http.dispatcher`.
    pub const Handlers = struct {
        /// Each runs one handler at a time, and has it until it returns: also while it waits for its
        /// client, and for as long as an event stream lasts that was not detached.
        threads: u16 = 32,
        /// Requests of all connections that wait for one of them. The next one is rejected with
        /// H3_REQUEST_REJECTED: its client may send it again, also elsewhere.
        queued: u32 = 1024,
        /// Handlers of one connection at once; its other requests wait in the connection.
        per_connection: u32 = 8,
    };

    pub const Connections = struct {
        /// Of each worker. The next client is refused.
        max: u32 = 10_000,
        /// Silence after which a connection is over. 0: none.
        idle_timeout_ms: u32 = 30_000,
        handshake_timeout_ms: u32 = 10_000,
        /// A sign of life after so much silence. 0: none.
        keep_alive_ms: u32 = 0,
        /// How many octets of requests a client may be ahead of who reads them: one stream, and a whole
        /// connection. The second is what one client can make the server hold, at once and for all its
        /// requests together (beside `http.max_unread`). A stream begins with its share of it, seven eighths
        /// of the second divided by `http.limits.max_streams_bidi` (14 MiB / 100 = 143 KiB), at most 256 KiB,
        /// and may have more once its octets are read: so requests that wait for a handler never keep out the
        /// octets of those that have one. For less memory lower the second or the number of streams. A
        /// share of less than an octet is `InvalidOptions`.
        max_stream_window: u32 = 6 << 20,
        max_connection_window: u64 = 16 << 20,
        /// Unidirectional streams a client may have open at once, at least 3 (RFC 9114 section 6.2): HTTP/3 takes
        /// three, and the rest is room for streams of types we do not know, which are refused (section 6.2 asks not
        /// to be tight here). Each one more is state for one more stream that a client may make us hold.
        max_streams_uni: u32 = 8,
    };

    /// Requests in the first flight of a client that comes back (0-RTT). Whoever records them can send them again:
    /// see `server.Options.early_unsafe`. Needs `tls.tickets`, whose keys make a ticket good at every worker,
    /// and at every host that has them.
    pub const EarlyData = struct {
        /// Who remembers which tickets were used. Null: the server itself, which is right for one process
        /// alone. Asked by all workers at once.
        replay: ?tlsserver.server.ReplayGuard = null,
        /// How many the server itself remembers. While all of them are fresh no other early data is taken, and
        /// those clients are served after the handshake.
        remembered: u32 = 16 * 1024,
        /// How wrong a client's clock may be, in seconds.
        max_age_skew_s: u32 = 60,
    };

    pub const Engine = union(enum) {
        /// The transport runs in this process, over UDP sockets.
        user: struct {
            /// Asked of the system for each worker's socket; null keeps its default.
            receive_buffer: ?u31 = 4 << 20,
            send_buffer: ?u31 = null,
        },
    };
};

pub const InitError = error{
    /// What contradicts itself, or is out of range. Also what `tls` cannot serve with.
    InvalidOptions,
    OutOfMemory,
    EntropyUnavailable,
    AccessDenied,
    AddressInUse,
    AddressUnavailable,
    AddressFamilyUnsupported,
    SystemResources,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    /// No thread for a handler.
    ThreadsUnavailable,
    Unexpected,
};

pub const StartError = error{ AlreadyStarted, OutOfMemory, SystemResources, Unexpected };

pub const StopOptions = struct {
    /// How long requests may go on. Also with nothing to do a connection takes two times `goaway_grace`
    /// to say farewell.
    grace_ns: u64 = 10 * second,
};

/// Counts since the start, and how it stands now.
pub const Stats = struct {
    connections: u64,
    connections_opened: u64,
    /// Given to a handler, and rejected because there was no room for them.
    requests: u64,
    rejected: u64,
    /// Handlers that run, and requests that wait for a thread; 0 with the caller's dispatcher.
    running: usize,
    waiting: usize,
};

/// What an engine is given. Everything in it outlives the engine.
pub const Setup = struct {
    options: *const Options,
    /// Complete: what each connection gets, but for `wake` and `wake_ctx`.
    http: *const server.Options,
    replay: ?tlsserver.server.ReplayGuard,
};

pub const Server = struct {
    gpa: Allocator,
    io: Io,
    options: Options,
    http: server.Options,
    pool: ?*workerpool.WorkerPool = null,
    dispatcher: mux.Dispatcher,
    replay: ?Replay = null,
    draining: std.atomic.Value(bool) = .init(false),
    requests: std.atomic.Value(u64) = .init(0),
    rejected: std.atomic.Value(u64) = .init(0),
    engine: union(enum) { user: UserEngine },

    /// In place, and never moved: `s` is used by the threads. `gpa` has to be safe for threads. Binds the
    /// address, so that clients who come before `start` wait. After an error nothing is left.
    pub fn init(s: *Server, gpa: Allocator, io: Io, options: Options) InitError!void {
        try check(&options);
        s.* = .{
            .gpa = gpa,
            .io = io,
            .options = options,
            .http = options.http,
            .dispatcher = undefined,
            .engine = undefined,
        };
        s.http.draining = &s.draining;
        if (s.http.now == null) s.http.now = .{ .ctx = &s.io, .epochSeconds = epochSeconds };

        if (options.early_data) |e| if (e.replay == null) {
            // Both ways, and a second for whole ones: what `ReplayGuard` asks for.
            const window_s = 2 * @as(i64, e.max_age_skew_s) + 1;
            s.replay = .{ .io = io, .seen = .init(gpa, e.remembered, window_s * 1000) };
        };
        errdefer if (s.replay) |*r| r.seen.deinit();

        const h = options.handlers;
        s.dispatcher = options.http.dispatcher orelse blk: {
            s.pool = workerpool.WorkerPool.init(gpa, .{ .io = io, .n_workers = h.threads, .max_queued = h.queued }) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.ThreadsUnavailable,
            };
            break :blk .{ .ctx = s.pool.?, .spawn = submit, .max_concurrent_handlers = h.per_connection };
        };
        errdefer if (s.pool) |p| p.deinit();
        s.http.dispatcher = s.dispatcher;
        s.http.dispatcher.?.ctx = s;
        s.http.dispatcher.?.spawn = spawn;
        if (s.dispatcher.finished != null) s.http.dispatcher.?.finished = finished;

        const setup: Setup = .{
            .options = &s.options,
            .http = &s.http,
            .replay = if (options.early_data) |e| e.replay orelse s.replay.?.guard() else null,
        };
        switch (options.engine) {
            .user => {
                s.engine = .{ .user = undefined };
                try s.engine.user.init(gpa, io, &setup);
            },
        }
    }

    fn check(o: *const Options) error{InvalidOptions}!void {
        const h = &o.http;
        if (h.peer != null or h.wake != null or h.wake_ctx != null or h.draining != null or
            o.workers == 0 or o.workers > 256 or o.connections.max == 0 or o.connections.max_streams_uni < 3) return error.InvalidOptions;
        if (h.dispatcher) |d| {
            if (d.max_concurrent_handlers == 0) return error.InvalidOptions;
        } else if (o.handlers.threads == 0 or o.handlers.per_connection == 0 or o.handlers.queued == 0) return error.InvalidOptions;
        if (o.early_data) |e| if (o.tls.tickets == null or (e.replay == null and e.remembered == 0)) return error.InvalidOptions;
    }

    /// Once. After an error `deinit` is next.
    pub fn start(s: *Server) StartError!void {
        switch (s.engine) {
            inline else => |*e| try e.start(),
        }
    }

    /// With the port that was chosen.
    pub fn address(s: *const Server) Io.net.IpAddress {
        switch (s.engine) {
            inline else => |*e| return e.address(),
        }
    }

    /// Any thread, also a signal handler, and as often as you like: the earliest end holds. From here on new
    /// clients are refused. Those there are hear that no more requests are taken (GOAWAY), a while later which
    /// were, and those run to their end or to the end of `grace_ns`; then their connections are closed, and what a
    /// handler does with its request fails. Returns at once; `wait` waits.
    pub fn stop(s: *Server, o: StopOptions) void {
        // Before the engine wakes its connections, so that each of them sees it.
        s.draining.store(true, .release);
        switch (s.engine) {
            inline else => |*e| e.stop(o.grace_ns),
        }
    }

    /// Until the server has stopped, because of `stop` or of the error, and no handler runs any more. A
    /// handler that never returns keeps it waiting: nobody can end a thread from outside. It joins threads, so it
    /// is no cancelation point of `std.Io`: `stop` ends it. One thread; again is allowed.
    pub fn wait(s: *Server) error{NetworkFailed}!void {
        switch (s.engine) {
            inline else => |*e| return e.wait(),
        }
    }

    /// Stops at once what still runs, and waits as `wait` does. Every call of `stop` on other threads has
    /// returned before, and a signal handler that calls it is removed.
    pub fn deinit(s: *Server) void {
        s.stop(.{ .grace_ns = 0 });
        s.wait() catch {};
        // No handler has anything of a connection any more. Its thread may still be on the way out of the
        // job, and that touches the pool alone.
        if (s.pool) |p| p.deinit();
        switch (s.engine) {
            inline else => |*e| e.deinit(),
        }
        if (s.replay) |*r| r.seen.deinit();
        s.* = undefined;
    }

    /// Any thread.
    pub fn stats(s: *const Server) Stats {
        const c = switch (s.engine) {
            inline else => |*e| e.counts(),
        };
        return .{
            .connections = c.open,
            .connections_opened = c.opened,
            .requests = s.requests.load(.monotonic),
            .rejected = s.rejected.load(.monotonic),
            .running = if (s.pool) |p| p.workingCount() else 0,
            .waiting = if (s.pool) |p| p.queuedCount() else 0,
        };
    }

    /// `Dispatcher.spawn` of every connection: counts, and passes on.
    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const s: *Server = @ptrCast(@alignCast(ctx.?));
        const taken = s.dispatcher.spawn(s.dispatcher.ctx, task);
        _ = (if (taken) &s.requests else &s.rejected).fetchAdd(1, .monotonic);
        return taken;
    }

    fn finished(ctx: ?*anyopaque) void {
        const s: *Server = @ptrCast(@alignCast(ctx.?));
        s.dispatcher.finished.?(s.dispatcher.ctx);
    }

    fn submit(ctx: ?*anyopaque, task: mux.Task) bool {
        const pool: *workerpool.WorkerPool = @ptrCast(@alignCast(ctx.?));
        pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
        return true;
    }

    fn epochSeconds(ctx: ?*anyopaque) i64 {
        const io: *const Io = @ptrCast(@alignCast(ctx.?));
        return Io.Clock.real.now(io.*).toSeconds();
    }
};

/// Tickets that brought early data, for all workers: a client may come back to any of them.
const Replay = struct {
    io: Io,
    lock: Io.Mutex = .init,
    seen: tlsresume.replay.StrikeRegister,

    fn guard(r: *Replay) tlsserver.server.ReplayGuard {
        return .{ .ctx = r, .admit = admit };
    }

    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const r: *Replay = @ptrCast(@alignCast(ctx.?));
        r.lock.lockUncancelable(r.io);
        defer r.lock.unlock(r.io);
        return r.seen.checkAndMark(ticket, now_ms) catch false;
    }
};

/// Room for every `altSvc`.
pub const alt_svc_len = "h3=\":65535\"; ma=4294967295".len;

/// The value of `alt-svc` (RFC 7838) that tells clients of HTTP/1.1 and HTTP/2 that the same host serves
/// HTTP/3 at `port`, good for `max_age_s` seconds: for `http.Server.Options.alt_svc`.
pub fn altSvc(buf: *[alt_svc_len]u8, port: u16, max_age_s: u32) []const u8 {
    return std.mem.print(buf, "h3=\":{d}\"; ma={d}", .{ port, max_age_s }) catch unreachable;
}

test altSvc {
    var buf: [alt_svc_len]u8 = undefined;
    try std.testing.expectEqualStrings("h3=\":443\"; ma=86400", altSvc(&buf, 443, 86400));
    try std.testing.expectEqualStrings("h3=\":65535\"; ma=4294967295", altSvc(&buf, 65535, std.math.maxInt(u32)));
}
