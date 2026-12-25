// SPDX-License-Identifier: MIT

//! Long-lived responses: a handler that learns its peer went away
//! (`PeerWatch`) and a response that stays open and is fed later from other
//! threads (`Hold`) — the shape an SSE push channel, a long poll or a
//! cancellable streamed answer needs.
//!
//! The model is Go `net/http`'s: the handler runs on its own task and simply
//! stays in it. Go streams with `http.Flusher` / `ResponseController.Flush`,
//! learns that the client left through `Request.Context().Done()` (cancelled
//! when the connection's background read, started once the body hit EOF,
//! sees EOF or an error, and on HTTP/2 when the stream is reset or the
//! connection ends) and runs a callback with `context.AfterFunc`. Here:
//!
//! - `PeerWatch.start(req, hook)` / `gone()` / `stop()` is
//!   `Context().Done()` + `AfterFunc`. On HTTP/1.1 over a socket a task on the
//!   server's `Io` waits in poll(2) for the socket's `POLLRDHUP`/`POLLHUP`/
//!   `POLLERR` — it consumes no byte, so a pipelined next request (or a TLS
//!   record) stays where the serving loop will read it, and only the peer
//!   closing (half-close included, as Go's EOF) counts as gone. On HTTP/2
//!   with `Options.h2_dispatcher` the connection task fires the hook when the
//!   stream is reset or the connection ends; no task is started.
//! - `Hold` is a held-open response: the handler commits the head
//!   (`begin`), then `run` writes whatever other threads `send` until the
//!   stream ends (`End`). The owner waits in poll(2) on an eventfd (and on
//!   HTTP/1.1 on the socket's hang-up), so a held response costs its own task
//!   and nothing else. `send` copies into a bounded queue the caller sized:
//!   Go's writer blocks on the socket, and hyper/axum's `Sse` stream is a
//!   bounded channel the producer awaits — a feeder on another thread here
//!   has no `Io` to wait with safely, so a full queue is an answer
//!   (`Options.on_full`), never a block.
//!
//! Server shutdown (`Server.shutdownGraceful` / `close`) wakes every `Hold`
//! and `run` returns `.shutdown`, so the handler can send a last event
//! before it returns — what Go leaves to `RegisterOnShutdown`. Limits are
//! opt-in, as in the references (Go, hyper, Starlette cap neither the number
//! of streaming handlers nor their idle time):
//! `Server.Options.max_held_responses`, `Hold.Options.idle_timeout_ms`,
//! `Hold.Options.heartbeat_ms` (axum's and sse-starlette's 15 s ping, here
//! off unless asked for).
//!
//! Linux only (eventfd, `POLLRDHUP`), as the module. Both waits block an OS
//! thread: under a fiber `Io` the HTTP/2 `Hold` is refused
//! (`Dispatcher.io`), and an HTTP/1.1 server should run on threads.

const std = @import("std");
const linux = std.os.linux;
const Server = @import("Server.zig");

/// `POLLRDHUP` (Linux, the value on every architecture this module targets).
const pollrdhup: i16 = 0x2000;

/// A callback run once when the peer is gone — Go's `context.AfterFunc`. It
/// runs on another thread (the watch task, or the HTTP/2 connection task with
/// the session locked): keep it short and never call back into the response.
pub const GoneHook = struct {
    ctx: ?*anyopaque = null,
    f: *const fn (ctx: ?*anyopaque) void,
};

/// The per-request record the HTTP/2 connection task fires. Internal to
/// `PeerWatch` / `Hold`, public only for `h2_server`.
pub const Watcher = struct {
    gone: std.atomic.Value(bool) = .init(false),
    hook: ?GoneHook = null,
    /// An eventfd to wake (a `Hold`'s owner), or -1.
    efd: linux.fd_t = -1,

    pub fn fire(w: *Watcher) void {
        if (w.gone.swap(true, .acq_rel)) return;
        if (w.hook) |h| h.f(h.ctx);
        if (w.efd >= 0) wake(w.efd);
    }
};

/// How an HTTP/2 stream served by the dispatcher reports its peer leaving
/// (`Request.h2_live`). Set by `h2_server` only; null on every other path.
pub const StreamLiveness = struct {
    ctx: *anyopaque,
    /// The stream; 62 bits hold an HTTP/3 (QUIC) id too.
    id: u62,
    server: ?*Server,
    /// False when the handler runs on a fiber (`Dispatcher.io`): a `Hold`
    /// would block the thread its connection task needs.
    can_block: bool,
    /// Registers `w` for the stream; false when the stream is already gone.
    attachFn: *const fn (ctx: *anyopaque, id: u62, w: *Watcher) bool,
    /// Unregisters; after it returns the connection task no longer fires.
    detachFn: *const fn (ctx: *anyopaque, id: u62) void,
};

pub const StartError = error{
    /// Nothing tells this request that its peer left: served socket-free
    /// (`serveStream` without a socket), HTTP/2 without `h2_dispatcher`, or
    /// an `Io` that cannot run the watch task.
    Unsupported,
    /// HTTP/1.1: the request body has not been read to its end. Bytes still
    /// owed by the peer are not a sign of life or death; read (or discard)
    /// the body first — Go starts its background read at the same point.
    BodyUnread,
    /// eventfd failed (descriptor limit).
    SystemResources,
};

/// Whether an HTTP/1.1 request body has been read to its end, without
/// reading (a read here could block on a peer that is still sending).
fn bodyDone(req: *const Server.Request) bool {
    return switch (req.body.*) {
        .none => true,
        .limited => |*lr| lr.remaining == 0,
        .chunked => |*cr| cr.state == .done,
        .capped => |*cc| cc.inner.state == .done,
        .external => true,
    };
}

/// Where a request's peer can be watched.
const Source = union(enum) {
    /// HTTP/1.1 over a socket: the connection's control.
    socket: *Server.ConnControl,
    h2: *const StreamLiveness,
};

fn sourceOf(req: *const Server.Request) StartError!Source {
    if (req.h2_live) |l| return .{ .h2 = l };
    if (req.stream_id != null) return error.Unsupported; // h2 without a dispatcher
    const c = req.control orelse return error.Unsupported;
    if (c.tr == null) return error.Unsupported;
    if (!bodyDone(req)) return error.BodyUnread;
    return .{ .socket = c };
}

fn newEventFd() StartError!linux.fd_t {
    const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
    if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
    return @intCast(rc);
}

fn wake(efd: linux.fd_t) void {
    const one: u64 = 1;
    // EAGAIN only when the counter is saturated: the owner is woken anyway.
    _ = linux.write(efd, std.mem.asBytes(&one), 8);
}

fn drainEventFd(efd: linux.fd_t) void {
    var v: u64 = 0;
    _ = linux.read(efd, std.mem.asBytes(&v), 8);
}

fn closeFd(fd: linux.fd_t) void {
    _ = linux.close(fd);
}

/// Revents that mean the peer is gone (closed, half-closed, reset).
fn hungUp(revents: i16) bool {
    return revents & (pollrdhup | linux.POLL.HUP | linux.POLL.ERR | linux.POLL.NVAL) != 0;
}

fn monoMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

/// Observe whether the peer of a running handler is still there — Go's
/// `Request.Context().Done()` plus `context.AfterFunc`. The handler owns the
/// storage, which must not move between `start` and `stop`:
///
/// ```zig
/// var watch: http.Server.PeerWatch = .{};
/// watch.start(req, .{ .ctx = job, .f = cancelJob }) catch {}; // runs without
/// defer watch.stop();
/// // … long work; `watch.gone()` may be polled, the hook fires on its own.
/// ```
///
/// `stop` must run before the handler returns. After it returns the hook
/// does not fire any more (one already running has finished). A peer that is
/// gone before `start` runs fires the hook from inside `start`, on the
/// handler's own thread.
pub const PeerWatch = struct {
    w: Watcher = .{},
    source: ?Source = null,
    /// HTTP/1.1: the stop eventfd and the watch task.
    stop_fd: linux.fd_t = -1,
    task: ?std.Io.Future(void) = null,

    pub fn start(pw: *PeerWatch, req: *const Server.Request, on_gone: ?GoneHook) StartError!void {
        pw.* = .{ .w = .{ .hook = on_gone } };
        const src = try sourceOf(req);
        switch (src) {
            .h2 => |l| if (!l.attachFn(l.ctx, l.id, &pw.w)) pw.w.fire(),
            .socket => |c| {
                // A peer that left before the watch began is gone *now*: the
                // task below would only learn it a moment later, and a caller
                // that checks `gone()` right after `start` (or whose hook
                // must find its work already running) would miss it.
                var now = [1]linux.pollfd{.{ .fd = c.stream.socket.handle, .events = pollrdhup, .revents = 0 }};
                if (linux.errno(linux.poll(&now, 1, 0)) == .SUCCESS and hungUp(now[0].revents)) {
                    pw.w.fire();
                    return; // nothing to stop: `source` stays null
                }
                pw.stop_fd = try newEventFd();
                pw.task = c.server.io.concurrent(watchTask, .{ pw, c.stream.socket.handle }) catch {
                    closeFd(pw.stop_fd);
                    pw.stop_fd = -1;
                    return error.Unsupported;
                };
            },
        }
        pw.source = src;
    }

    /// The peer closed the connection, reset the stream, or the connection
    /// ended. Thread-safe.
    pub fn gone(pw: *const PeerWatch) bool {
        return pw.w.gone.load(.acquire);
    }

    /// Stop watching (idempotent; a no-op when `start` failed).
    pub fn stop(pw: *PeerWatch) void {
        const src = pw.source orelse return;
        pw.source = null;
        switch (src) {
            .h2 => |l| l.detachFn(l.ctx, l.id),
            .socket => |c| {
                wake(pw.stop_fd);
                if (pw.task) |*t| t.await(c.server.io);
                pw.task = null;
                closeFd(pw.stop_fd);
                pw.stop_fd = -1;
            },
        }
    }

    fn watchTask(pw: *PeerWatch, sock: linux.fd_t) void {
        var fds = [2]linux.pollfd{
            .{ .fd = sock, .events = pollrdhup, .revents = 0 },
            .{ .fd = pw.stop_fd, .events = linux.POLL.IN, .revents = 0 },
        };
        while (true) {
            const rc = linux.poll(&fds, fds.len, -1);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => return, // cannot watch: the peer is not reported gone
            }
            if (fds[1].revents != 0) return;
            if (hungUp(fds[0].revents)) {
                pw.w.fire();
                return;
            }
        }
    }
};

/// A held-open response: the handler commits the head, then writes what
/// other threads `send` until the stream ends. The owner (the handler's
/// task) calls `begin`, `run` and `end`; any thread may call `send`,
/// `finish` and `gone`. The storage must not move between `begin` and
/// `end`:
///
/// ```zig
/// var es = try http.sse.EventStream.start(rw); // headers only
/// var queue: [16 * 1024]u8 = undefined;
/// var hold: http.Server.Hold = .{};
/// try hold.begin(req, rw, &queue, .{ .heartbeat_ms = 15_000, .heartbeat = ": ping\n\n" });
/// defer hold.end();
/// registry.add(&hold); // feeders: hold.send(event_bytes) / hold.finish()
/// defer registry.remove(&hold);
/// switch (hold.run()) { .shutdown => es.data(goodbye) catch {}, else => {} }
/// ```
///
/// Feeders must be unregistered (`end` makes later `send`s fail
/// `error.Closed`, but the storage itself goes away with the handler): take
/// the feeder's pointer out of whatever shares it before the handler
/// returns.
pub const Hold = struct {
    rw: *Server.ResponseWriter = undefined,
    opts: Options = .{},
    w: Watcher = .{},
    source: ?Source = null,
    /// HTTP/1.1 over a socket: polled for the peer's hang-up.
    sock: linux.fd_t = -1,
    efd: linux.fd_t = -1,
    server: ?*Server = null,
    node: std.DoublyLinkedList.Node = .{},
    registered: bool = false,
    shutdown: std.atomic.Value(bool) = .init(false),

    /// Queue state, under `lock`: a ring over the caller's buffer.
    lock: std.atomic.Mutex = .unlocked,
    buf: []u8 = &.{},
    head: usize = 0,
    len: usize = 0,
    finished: bool = false,
    overflow: bool = false,
    closed: bool = false,
    /// Monotonic ms of the last `send` (the idle clock).
    last_send_ms: std.atomic.Value(u64) = .init(0),

    pub const Options = struct {
        /// What a `send` that does not fit the queue does. Either way that
        /// `send` fails `error.Full` and queues nothing.
        on_full: OnFull = .end_stream,
        /// End the stream (`End.idle`) after this long without a `send`;
        /// null = never (Go, hyper, Starlette have no such bound).
        idle_timeout_ms: ?u32 = null,
        /// Write `heartbeat` after this long without output (a `send` or an
        /// earlier heartbeat); null = never. For SSE an `: ping\n\n` comment
        /// (axum `KeepAlive`, sse-starlette ping: 15 s when enabled). It also
        /// finds a dead peer the hang-up does not show (a vanished host): the
        /// write stall timeout then fails it.
        heartbeat_ms: ?u32 = null,
        heartbeat: []const u8 = "",
    };

    pub const OnFull = enum {
        /// The slow consumer is disconnected: `run` returns `.overflow`, and
        /// nothing later is queued. The default: a gap in a push stream is
        /// invisible to the client, an end makes it re-subscribe.
        end_stream,
        /// The stream stays open; the feeder decides (drop, retry later).
        reject,
    };

    /// Why `run` returned.
    pub const End = enum {
        /// `finish` was called and everything queued before it was written.
        finished,
        /// The peer closed the connection or reset the stream.
        peer_gone,
        /// The server began shutting down (queued data was written first).
        shutdown,
        /// `idle_timeout_ms` passed without a `send`.
        idle,
        /// A `send` did not fit under `.end_stream`.
        overflow,
        /// Writing to the peer failed (it stopped reading: the write stall
        /// timeout, or a reset).
        write_failed,
    };

    pub const BeginError = error{
        /// HTTP/2 without `Options.h2_dispatcher`, or with a fiber
        /// dispatcher (`Dispatcher.io`): holding the handler would stop the
        /// connection's only reader, or block the thread its fibers share.
        Unsupported,
        /// HTTP/1.1: read the request body to its end first (see `PeerWatch`).
        BodyUnread,
        /// `Server.Options.max_held_responses` responses are held already;
        /// answer 503.
        TooManyHeld,
        /// `queue` is empty.
        NoQueue,
        SystemResources,
        /// Committing the head failed.
        WriteFailed,
    };

    /// Commit the response head (status and headers must be set: the head
    /// is on the wire when this returns, `ResponseWriter.commitHead`) and
    /// start holding. Socket-free (`serveStream` without a
    /// socket, a test, `router`'s in-memory runs) the response is held with
    /// no peer detection. Lifts `response_timeout_ms` for this response
    /// (Go needs `ResponseController.SetWriteDeadline` for that); the
    /// per-write stall (`write_timeout_ms`) still applies to every write.
    ///
    /// A response without a body (to HEAD, 204, 304) is over with its head:
    /// `send` answers `error.Closed` and `run` returns `.finished` at once.
    pub fn begin(h: *Hold, req: *const Server.Request, rw: *Server.ResponseWriter, queue: []u8, opts: Options) BeginError!void {
        h.* = .{ .rw = rw, .opts = opts, .buf = queue };
        if (queue.len == 0) return error.NoQueue;
        const src: ?Source = sourceOf(req) catch |e| switch (e) {
            error.BodyUnread => return error.BodyUnread,
            error.SystemResources => return error.SystemResources,
            error.Unsupported => if (req.stream_id != null) return error.Unsupported else null,
        };
        if (src) |s| switch (s) {
            .h2 => |l| if (!l.can_block) return error.Unsupported,
            .socket => {},
        };
        h.efd = try newEventFd();
        errdefer {
            closeFd(h.efd);
            h.efd = -1;
        }
        h.w.efd = h.efd;
        h.server = if (src) |s| switch (s) {
            .socket => |c| c.server,
            .h2 => |l| l.server,
        } else null;
        if (h.server) |srv| try srv.registerHold(h);
        errdefer if (h.server) |srv| srv.unregisterHold(h);
        if (src) |s| switch (s) {
            .socket => |c| {
                h.sock = c.stream.socket.handle;
                req.setWriteDeadline(0) catch {};
            },
            .h2 => |l| if (!l.attachFn(l.ctx, l.id, &h.w)) h.w.fire(),
        };
        h.source = src;
        errdefer h.detach();
        // `commitHead`, not `flush`: a flush with nothing buffered leaves the
        // head unsent until the first `send` (an SSE client's `onopen` would
        // wait for the first event).
        rw.commitHead() catch return error.WriteFailed;
        // Nothing may follow the head (HEAD, 204, 304).
        if (rw.body == .discard) h.finish();
        h.last_send_ms.store(monoMs(), .monotonic);
    }

    fn detach(h: *Hold) void {
        const src = h.source orelse return;
        h.source = null;
        switch (src) {
            .h2 => |l| l.detachFn(l.ctx, l.id),
            .socket => {},
        }
    }

    /// Queue `bytes` (one message, copied whole or not at all) and wake the
    /// owner. Thread-safe. `error.Closed` once the stream ended or `finish`
    /// was called; `error.Full` when it does not fit what is still unsent
    /// (see `Options.on_full`).
    pub fn send(h: *Hold, bytes: []const u8) error{ Closed, Full }!void {
        if (bytes.len == 0) return;
        // Everything that touches `h` happens under the lock, the wake-up
        // included: `end` takes the lock before it closes the eventfd, and the
        // owner only sees the queue (or `finished`) under it, so once this
        // returns nothing here reads the Hold, whose storage may go away with
        // the owner's frame at any moment after `run` returned.
        lockSpin(&h.lock);
        defer h.lock.unlock();
        if (h.closed or h.finished or h.overflow) return error.Closed;
        if (bytes.len > h.buf.len - h.len) {
            if (h.opts.on_full == .end_stream) {
                h.overflow = true;
                wake(h.efd);
            }
            return error.Full;
        }
        const cap = h.buf.len;
        const tail = (h.head + h.len) % cap;
        const first = @min(bytes.len, cap - tail);
        @memcpy(h.buf[tail..][0..first], bytes[0..first]);
        @memcpy(h.buf[0 .. bytes.len - first], bytes[first..]);
        h.len += bytes.len;
        h.last_send_ms.store(monoMs(), .monotonic);
        wake(h.efd);
    }

    /// Ask the owner to end the stream once everything queued is written
    /// (`End.finished`). Thread-safe, idempotent.
    pub fn finish(h: *Hold) void {
        lockSpin(&h.lock);
        defer h.lock.unlock();
        const was = h.finished or h.closed;
        h.finished = true;
        if (!was) wake(h.efd); // under the lock, as in `send`
    }

    /// The peer is gone (see `PeerWatch.gone`). Thread-safe.
    pub fn gone(h: *const Hold) bool {
        return h.w.gone.load(.acquire);
    }

    /// Called by the server under its registry lock (`shutdownGraceful`,
    /// `close`).
    pub fn wakeForShutdown(h: *Hold) void {
        h.shutdown.store(true, .release);
        wake(h.efd);
    }

    /// Write what is queued, then wait; until the stream ends. Owner only.
    /// The response stays open when it returns: the handler may write a
    /// last event (unless `.peer_gone` / `.write_failed`) before returning,
    /// which ends it as any response ends.
    pub fn run(h: *Hold) End {
        var last_out_ms = monoMs();
        while (true) {
            if (h.gone()) return .peer_gone;
            switch (h.writeQueued()) {
                .failed => return .write_failed,
                .wrote => last_out_ms = monoMs(),
                .none => {},
            }
            lockSpin(&h.lock);
            const finished = h.finished and h.len == 0;
            const overflow = h.overflow;
            const pending = h.len != 0;
            h.lock.unlock();
            if (overflow) return .overflow;
            if (finished) return .finished;
            if (pending) continue;
            if (h.shutdown.load(.acquire)) return .shutdown;

            const now = monoMs();
            var timeout: i64 = -1;
            if (h.opts.idle_timeout_ms) |ms| {
                const due = h.last_send_ms.load(.monotonic) + ms;
                if (now >= due) return .idle;
                timeout = @intCast(due - now);
            }
            if (h.opts.heartbeat_ms) |ms| {
                const due = last_out_ms + ms;
                if (now >= due) {
                    h.rw.writeAll(h.opts.heartbeat) catch return .write_failed;
                    h.rw.flush() catch return .write_failed;
                    last_out_ms = monoMs();
                    continue;
                }
                const left: i64 = @intCast(due - now);
                timeout = if (timeout < 0) left else @min(timeout, left);
            }
            h.wait(@intCast(@min(timeout, std.math.maxInt(i32))));
        }
    }

    const Drained = enum { none, wrote, failed };

    /// Copy the queue to the response and flush. The segment being written
    /// stays in the ring until it is on its way: feeders only write the free
    /// part, so no copy under the lock is needed.
    fn writeQueued(h: *Hold) Drained {
        var wrote = false;
        while (true) {
            lockSpin(&h.lock);
            const n = @min(h.len, h.buf.len - h.head);
            const seg = h.buf[h.head..][0..n];
            h.lock.unlock();
            if (n == 0) break;
            h.rw.writeAll(seg) catch return .failed;
            lockSpin(&h.lock);
            h.head = (h.head + n) % h.buf.len;
            h.len -= n;
            h.lock.unlock();
            wrote = true;
        }
        if (!wrote) return .none;
        h.rw.flush() catch return .failed;
        return .wrote;
    }

    fn wait(h: *Hold, timeout_ms: i32) void {
        var fds = [2]linux.pollfd{
            .{ .fd = h.efd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = h.sock, .events = pollrdhup, .revents = 0 },
        };
        const n: usize = if (h.sock >= 0) 2 else 1;
        const rc = linux.poll(&fds, n, timeout_ms);
        if (linux.errno(rc) != .SUCCESS) return; // EINTR: the loop looks again
        if (fds[0].revents != 0) drainEventFd(h.efd);
        if (n == 2 and hungUp(fds[1].revents)) h.w.fire();
    }

    /// Stop holding (idempotent): later `send`s fail `error.Closed`, the
    /// server forgets the response. Owner only; must run before the handler
    /// returns. Ending the response itself is the serving loop's, as for
    /// any handler.
    pub fn end(h: *Hold) void {
        if (h.efd < 0) return;
        lockSpin(&h.lock);
        h.closed = true;
        h.lock.unlock();
        h.detach();
        if (h.server) |srv| srv.unregisterHold(h);
        h.server = null;
        closeFd(h.efd);
        h.efd = -1;
        h.w.efd = -1;
    }
};

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;
const testkit = @import("testkit");
const sse = @import("sse.zig");

fn sleepMs(io: std.Io, ms: u32) void {
    const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake };
    d.sleep(io) catch {};
}

/// The lowest free descriptor seen by `/watchquick`, first and last request
/// (one server thread, one connection: no race).
const FdTrace = struct {
    var n: u32 = 0;
    var first: linux.fd_t = -1;
    var last: linux.fd_t = -1;
};

/// Shared between a test, its server's handler and the feeder.
const Probe = struct {
    io: std.Io,
    opts: Hold.Options = .{},
    hold: std.atomic.Value(?*Hold) = .init(null),
    /// `@intFromEnum(Hold.End)` once `run` returned; 0xff before.
    end: std.atomic.Value(u8) = .init(0xff),
    hook_ran: std.atomic.Value(bool) = .init(false),
    /// How long `/watch` waits for the peer to go.
    watch_ms: u32 = 3000,
    refused: std.atomic.Value(u32) = .init(0),

    fn onGone(ctx: ?*anyopaque) void {
        const p: *Probe = @ptrCast(@alignCast(ctx.?));
        p.hook_ran.store(true, .release);
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const p: *Probe = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/hold")) {
            var es = try sse.EventStream.start(rw);
            var q: [64]u8 = undefined;
            var h: Hold = .{};
            h.begin(req, rw, &q, p.opts) catch |e| switch (e) {
                error.TooManyHeld => {
                    _ = p.refused.fetchAdd(1, .monotonic);
                    rw.setStatus(503);
                    return;
                },
                else => return e,
            };
            defer h.end();
            p.hold.store(&h, .release);
            const e = h.run();
            p.hold.store(null, .release);
            p.end.store(@backingInt(e), .release);
            if (e == .shutdown) es.data("bye") catch {};
        } else if (std.mem.eql(u8, req.path, "/bighold")) {
            var es = try sse.EventStream.start(rw);
            _ = &es;
            var q: [64 * 1024]u8 = undefined;
            var h: Hold = .{};
            try h.begin(req, rw, &q, p.opts);
            defer h.end();
            p.hold.store(&h, .release);
            const e = h.run();
            p.hold.store(null, .release);
            p.end.store(@backingInt(e), .release);
        } else if (std.mem.eql(u8, req.path, "/latewatch")) {
            _ = try req.reader().discardRemaining();
            sleepMs(p.io, 300); // the client leaves meanwhile
            var pw: PeerWatch = .{};
            try pw.start(req, .{ .ctx = p, .f = onGone });
            defer pw.stop();
            try rw.writeAll(if (pw.gone() and p.hook_ran.load(.acquire)) "gone" else "alive");
        } else if (std.mem.eql(u8, req.path, "/watch")) {
            _ = try req.reader().discardRemaining();
            var pw: PeerWatch = .{};
            try pw.start(req, .{ .ctx = p, .f = onGone });
            defer pw.stop();
            var waited: u32 = 0;
            while (!pw.gone() and waited < p.watch_ms) : (waited += 5) sleepMs(p.io, 5);
            try rw.writeAll(if (pw.gone()) "gone" else "alive");
        } else if (std.mem.eql(u8, req.path, "/watchquick")) {
            const now_free = lowestFreeFd();
            if (FdTrace.n == 0) FdTrace.first = now_free;
            FdTrace.last = now_free;
            FdTrace.n += 1;
            var pw: PeerWatch = .{};
            pw.start(req, null) catch {};
            pw.stop();
            try rw.writeAll("q");
        } else if (std.mem.eql(u8, req.path, "/holdunread")) {
            var q: [16]u8 = undefined;
            var h: Hold = .{};
            h.begin(req, rw, &q, .{}) catch |e| {
                try rw.writeAll(@errorName(e));
                return;
            };
            h.end();
            try rw.writeAll("began");
        } else {
            try rw.writeAll("plain");
        }
    }

    fn waitHold(p: *Probe) !*Hold {
        var waited: u32 = 0;
        while (waited < 5000) : (waited += 2) {
            if (p.hold.load(.acquire)) |h| return h;
            sleepMs(p.io, 2);
        }
        return error.HoldNeverBegan;
    }

    fn waitEnd(p: *Probe) !Hold.End {
        var waited: u32 = 0;
        while (waited < 5000) : (waited += 2) {
            const v = p.end.load(.acquire);
            if (v != 0xff) return @fromBackingInt(@intCast(v));
            sleepMs(p.io, 2);
        }
        return error.HoldNeverEnded;
    }
};

fn serveWrap(s: *Server) void {
    s.serve() catch {};
}

const Fixture = struct {
    threaded: std.Io.Threaded,
    server: Server,
    thread: std.Thread,

    /// Null: loopback unavailable (the caller skips).
    fn start(f: *Fixture, probe: *Probe, extra: Server.Options) !bool {
        var o = extra;
        o.handler = Probe.handler;
        o.context = probe;
        f.server = Server.init(probe.io, testing.allocator, o);
        f.server.bind() catch |err| {
            f.server.deinit();
            testkit.loopbackSkip("loopback bind failed ({t})", .{err}) catch {};
            return false;
        };
        f.thread = try std.Thread.spawn(.{}, serveWrap, .{&f.server});
        return true;
    }

    fn stop(f: *Fixture) void {
        f.server.close();
        f.server.shutdown();
        f.thread.join();
        f.server.deinit();
    }
};

fn writeAll(io: std.Io, stream: std.Io.net.Stream, bytes: []const u8) !void {
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll(bytes);
    try sw.interface.flush();
}

fn readAll(io: std.Io, stream: std.Io.net.Stream, buf: []u8) []const u8 {
    var rbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var w: std.Io.Writer = .fixed(buf);
    _ = sr.interface.streamRemaining(&w) catch {};
    return w.buffered();
}

test "Hold: events sent from another thread reach the client, finish ends the response" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /hold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    const h = try probe.waitHold();
    try h.send("data: one\n\n");
    try h.send("data: two\n\n");
    h.finish();
    try testing.expectError(error.Closed, h.send("late"));
    var buf: [2048]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expectEqual(Hold.End.finished, try probe.waitEnd());
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.indexOf(u8, got, "text/event-stream") != null);
    const one = std.mem.indexOf(u8, got, "data: one").?;
    const two = std.mem.indexOf(u8, got, "data: two").?;
    try testing.expect(one < two);
    try testing.expect(std.mem.endsWith(u8, got, "0\r\n\r\n"));
}

test "Hold: a pipelined next request is not a gone peer; it is served after the held response" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /hold HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /next HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    const h = try probe.waitHold();
    sleepMs(io, 100); // the next request's bytes sit on the socket meanwhile
    try testing.expect(!h.gone());
    try h.send("data: x\n\n");
    h.finish();
    var buf: [2048]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expectEqual(Hold.End.finished, try probe.waitEnd());
    const ev = std.mem.indexOf(u8, got, "data: x").?;
    const next = std.mem.lastIndexOf(u8, got, "HTTP/1.1 200 OK").?;
    try testing.expect(ev < next);
    try testing.expect(std.mem.endsWith(u8, got, "plain"));
}

test "Hold: the peer closing ends run with peer_gone" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    try writeAll(io, stream, "GET /hold HTTP/1.1\r\nHost: t\r\n\r\n");
    _ = try probe.waitHold();
    stream.close(io);
    try testing.expectEqual(Hold.End.peer_gone, try probe.waitEnd());
}

test "Hold: shutdownGraceful ends run with shutdown and the handler's last event goes out" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /hold HTTP/1.1\r\nHost: t\r\n\r\n");
    _ = try probe.waitHold();
    try testing.expectEqual(@as(usize, 1), f.server.heldResponses());
    try f.server.shutdownGraceful(5000);
    try testing.expectEqual(Hold.End.shutdown, try probe.waitEnd());
    var buf: [2048]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expect(std.mem.indexOf(u8, got, "data: bye\n\n") != null);
    try testing.expect(std.mem.endsWith(u8, got, "0\r\n\r\n"));
    try testing.expectEqual(@as(usize, 0), f.server.heldResponses());
}

test "Hold: max_held_responses refuses the next one, idle_timeout_ms and the heartbeat" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io(), .opts = .{ .idle_timeout_ms = 300, .heartbeat_ms = 40, .heartbeat = ": ping\n\n" } };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler, .max_held_responses = 1 })) return;
    defer f.stop();
    const io = probe.io;

    const a = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer a.close(io);
    try writeAll(io, a, "GET /hold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    _ = try probe.waitHold();
    const b = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer b.close(io);
    try writeAll(io, b, "GET /hold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    var bbuf: [512]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, readAll(io, b, &bbuf), "HTTP/1.1 503 "));
    try testing.expectEqual(@as(u32, 1), probe.refused.load(.monotonic));

    var buf: [4096]u8 = undefined;
    const got = readAll(io, a, &buf);
    try testing.expectEqual(Hold.End.idle, try probe.waitEnd());
    try testing.expect(std.mem.indexOf(u8, got, ": ping\n\n") != null);
}

test "PeerWatch: a half-close is a gone peer and fires the hook; the response still goes out" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "POST /watch HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc");
    sleepMs(io, 50);
    try stream.shutdown(io, .send);
    var buf: [1024]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expect(std.mem.endsWith(u8, got, "gone"));
    try testing.expect(probe.hook_ran.load(.acquire));
}

test "PeerWatch: a pipelined next request is not a gone peer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io(), .watch_ms = 200 };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /watch HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /next HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    var buf: [1024]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expect(std.mem.indexOf(u8, got, "alive") != null);
    try testing.expect(std.mem.endsWith(u8, got, "plain"));
    try testing.expect(!probe.hook_ran.load(.acquire));
}

test "PeerWatch: an unread body is refused, socket-free is unsupported" {
    const T = struct {
        var unread: ?anyerror = null;
        var free: ?anyerror = null;
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            var pw: PeerWatch = .{};
            pw.start(req, null) catch |e| {
                if (std.mem.eql(u8, req.path, "/a")) unread = e else free = e;
            };
            pw.stop();
            _ = try req.reader().discardRemaining();
            try rw.writeAll("x");
        }
    };
    // Socket-free: no control, so even a bodiless request is unsupported.
    var out_buf: [1024]u8 = undefined;
    var in: std.Io.Reader = .fixed("GET /b HTTP/1.1\r\nHost: t\r\n\r\n");
    var out: std.Io.Writer = .fixed(&out_buf);
    var head: [1024]u8 = undefined;
    var body: [256]u8 = undefined;
    var req_body: [256]u8 = undefined;
    var chunk: [64]u8 = undefined;
    Server.serveStream(.{ .handler = T.handler }, &in, &out, .{ .head = &head, .response_body = &body, .request_body = &req_body, .chunk = &chunk });
    try testing.expectEqual(@as(?anyerror, error.Unsupported), T.free);
    // `bodyDone` on an unread Content-Length body.
    var r: std.Io.Reader = .fixed("abc");
    var rb: Server.RequestBody = .{ .limited = .init(&r, 3, &req_body) };
    var req: Server.Request = .{ .method = .post, .target = "/a", .path = "/a", .query = "", .head = undefined, .body = &rb, .context = null };
    try testing.expect(!bodyDone(&req));
    _ = try rb.reader().discardRemaining();
    try testing.expect(bodyDone(&req));
}

test "Hold socket-free: send/finish from a thread, on_full reject keeps the stream, end_stream ends it" {
    const T = struct {
        var hold: std.atomic.Value(?*Hold) = .init(null);
        var end: std.atomic.Value(u8) = .init(0xff);
        var opts: Hold.Options = .{};
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            var q: [8]u8 = undefined;
            var h: Hold = .{};
            try h.begin(req, rw, &q, opts);
            defer h.end();
            hold.store(&h, .release);
            const e = h.run();
            hold.store(null, .release);
            end.store(@backingInt(e), .release);
        }
        fn feed(reject: bool) void {
            const h = while (true) {
                if (hold.load(.acquire)) |p| break p;
                std.atomic.spinLoopHint();
            };
            h.send("abcd") catch unreachable;
            h.send("efgh") catch unreachable; // fills the 8-byte queue unless drained
            if (reject) {
                // Whatever is still queued, a 9-byte message never fits.
                if (h.send("123456789")) |_| unreachable else |e| std.debug.assert(e == error.Full);
                h.finish();
            } else {
                if (h.send("123456789")) |_| unreachable else |e| std.debug.assert(e == error.Full);
            }
        }
    };
    for ([_]bool{ true, false }) |reject| {
        T.opts = .{ .on_full = if (reject) .reject else .end_stream };
        T.end.store(0xff, .release);
        const th = try std.Thread.spawn(.{}, T.feed, .{reject});
        var out_buf: [2048]u8 = undefined;
        var in: std.Io.Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        var out: std.Io.Writer = .fixed(&out_buf);
        var head: [1024]u8 = undefined;
        var body: [256]u8 = undefined;
        var req_body: [256]u8 = undefined;
        var chunk: [64]u8 = undefined;
        Server.serveStream(.{ .handler = T.handler }, &in, &out, .{ .head = &head, .response_body = &body, .request_body = &req_body, .chunk = &chunk });
        th.join();
        const want: Hold.End = if (reject) .finished else .overflow;
        try testing.expectEqual(@backingInt(want), T.end.load(.acquire));
        if (reject) try testing.expect(std.mem.indexOf(u8, out.buffered(), "abcd") != null);
    }
}

test "Hold: the server's read, request and idle timeouts do not cut a held response" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{
        .handler = Probe.handler,
        .read_timeout_ms = 100,
        .request_timeout_ms = 100,
        .idle_timeout_ms = 100,
        .read_header_timeout_ms = 100,
    })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /hold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    const h = try probe.waitHold();
    sleepMs(io, 500); // several multiples of every timeout
    try testing.expect(!h.gone());
    try h.send("data: late\n\n");
    h.finish();
    var buf: [2048]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expectEqual(Hold.End.finished, try probe.waitEnd());
    try testing.expect(std.mem.indexOf(u8, got, "data: late") != null);
}

test "Hold: a peer that stops reading ends run with write_failed (write stall), not a hang" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io(), .opts = .{ .on_full = .reject } };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler, .write_timeout_ms = 300 })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /bighold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    const h = try probe.waitHold();
    // The client never reads: fill the socket buffers until the server's write stalls.
    var chunk: [8192]u8 = undefined;
    @memset(&chunk, 'x');
    var waited: u32 = 0;
    while (probe.end.load(.acquire) == 0xff and waited < 8000) : (waited += 1) {
        h.send(&chunk) catch sleepMs(io, 1);
    }
    try testing.expectEqual(Hold.End.write_failed, try probe.waitEnd());
}

test "PeerWatch: a peer that left before start is gone when start returns, hook already run" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "POST /latewatch HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc");
    sleepMs(io, 50);
    try stream.shutdown(io, .send);
    var buf: [1024]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expect(std.mem.endsWith(u8, got, "gone"));
}

test "Hold: feeders racing end never touch the owner's eventfd or storage after it was closed" {
    // The owner's `run` returns `.finished` the moment a feeder's `finish`
    // has set the flag; `end` then closes the eventfd and the handler's
    // frame goes away. A feeder still inside `send`/`finish` (after its
    // unlock) would write to the closed descriptor number, which the next
    // `eventfd` in the process reuses at once: a stray write shows up as a
    // count on the probe descriptor created right after the handler returned.
    const T = struct {
        var hold: std.atomic.Value(?*Hold) = .init(null);
        var go: std.atomic.Value(bool) = .init(false);
        fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
            var q: [64]u8 = undefined;
            var h: Hold = .{};
            try h.begin(req, rw, &q, .{ .on_full = .reject });
            defer h.end();
            hold.store(&h, .release);
            _ = h.run();
            hold.store(null, .release);
        }
        fn feed() void {
            const h = while (true) {
                if (hold.load(.acquire)) |p| break p;
                std.atomic.spinLoopHint();
            };
            var n: u32 = 0;
            while (n < 4) : (n += 1) h.send("x") catch break;
            h.finish();
            // Keep calling: after `end` these must fail `Closed` without any
            // effect (the frame behind `h` is gone only in a misuse; the
            // contract is that `send` after `finish` is `Closed`).
        }
    };
    var stray: u32 = 0;
    var iter: u32 = 0;
    while (iter < 4000) : (iter += 1) {
        T.hold.store(null, .release);
        const th = try std.Thread.spawn(.{}, T.feed, .{});
        var out_buf: [1024]u8 = undefined;
        var in: std.Io.Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        var out: std.Io.Writer = .fixed(&out_buf);
        var head: [1024]u8 = undefined;
        var body: [256]u8 = undefined;
        var req_body: [256]u8 = undefined;
        var chunk: [64]u8 = undefined;
        Server.serveStream(.{ .handler = T.handler }, &in, &out, .{ .head = &head, .response_body = &body, .request_body = &req_body, .chunk = &chunk });
        const probe = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        th.join();
        if (linux.errno(probe) != .SUCCESS) return error.SkipZigTest;
        const pfd: linux.fd_t = @intCast(probe);
        var v: u64 = 0;
        if (linux.errno(linux.read(pfd, std.mem.asBytes(&v), 8)) == .SUCCESS) stray += 1;
        closeFd(pfd);
    }
    try testing.expectEqual(@as(u32, 0), stray);
}

// ── mutation 2026-11-28 (delta audit) ───────────────────────────────────────
//
// Socket-free rigs: a hand-built `Request` (no connection control, so the
// Hold has no peer detection), a `StreamLiveness` whose attach/detach the
// test counts (the HTTP/2 seam), and a response sink that can fail or run a
// hook at its flush.

const FakeLive = struct {
    attach_ok: bool = true,
    attached: u32 = 0,
    detached: u32 = 0,
    watcher: ?*Watcher = null,

    fn attach(ctx: *anyopaque, id: u62, w: *Watcher) bool {
        _ = id;
        const f: *FakeLive = @ptrCast(@alignCast(ctx));
        f.attached += 1;
        f.watcher = w;
        return f.attach_ok;
    }

    fn detach(ctx: *anyopaque, id: u62) void {
        _ = id;
        const f: *FakeLive = @ptrCast(@alignCast(ctx));
        f.detached += 1;
    }

    fn live(f: *FakeLive, server: ?*Server, can_block: bool) StreamLiveness {
        return .{ .ctx = f, .id = 1, .server = server, .can_block = can_block, .attachFn = attach, .detachFn = detach };
    }
};

/// The sink under a `ResponseWriter`: collects what reaches it, can fail its
/// drain or its flush, and runs a hook at every flush.
const Sink = struct {
    writer: std.Io.Writer,
    buf: [64]u8 = undefined,
    sunk: std.ArrayList(u8) = .empty,
    fail_drain: bool = false,
    fail_flush: bool = false,
    flushes: u32 = 0,
    hook: ?*const fn (ctx: ?*anyopaque) void = null,
    hook_ctx: ?*anyopaque = null,

    fn setup(f: *Sink) void {
        f.writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &f.buf };
    }

    fn deinit(f: *Sink) void {
        f.sunk.deinit(testing.allocator);
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const f: *Sink = @alignCast(@fieldParentPtr("writer", w));
        if (f.fail_drain) return error.WriteFailed;
        f.sunk.appendSlice(testing.allocator, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            f.sunk.appendSlice(testing.allocator, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| f.sunk.appendSlice(testing.allocator, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const f: *Sink = @alignCast(@fieldParentPtr("writer", w));
        f.flushes += 1;
        if (f.hook) |h| h(f.hook_ctx);
        if (f.fail_flush) return error.WriteFailed;
        try std.Io.Writer.defaultFlush(w);
    }
};

/// The lowest free descriptor number: a leaked eventfd shows as a higher one.
fn lowestFreeFd() linux.fd_t {
    const fd = newEventFd() catch return -1;
    closeFd(fd);
    return fd;
}

fn eventCount(fd: linux.fd_t) ?u64 {
    var v: u64 = 0;
    if (linux.errno(linux.read(fd, std.mem.asBytes(&v), 8)) != .SUCCESS) return null;
    return v;
}

fn fdOpen(fd: linux.fd_t) bool {
    return linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .SUCCESS;
}

const Rig = struct {
    rb: Server.RequestBody = .{ .none = .fixed("") },
    req: Server.Request = undefined,
    sink: Sink = undefined,
    body_buf: [64]u8 = undefined,
    chunk_buf: [32]u8 = undefined,
    rw: Server.ResponseWriter = undefined,

    /// In place (the writer must not move once handed out).
    fn setup(r: *Rig) void {
        r.rb = .{ .none = .fixed("") };
        r.req = .{ .method = .get, .target = "/", .path = "/", .query = "", .head = undefined, .body = &r.rb, .context = null };
        r.sink = .{ .writer = undefined };
        r.sink.setup();
        r.rw = .init(&r.sink.writer, &r.body_buf, &r.chunk_buf, .{});
    }

    fn deinit(r: *Rig) void {
        r.sink.deinit();
    }
};

fn countHook(ctx: ?*anyopaque) void {
    const p: *u32 = @ptrCast(@alignCast(ctx.?));
    p.* += 1;
}

test "mutation 2026-11-28: hungUp reads exactly the peer-gone revents (RDHUP, HUP, ERR), nothing else" {
    try testing.expect(hungUp(pollrdhup));
    try testing.expect(hungUp(linux.POLL.HUP));
    try testing.expect(hungUp(linux.POLL.ERR));
    try testing.expect(!hungUp(linux.POLL.IN));
    try testing.expect(!hungUp(0));
}

test "mutation 2026-11-28: eventfd helpers: flags, wake adds one, drain empties, close closes, monoMs is milliseconds" {
    const fd = try newEventFd();
    defer if (fdOpen(fd)) closeFd(fd);
    // The descriptor is close-on-exec and non-blocking.
    const fdflags = linux.fcntl(fd, linux.F.GETFD, 0);
    try testing.expect(fdflags & 1 != 0); // FD_CLOEXEC
    const flflags = linux.fcntl(fd, linux.F.GETFL, 0);
    try testing.expect(flflags & linux.EFD.NONBLOCK != 0);
    // Empty and non-blocking: a read says "again", it does not block.
    try testing.expectEqual(@as(?u64, null), eventCount(fd));
    wake(fd);
    wake(fd);
    try testing.expectEqual(@as(?u64, 2), eventCount(fd));
    wake(fd);
    drainEventFd(fd);
    try testing.expectEqual(@as(?u64, null), eventCount(fd));
    closeFd(fd);
    try testing.expect(!fdOpen(fd));
    // monoMs: milliseconds of the monotonic clock.
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    const want: i64 = @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
    const got: i64 = @intCast(monoMs());
    try testing.expect(@abs(got - want) < 100);
}

test "mutation 2026-11-28: Watcher.fire runs the hook once and wakes its eventfd once" {
    var ran: u32 = 0;
    const efd = try newEventFd();
    defer closeFd(efd);
    var w: Watcher = .{ .hook = .{ .ctx = &ran, .f = countHook }, .efd = efd };
    try testing.expect(!w.gone.load(.acquire));
    w.fire();
    w.fire();
    try testing.expect(w.gone.load(.acquire));
    try testing.expectEqual(@as(u32, 1), ran);
    try testing.expectEqual(@as(?u64, 1), eventCount(efd));
    // No eventfd (-1): the hook still runs, nothing is written anywhere.
    var w2: Watcher = .{ .hook = .{ .ctx = &ran, .f = countHook } };
    w2.fire();
    try testing.expectEqual(@as(u32, 2), ran);
}

test "mutation 2026-11-28: PeerWatch over a stream liveness: attach decides gone, stop detaches once" {
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    var fl: FakeLive = .{};
    var live = fl.live(null, true);
    rig.req.h2_live = &live;
    var ran: u32 = 0;

    var pw: PeerWatch = .{};
    try pw.start(&rig.req, .{ .ctx = &ran, .f = countHook });
    try testing.expectEqual(@as(u32, 1), fl.attached);
    try testing.expect(!pw.gone());
    try testing.expectEqual(@as(u32, 0), ran);
    // The connection task reports the reset through the watcher it was given.
    fl.watcher.?.fire();
    try testing.expect(pw.gone());
    try testing.expectEqual(@as(u32, 1), ran);
    pw.stop();
    pw.stop(); // idempotent
    try testing.expectEqual(@as(u32, 1), fl.detached);

    // A stream that is already gone when the watch starts: gone at once.
    fl.attach_ok = false;
    try pw.start(&rig.req, .{ .ctx = &ran, .f = countHook });
    try testing.expect(pw.gone());
    try testing.expectEqual(@as(u32, 2), ran);
    pw.stop();
    try testing.expectEqual(@as(u32, 2), fl.detached);
}

test "mutation 2026-11-28: Hold.begin refusals: NoQueue, Unsupported on a stream that cannot block, h2 without liveness" {
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    var h: Hold = .{};
    var q: [8]u8 = undefined;
    // An empty queue.
    try testing.expectError(error.NoQueue, h.begin(&rig.req, &rig.rw, q[0..0], .{}));
    // An h2 stream whose task must not block (fiber dispatcher).
    var fl: FakeLive = .{};
    var live = fl.live(null, false);
    rig.req.h2_live = &live;
    try testing.expectError(error.Unsupported, h.begin(&rig.req, &rig.rw, &q, .{}));
    try testing.expectEqual(@as(u32, 0), fl.attached);
    // An h2 stream without a dispatcher (stream id, no liveness).
    rig.req.h2_live = null;
    rig.req.stream_id = 3;
    try testing.expectError(error.Unsupported, h.begin(&rig.req, &rig.rw, &q, .{}));
    // Socket-free HTTP/1.1: held, no peer detection.
    rig.req.stream_id = null;
    try h.begin(&rig.req, &rig.rw, &q, .{});
    h.end();
}

test "mutation 2026-11-28: Hold.begin that fails to commit the head leaves nothing behind (fd, registry, watcher)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var srv = Server.init(threaded.io(), testing.allocator, .{ .handler = Probe.handler, .max_held_responses = 2 });
    defer srv.deinit();
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    rig.sink.fail_flush = true;
    var fl: FakeLive = .{};
    var live = fl.live(&srv, true);
    rig.req.h2_live = &live;
    const before = lowestFreeFd();
    var h: Hold = .{};
    var q: [8]u8 = undefined;
    try testing.expectError(error.WriteFailed, h.begin(&rig.req, &rig.rw, &q, .{}));
    try testing.expectEqual(@as(linux.fd_t, -1), h.efd);
    try testing.expectEqual(before, lowestFreeFd());
    try testing.expectEqual(@as(usize, 0), srv.heldResponses());
    try testing.expectEqual(@as(u32, 1), fl.attached);
    try testing.expectEqual(@as(u32, 1), fl.detached);
}

test "mutation 2026-11-28: Hold over a stream liveness: registry count, cap, detach on end, a dead stream is gone, a reset wakes the owner" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var srv = Server.init(threaded.io(), testing.allocator, .{ .handler = Probe.handler, .max_held_responses = 2 });
    defer srv.deinit();
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    var fl: FakeLive = .{};
    var live = fl.live(&srv, true);
    rig.req.h2_live = &live;
    var q: [8]u8 = undefined;
    const before = lowestFreeFd();

    var h1: Hold = .{};
    try h1.begin(&rig.req, &rig.rw, &q, .{});
    try testing.expectEqual(@as(usize, 1), srv.heldResponses());
    try testing.expect(!h1.gone());
    try testing.expectEqual(@as(u32, 1), fl.attached);
    var rig2: Rig = undefined;
    rig2.setup();
    defer rig2.deinit();
    rig2.req.h2_live = &live;
    var q2: [8]u8 = undefined;
    var h2: Hold = .{};
    try h2.begin(&rig2.req, &rig2.rw, &q2, .{});
    try testing.expectEqual(@as(usize, 2), srv.heldResponses());
    // The cap: a third one is refused, and the refusal leaves no trace.
    var rig3: Rig = undefined;
    rig3.setup();
    defer rig3.deinit();
    rig3.req.h2_live = &live;
    var q3: [8]u8 = undefined;
    var h3: Hold = .{};
    try testing.expectError(error.TooManyHeld, h3.begin(&rig3.req, &rig3.rw, &q3, .{}));
    try testing.expectEqual(@as(usize, 2), srv.heldResponses());
    try testing.expectEqual(@as(linux.fd_t, -1), h3.efd);

    // A reset on the stream wakes the owner out of its wait: run returns
    // peer_gone (the idle bound only keeps a regression from hanging).
    const Fire = struct {
        fn run(f: *FakeLive, io: std.Io) void {
            sleepMs(io, 80);
            f.watcher.?.fire();
        }
    };
    var h4: Hold = .{};
    var rig4: Rig = undefined;
    rig4.setup();
    defer rig4.deinit();
    var fl4: FakeLive = .{};
    var live4 = fl4.live(null, true);
    rig4.req.h2_live = &live4;
    var q4: [8]u8 = undefined;
    try h4.begin(&rig4.req, &rig4.rw, &q4, .{ .idle_timeout_ms = 3000 });
    const th = try std.Thread.spawn(.{}, Fire.run, .{ &fl4, threaded.io() });
    try testing.expectEqual(Hold.End.peer_gone, h4.run());
    th.join();
    h4.end();
    try testing.expectEqual(@as(u32, 1), fl4.detached);

    h1.end();
    try testing.expectEqual(@as(usize, 1), srv.heldResponses());
    try testing.expectEqual(@as(u32, 1), fl.detached);
    h1.detach(); // already detached: no second call into the connection task
    try testing.expectEqual(@as(u32, 1), fl.detached);
    h2.end();
    try testing.expectEqual(@as(usize, 0), srv.heldResponses());
    try testing.expectEqual(@as(u32, 2), fl.detached);
    try testing.expectEqual(before, lowestFreeFd());

    // A stream already gone when the hold begins: gone at once.
    fl.attach_ok = false;
    var h5: Hold = .{};
    var q5: [8]u8 = undefined;
    try h5.begin(&rig.req, &rig.rw, &q5, .{});
    try testing.expect(h5.gone());
    try testing.expectEqual(Hold.End.peer_gone, h5.run());
    h5.end();
}

test "mutation 2026-11-28: a server that is closing or draining ends held responses, also those that begin later" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var srv = Server.init(io, testing.allocator, .{ .handler = Probe.handler });
    defer srv.deinit();
    var fl: FakeLive = .{};
    var live = fl.live(&srv, true);
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    rig.req.h2_live = &live;
    var q: [8]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 3000 });
    const Closer = struct {
        fn run(s: *Server, i: std.Io) void {
            sleepMs(i, 60);
            s.close();
        }
    };
    const th = try std.Thread.spawn(.{}, Closer.run, .{ &srv, io });
    try testing.expectEqual(Hold.End.shutdown, h.run());
    th.join();
    h.end();
    // A hold that begins on a draining server is admitted and ends at once.
    var rig2: Rig = undefined;
    rig2.setup();
    defer rig2.deinit();
    rig2.req.h2_live = &live;
    var h2: Hold = .{};
    try h2.begin(&rig2.req, &rig2.rw, &q, .{ .idle_timeout_ms = 3000 });
    try testing.expectEqual(Hold.End.shutdown, h2.run());
    h2.end();
}

test "mutation 2026-11-28: shutdownGraceful wakes a held response" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var srv = Server.init(io, testing.allocator, .{ .handler = Probe.handler });
    defer srv.deinit();
    var fl: FakeLive = .{};
    var live = fl.live(&srv, true);
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    rig.req.h2_live = &live;
    var q: [8]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 3000 });
    const Stopper = struct {
        fn run(s: *Server, i: std.Io) void {
            sleepMs(i, 60);
            s.shutdownGraceful(2000) catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, Stopper.run, .{ &srv, io });
    try testing.expectEqual(Hold.End.shutdown, h.run());
    h.end();
    th.join();
}

test "mutation 2026-11-28: Hold queue: exact fit, Full vs Closed, reject keeps the stream, an empty send is nothing" {
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    var q: [8]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{ .on_full = .end_stream });
    // An empty message queues nothing and leaves the idle clock alone.
    const clock = h.last_send_ms.load(.monotonic);
    sleepMs(std.Io.Threaded.global_single_threaded.io(), 20);
    try h.send("");
    try testing.expectEqual(@as(usize, 0), h.len);
    try testing.expectEqual(clock, h.last_send_ms.load(.monotonic));
    // 8 bytes exactly fill the 8-byte queue; one more does not fit.
    try h.send("12345678");
    try testing.expectEqual(@as(usize, 8), h.len);
    try testing.expect(h.last_send_ms.load(.monotonic) > clock);
    try testing.expectError(error.Full, h.send("9"));
    // end_stream: the overflow is final, later sends are Closed, not Full.
    try testing.expect(h.overflow);
    try testing.expectError(error.Closed, h.send("9"));
    try testing.expectEqual(Hold.End.overflow, h.run());
    h.end();
    // After end: Closed.
    try testing.expectError(error.Closed, h.send("x"));

    // reject: Full leaves the stream usable.
    var rig2: Rig = undefined;
    rig2.setup();
    defer rig2.deinit();
    var h2: Hold = .{};
    try h2.begin(&rig2.req, &rig2.rw, &q, .{ .on_full = .reject });
    try h2.send("12345678");
    try testing.expectError(error.Full, h2.send("9"));
    try testing.expect(!h2.overflow);
    try testing.expectEqual(Hold.Drained.wrote, h2.writeQueued());
    try h2.send("ab");
    // finish: Closed for later sends, once.
    h2.finish();
    h2.finish();
    try testing.expect(h2.finished);
    try testing.expectError(error.Closed, h2.send("c"));
    try testing.expectEqual(Hold.End.finished, h2.run());
    h2.end();
    // The queued tail was written before the end.
    try testing.expect(std.mem.indexOf(u8, rig2.sink.sunk.items, "12345678") != null);
    try testing.expect(std.mem.indexOf(u8, rig2.sink.sunk.items, "ab") != null);
}

test "mutation 2026-11-28: Hold ring wraps around the end of the caller's buffer, in order" {
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    var q: [8]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{});
    try h.send("123456");
    try testing.expectEqual(Hold.Drained.wrote, h.writeQueued());
    try testing.expectEqual(@as(usize, 6), h.head);
    try testing.expectEqual(@as(usize, 0), h.len);
    // 5 bytes from offset 6 of 8: two go at the end, three wrap to the start.
    try h.send("abcde");
    try testing.expectEqualSlices(u8, "cde456ab", &q);
    try testing.expectEqual(Hold.Drained.wrote, h.writeQueued());
    try testing.expectEqual(@as(usize, 3), h.head);
    try testing.expectEqual(@as(usize, 0), h.len);
    const out = rig.sink.sunk.items;
    const p1 = std.mem.indexOf(u8, out, "123456").?;
    const p2 = std.mem.indexOfPos(u8, out, p1, "ab").?;
    const p3 = std.mem.indexOfPos(u8, out, p2, "cde").?;
    try testing.expect(p1 < p2 and p2 < p3);
    // Nothing queued: nothing written.
    try testing.expectEqual(Hold.Drained.none, h.writeQueued());
    h.end();
}

test "mutation 2026-11-28: Hold.end closes the eventfd and the fire path, and a finish after end touches nothing" {
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    const before = lowestFreeFd();
    var q: [8]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{});
    try testing.expect(h.efd >= 0);
    try testing.expectEqual(h.efd, h.w.efd);
    h.end();
    try testing.expectEqual(@as(linux.fd_t, -1), h.efd);
    try testing.expectEqual(@as(linux.fd_t, -1), h.w.efd);
    try testing.expect(h.closed);
    try testing.expectEqual(before, lowestFreeFd());
    h.end(); // idempotent
    // The window `end` leaves open to a racing feeder: closed is set, the
    // descriptor number may still be live and reused. Neither `send` nor
    // `finish` may write to it.
    const probe = try newEventFd();
    defer closeFd(probe);
    h.efd = probe;
    try testing.expectError(error.Closed, h.send("x"));
    h.finish();
    try testing.expectEqual(@as(?u64, null), eventCount(probe));
    h.efd = -1;
}

test "mutation 2026-11-28: Hold.run: heartbeat pacing, the idle clock and the idle bound alone" {
    const io = std.Io.Threaded.global_single_threaded.io();
    // idle_timeout_ms alone (no heartbeat): the wait must carry a timeout.
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [8]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 100 });
        const T = struct {
            /// A guard: only when `run` never ended on its own does it finish the stream.
            fn run(hh: *Hold, i: std.Io, stop: *std.atomic.Value(bool)) void {
                var waited: u32 = 0;
                while (!stop.load(.acquire) and waited < 3000) : (waited += 5) sleepMs(i, 5);
                if (!stop.load(.acquire)) hh.finish();
            }
        };
        var stop: std.atomic.Value(bool) = .init(false);
        const th = try std.Thread.spawn(.{}, T.run, .{ &h, io, &stop });
        const t0 = monoMs();
        const end = h.run();
        const took = monoMs() - t0;
        stop.store(true, .release);
        th.join();
        try testing.expectEqual(Hold.End.idle, end);
        try testing.expect(took < 2500);
        h.end();
    }
    // The idle clock is the last send, not the last heartbeat or the begin.
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [64]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 400, .heartbeat_ms = 50, .heartbeat = ": p\n\n" });
        const T = struct {
            fn run(hh: *Hold, i: std.Io, at: *std.atomic.Value(u64)) void {
                sleepMs(i, 250);
                hh.send("data: x\n\n") catch {};
                at.store(monoMs(), .release);
            }
        };
        var sent_at: std.atomic.Value(u64) = .init(0);
        const th = try std.Thread.spawn(.{}, T.run, .{ &h, io, &sent_at });
        const end = h.run();
        const ended = monoMs();
        th.join();
        try testing.expectEqual(Hold.End.idle, end);
        // 400 ms of silence after the send at ~250 ms: well past 500 ms.
        try testing.expect(ended - sent_at.load(.acquire) >= 300);
        h.end();
    }
    // Pacing: a heartbeat every 300 ms of output silence; a send at 200 ms
    // counts as output, so none is due before 500 ms; the stream ends at 400.
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [64]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .heartbeat_ms = 300, .heartbeat = ": p\n\n" });
        const T = struct {
            fn run(hh: *Hold, i: std.Io) void {
                sleepMs(i, 200);
                hh.send("data: x\n\n") catch {};
                sleepMs(i, 200);
                hh.finish();
            }
        };
        const th = try std.Thread.spawn(.{}, T.run, .{ &h, io });
        try testing.expectEqual(Hold.End.finished, h.run());
        th.join();
        h.end();
        try testing.expect(std.mem.indexOf(u8, rig.sink.sunk.items, ": p") == null);
        try testing.expect(std.mem.indexOf(u8, rig.sink.sunk.items, "data: x") != null);
    }
    // And a heartbeat does come when the silence lasts, once per interval.
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [64]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .heartbeat_ms = 100, .heartbeat = ": p\n\n" });
        const T = struct {
            fn run(hh: *Hold, i: std.Io) void {
                sleepMs(i, 480);
                hh.finish();
            }
        };
        const th = try std.Thread.spawn(.{}, T.run, .{ &h, io });
        try testing.expectEqual(Hold.End.finished, h.run());
        th.join();
        h.end();
        const pings = std.mem.count(u8, rig.sink.sunk.items, ": p");
        try testing.expect(pings >= 2 and pings <= 6);
    }
}

const Late = struct {
    h: *Hold,
    sink: *Sink,
    shutdown: bool,

    /// Runs once, at the flush that follows the first write: a feeder queues a
    /// message and ends the stream (finish, or the server's shutdown) just
    /// after `writeQueued` saw an empty queue and before `run` locks it.
    fn hook(ctx: ?*anyopaque) void {
        const l: *Late = @ptrCast(@alignCast(ctx.?));
        l.sink.hook = null;
        l.h.send("late") catch {};
        if (l.shutdown) l.h.wakeForShutdown() else l.h.finish();
    }
};

test "mutation 2026-11-28: Hold.run writes what a feeder queued while it was flushing, before it ends (finish, shutdown)" {
    for ([_]bool{ false, true }) |shutdown| {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [16]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 3000 });
        try h.send("first");
        var late: Late = .{ .h = &h, .sink = &rig.sink, .shutdown = shutdown };
        rig.sink.hook = Late.hook;
        rig.sink.hook_ctx = &late;
        const end = h.run();
        h.end();
        try testing.expectEqual(if (shutdown) Hold.End.shutdown else Hold.End.finished, end);
        try testing.expect(std.mem.indexOf(u8, rig.sink.sunk.items, "first") != null);
        try testing.expect(std.mem.indexOf(u8, rig.sink.sunk.items, "late") != null);
    }
}

test "mutation 2026-11-28: Hold.run reports a failing sink: write_failed from a drain, from a flush, from a heartbeat" {
    // A drain that fails: the message is larger than the response's buffer.
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [256]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 2000 });
        rig.sink.fail_drain = true;
        var big: [200]u8 = undefined;
        @memset(&big, 'x');
        try h.send(&big);
        try testing.expectEqual(Hold.End.write_failed, h.run());
        h.end();
    }
    // A flush that fails.
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [16]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 2000 });
        rig.sink.fail_flush = true;
        try h.send("abc");
        try testing.expectEqual(Hold.End.write_failed, h.run());
        h.end();
    }
    // A heartbeat that cannot be written (too large for the buffer: the
    // write itself fails, then the flush would not even be reached).
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [16]u8 = undefined;
        var h: Hold = .{};
        const hb: []const u8 = &@as([200]u8, @splat('x'));
        try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 2000, .heartbeat_ms = 30, .heartbeat = hb });
        rig.sink.fail_drain = true;
        try testing.expectEqual(Hold.End.write_failed, h.run());
        h.end();
    }
    // A heartbeat whose flush fails.
    {
        var rig: Rig = undefined;
        rig.setup();
        defer rig.deinit();
        var q: [16]u8 = undefined;
        var h: Hold = .{};
        try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 2000, .heartbeat_ms = 30, .heartbeat = ": p\n\n" });
        rig.sink.fail_flush = true;
        try testing.expectEqual(Hold.End.write_failed, h.run());
        h.end();
    }
}

test "mutation 2026-11-28: a closed Hold wakes nobody: wakeForShutdown and the owner's wait" {
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    var q: [8]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 3000 });
    // `wait` returns on the eventfd and drains it: the next wait would block.
    wake(h.efd);
    h.wait(2000);
    try testing.expectEqual(@as(?u64, null), eventCount(h.efd));
    // wakeForShutdown sets the flag and wakes.
    h.wakeForShutdown();
    try testing.expect(h.shutdown.load(.acquire));
    try testing.expectEqual(@as(?u64, 1), eventCount(h.efd));
    h.end();
}

test "mutation 2026-11-28: Hold over HTTP/1.1: begin lifts response_timeout_ms, a send wakes the owner, finish ends the stream, begin refuses an unread body" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler, .response_timeout_ms = 200 })) return;
    defer f.stop();
    const io = probe.io;

    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /hold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    const h = try probe.waitHold();
    const fd = stream.socket.handle;
    // Past response_timeout_ms the response is still open (begin lifts it).
    sleepMs(io, 500);
    try testing.expect(!h.gone());
    // A send reaches the client at once (head and event), with nothing else
    // to wake the owner.
    try h.send("data: now\n\n");
    try testing.expect(pollReadable(fd, 2000));
    var head: [512]u8 = undefined;
    const m = linux.read(fd, &head, head.len);
    try testing.expect(linux.errno(m) == .SUCCESS and m > 0);
    try testing.expect(std.mem.startsWith(u8, head[0..m], "HTTP/1.1 200"));
    if (std.mem.indexOf(u8, head[0..m], "data: now") == null) {
        try testing.expect(pollReadable(fd, 2000));
        const m2 = linux.read(fd, head[m..].ptr, head.len - m);
        try testing.expect(std.mem.indexOf(u8, head[0 .. m + m2], "data: now") != null);
    }
    // finish alone ends the owner (which is waiting by now).
    sleepMs(io, 100);
    h.finish();
    try testing.expectEqual(Hold.End.finished, try probe.waitEnd());
}

test "mutation 2026-11-28: Hold.begin on an HTTP/1.1 request whose body is unread: BodyUnread" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;
    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "POST /holdunread HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc");
    var buf: [1024]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expect(std.mem.endsWith(u8, got, "BodyUnread"));
}

fn pollReadable(fd: linux.fd_t, ms: i32) bool {
    var fds = [1]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    const rc = linux.poll(&fds, 1, ms);
    return linux.errno(rc) == .SUCCESS and rc == 1 and fds[0].revents & linux.POLL.IN != 0;
}

test "mutation 2026-11-28: bodyDone: a chunked body is done once its last chunk was read, not before" {
    inline for (.{ "chunked", "capped" }) |kind| {
        var src: std.Io.Reader = .fixed("3\r\nabc\r\n0\r\n\r\n");
        var scratch: [32]u8 = undefined;
        var rb: Server.RequestBody = if (comptime std.mem.eql(u8, kind, "chunked"))
            .{ .chunked = .init(&src, &scratch) }
        else
            .{ .capped = .init(&src, 100, &scratch) };
        var req: Server.Request = .{ .method = .post, .target = "/a", .path = "/a", .query = "", .head = undefined, .body = &rb, .context = null };
        try testing.expect(!bodyDone(&req));
        _ = try rb.reader().discardRemaining();
        try testing.expect(bodyDone(&req));
    }
}

test "mutation 2026-11-28: a request whose connection has no timeout reader cannot be watched" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var srv = Server.init(threaded.io(), testing.allocator, .{ .handler = Probe.handler });
    defer srv.deinit();
    // A connection control without a transport reader (the h2 shape): there
    // is nothing to poll, whatever the request says.
    var control: Server.ConnControl = .{ .server = &srv, .stream = undefined };
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    rig.req.control = &control;
    var pw: PeerWatch = .{};
    try testing.expectError(error.Unsupported, pw.start(&rig.req, null));
    pw.stop();
    // A Hold on it is a socket-free one.
    var q: [8]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{});
    try testing.expectEqual(@as(linux.fd_t, -1), h.sock);
    h.end();
}

test "mutation 2026-11-28: PeerWatch.stop releases its eventfd: many watched requests leave no descriptor behind" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;
    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    FdTrace.n = 0;
    const one = "GET /watchquick HTTP/1.1\r\nHost: t\r\n\r\n";
    const last = "GET /watchquick HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    var wire: [one.len * 40 + last.len]u8 = undefined;
    for (0..40) |i| @memcpy(wire[i * one.len ..][0..one.len], one);
    @memcpy(wire[one.len * 40 ..], last);
    try writeAll(io, stream, &wire);
    var buf: [16384]u8 = undefined;
    const got = readAll(io, stream, &buf);
    try testing.expectEqual(@as(usize, 41), std.mem.count(u8, got, "HTTP/1.1 200"));
    // A leaked eventfd per request would lift the lowest free number by one
    // each time (measured on the server thread, the connection still open).
    try testing.expectEqual(@as(u32, 41), FdTrace.n);
    try testing.expect(FdTrace.last - FdTrace.first < 10);
}

test "mutation 2026-11-28: a Full send under end_stream wakes the owner out of its wait: run ends overflow, not idle" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var rig: Rig = undefined;
    rig.setup();
    defer rig.deinit();
    var q: [4]u8 = undefined;
    var h: Hold = .{};
    try h.begin(&rig.req, &rig.rw, &q, .{ .idle_timeout_ms = 3000 });
    const T = struct {
        fn run(hh: *Hold, i: std.Io) void {
            sleepMs(i, 80);
            hh.send("too long for four") catch {};
        }
    };
    const th = try std.Thread.spawn(.{}, T.run, .{ &h, io });
    const t0 = monoMs();
    const end = h.run();
    const took = monoMs() - t0;
    th.join();
    h.end();
    try testing.expectEqual(Hold.End.overflow, end);
    try testing.expect(took < 2000);
}

test "Hold.begin commits the head: it is on the wire before any send (delta mutation 2026-11-28 finding)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;
    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "GET /hold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    const h = try probe.waitHold();
    const fd = stream.socket.handle;
    // Before the fix nothing arrived until the first send or heartbeat.
    try testing.expect(pollReadable(fd, 2000));
    var head: [256]u8 = undefined;
    const n = linux.read(fd, &head, head.len);
    try testing.expect(linux.errno(n) == .SUCCESS and n > 12);
    try testing.expect(std.mem.startsWith(u8, head[0..n], "HTTP/1.1 200"));
    h.finish();
    try testing.expectEqual(Hold.End.finished, try probe.waitEnd());
}

test "a held response without a body is over with its head" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var probe: Probe = .{ .io = threaded.io() };
    var f: Fixture = undefined;
    if (!try f.start(&probe, .{ .handler = Probe.handler })) return;
    defer f.stop();
    const io = probe.io;
    const stream = try f.server.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try writeAll(io, stream, "HEAD /hold HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    // Nobody sends or finishes it.
    try testing.expectEqual(Hold.End.finished, try probe.waitEnd());
}
