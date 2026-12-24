// SPDX-License-Identifier: MIT

//! What a server does with a request and its response between the framing of a
//! multiplexed protocol and the handler: the same for every such protocol.
//! `h2_server` is the first user.

const std = @import("std");
const http = @import("root.zig");
const Server = @import("Server.zig");
const held = @import("held.zig");
const h1 = @import("h1.zig");
const hpack = @import("hpack.zig");
const gzip = @import("gzip.zig");
const zeroize = @import("zeroize.zig");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// The embedder's handle over one connection's detached streams, valid only
/// inside `Options.on_detached_idle` (single-task mode: nothing else runs on
/// the connection while the hook does).
///
/// The push model is deliberately all-or-nothing and never queues: an event
/// that does not fit the stream's send window right now answers
/// `error.WouldBlock` and stages nothing, so backpressure lives with the
/// embedder's own event source rather than growing a buffer here. Credit
/// arrives as WINDOW_UPDATE frames — which is bytes on the socket, which is
/// exactly the "return `.proceed` and let the loop read" case.
pub const Detached = struct {
    /// The connection, which outlives every call of the hook. A stream is
    /// named by its id alone, so one that ended is an id nobody knows.
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const PushError = error{ WouldBlock, StreamGone, Overloaded };

    /// What the methods below do for one protocol; for protocol modules.
    pub const VTable = struct {
        count: *const fn (*anyopaque) usize,
        takeClosed: *const fn (*anyopaque) ?u62,
        writable: *const fn (*anyopaque, u62) usize,
        push: *const fn (*anyopaque, u62, []const u8) PushError!void,
        close: *const fn (*anyopaque, u62) void,
        flush: *const fn (*anyopaque) error{Closed}!void,
    };

    /// Live detached stream count.
    pub fn count(d: Detached) usize {
        return d.vtable.count(d.ptr);
    }

    /// One stream the peer reset since the last call, or null. Drain this
    /// each hook invocation: a reset detached stream is already gone from
    /// `count` and can take no more pushes.
    pub fn takeClosed(d: Detached) ?u62 {
        return d.vtable.takeClosed(d.ptr);
    }

    /// How many body octets `push` could send on `id` right now, zero when
    /// the stream is gone.
    pub fn writable(d: Detached, id: u62) usize {
        return d.vtable.writable(d.ptr, id);
    }

    /// Stage `bytes` as DATA on detached stream `id` — all of it or none of
    /// it (`error.WouldBlock`). Staged, not flushed: call `flush` once the
    /// round of pushes is done. `error.StreamGone` means the stream is dead;
    /// call `close(id)` to retire it.
    pub fn push(d: Detached, id: u62, bytes: []const u8) PushError!void {
        return d.vtable.push(d.ptr, id, bytes);
    }

    /// End detached stream `id` gracefully and forget it. Safe on a stream
    /// that is already dead, so this is also the cleanup call after
    /// `error.StreamGone`.
    pub fn close(d: Detached, id: u62) void {
        d.vtable.close(d.ptr, id);
    }

    /// Put everything staged on the wire. Call before parking on the
    /// socket: the peer never learns of bytes sitting in the staging
    /// buffer.
    pub fn flush(d: Detached) error{Closed}!void {
        return d.vtable.flush(d.ptr);
    }
};

/// What `Options.on_detached_idle` tells the serve loop to do next.
pub const IdleVerdict = enum { proceed, close };

/// One unit of handler work, shaped exactly like `workerpool.Job` so a
/// `workerpool.WorkerPool` can carry it without an adapter struct.
pub const Task = struct {
    func: *const fn (ctx: *anyopaque) void,
    ctx: *anyopaque,
};

/// The injectable handler-execution seam (`Options.dispatcher`).
///
/// `http` deliberately does not implement this: it depends on `netaddr` and
/// nothing else, and `websocket`/`accesslog`/`grpc`/`mcp-http` all depend on
/// `http` — none of them should acquire a thread pool by transitive
/// accident. The intended implementation is `modules/workerpool` in ~30
/// lines of caller code (this file's tests contain a worked one, which is
/// also what the concurrency tests run against).
pub const Dispatcher = struct {
    /// Passed back to `spawn`.
    ctx: ?*anyopaque = null,
    /// Run `task.func(task.ctx)` exactly once on a task **other than the
    /// caller's**, and return true. Without `io` that task must be another
    /// OS thread; with `io` it may be a fiber of the caller's own thread
    /// (queued, or even switched to before `spawn` returns — it parks on
    /// the session lock the caller holds, which `io` makes a parking lock).
    ///
    /// Return **false** to refuse: the stream is answered with
    /// RST_STREAM(REFUSED_STREAM) (retryable, §8.7) and nothing is queued.
    /// That is the global-capacity answer — the owner ruling is "refuse, do
    /// not queue", so a saturated pool sheds load instead of growing a
    /// backlog behind it.
    ///
    /// ⚠ Calling `task.func` inline, on the caller's own stack, self-deadlocks
    /// in either mode: the caller holds the session lock, which the task needs.
    spawn: *const fn (ctx: ?*anyopaque, task: Task) bool,
    /// How the session's waits block. Null (the default) is the mode for
    /// tasks that are OS threads: the session lock yield-spins (it is only
    /// held briefly, or across a socket write) and the two "wait for the
    /// connection to move" loops park the thread on a futex over the
    /// session's progress counter (before 2026-11-18 they yield-spun and
    /// burned a core per waiting handler), bounded by `stall_timeout_ms`.
    ///
    /// Set it when the tasks `spawn` starts are **fibers sharing a thread**
    /// (an io_uring engine, `std.Io.Evented`): a spinning fiber never gives
    /// the thread back, so a stream fiber parked in a socket write while
    /// holding the session lock would leave the reading fiber spinning on
    /// that lock forever — a deadlock, not a slowdown. With `io` the lock is
    /// a `std.Io.Mutex` and the waits are a `std.Io.Condition`, both of
    /// which park through `io.futexWait` — on a fiber engine, the fiber.
    /// A handler's waits -- for flow-control credit, for more of its request
    /// body -- are cancelation points of `io`: canceled, a response already
    /// started is ended by `RST_STREAM(CANCEL)` and the handler's write fails;
    /// a body read fails (`error.ReadFailed`). The connection stays up. The
    /// session lock and the connection task's own waits stay uncancelable.
    ///
    /// Must be the `Io` the tasks and the connection's own reader/writer
    /// run on.
    io: ?std.Io = null,
    /// Handlers allowed to run concurrently on **one** connection.
    ///
    /// Deliberately NOT `Limits.max_concurrent_streams`, which bounds
    /// in-flight *state* (the jobs map) and defaults to 100: using it as a
    /// thread count would manufacture a 100-way fan-out per connection, i.e.
    /// a new DoS surface rather than a closed one. A ready stream over this
    /// cap waits in the (already bounded) jobs map and is dispatched the
    /// moment a slot frees — the same wait every stream does today.
    max_concurrent_handlers: u32 = 8,
    /// Without `io` only: how long a handler may wait for its peer without
    /// the stream moving -- for send credit (a WINDOW_UPDATE) while writing
    /// the response, or for more request body while reading it -- before
    /// the wait gives up. The clock restarts whenever the stream moves (a
    /// chunk sent, a chunk read). On expiry a response write ends the stream
    /// with RST_STREAM(CANCEL) and fails, a body read fails
    /// (`error.ReadFailed`, the stream is then reset when the handler
    /// returns) -- exactly what a canceled wait does with `io`. The
    /// connection stays up. Default 60 s, nginx's `send_timeout` /
    /// `client_body_timeout` (both "between two successive operations",
    /// both applied to its HTTP/2 streams). Null = wait as long as the
    /// connection lives. With `io` set this is ignored: the embedder's
    /// cancelation of the handler is its deadline.
    stall_timeout_ms: ?u32 = 60_000,
};

/// Predicate selecting the incremental request-body surface for one stream
/// (`Options.stream_request`). Gets `Options.context`.
pub const StreamRequestFn = *const fn (?*anyopaque, RequestPreview) bool;

/// A decoded HEADERS block that asks for `CONNECT`.
pub fn isConnectFields(fields: []const hpack.Field) bool {
    for (fields) |f| {
        if (std.mem.eql(u8, f.name, ":method")) return std.mem.eql(u8, f.value, "CONNECT");
        if (f.name.len == 0 or f.name[0] != ':') return false;
    }
    return false;
}

/// What `Options.stream_request` sees: the decoded HEADERS block, exactly
/// as it came off the wire, before any body octet has arrived.
///
/// Deliberately the **raw** field list rather than a pre-validated request:
/// the authoritative §8.3/§8.2 validation still runs when the handler is
/// dispatched, and duplicating it here would be a second copy of the rules
/// to keep in step. A routing predicate needs `:method` and `:path`, which
/// need no validation to read.
pub const RequestPreview = struct {
    /// Decoded fields in wire order; h2 names are lowercase (§8.2.1) and
    /// pseudo-headers come first (§8.3).
    fields: []const hpack.Field,

    /// First value of `name` (exact match — h2 field names are lowercase
    /// on the wire, so pass them that way), or null.
    pub fn get(p: RequestPreview, name: []const u8) ?[]const u8 {
        for (p.fields) |f| {
            if (std.mem.eql(u8, f.name, name)) return f.value;
        }
        return null;
    }

    /// `:method` mapped onto the shared vocabulary (`.other` for any other
    /// token), or null when absent.
    pub fn method(p: RequestPreview) ?http.Method {
        return http.Method.fromToken(p.get(":method") orelse return null);
    }

    /// `:path` up to the '?' ("" when absent).
    pub fn path(p: RequestPreview) []const u8 {
        const target = p.get(":path") orelse return "";
        const i = std.mem.findScalar(u8, target, '?') orelse return target;
        return target[0..i];
    }
};

/// What the handlers of one connection and the task that owns it share: the
/// lock, the way a handler waits for that task, and the count of handlers the
/// task has to outlive.
pub const Gate = struct {
    // ── concurrency (all four are inert without `Options.dispatcher`) ────

    /// **Invariants 1–5.** The one lock over everything reachable from a
    /// worker thread: `conn` (HPACK encoder *and* decoder, both flow-control
    /// windows, the stream table), `wire`, `out`, `events`, `jobs` (the map
    /// *and* every `Job` in it), `req_index`, `peer_goaway`, `inflight`,
    /// `closing`.
    ///
    /// `std.atomic.Mutex` + yield-spin rather than a blocking mutex: Zig
    /// 0.16 std has no `std.Thread.Mutex`/`Condition`/`Futex`, and the
    /// io-less lock that may be held across blocking I/O is already this
    /// module's idiom (`h2_upstream.lockBlocking`, `Client.lockSpin`). No
    /// new synchronisation primitive is invented here.
    ///
    /// **Held across a socket write** (`flushWire`, and the direct DATA
    /// write in `sendDataFrames`, which spills `wire` first), on purpose: staging a
    /// frame and putting it on the wire in one section is what keeps the
    /// HPACK dynamic table in step with the bytes the peer actually sees
    /// (invariant 1), and it makes `wire` FIFO for every producer
    /// (invariant 2). A write that blocks on TCP backpressure therefore
    /// stalls the connection — which it would anyway, since every reply we
    /// could compute meanwhile would still be unsendable.
    ///
    /// **Deliberately outside the lock:** the handler body (the entire
    /// point), `in.peekGreedy` in `pump` (so a running handler never blocks
    /// the reading side), and `Writer.writeAll` out of `StreamBody`
    /// (it re-enters `Framer`, which locks for itself).
    mu: std.atomic.Mutex = .unlocked,
    /// `opts.dispatcher != null`, hoisted: when false every `lock`/`unlock`
    /// is a no-op and the sequential path is exactly what it always was.
    threaded: bool = false,
    /// Handlers dispatched and not yet retired on THIS connection.
    inflight: u32 = 0,
    /// A worker returned `.close`: stop dispatching and end the connection
    /// once the last handler is off it.
    closing: bool = false,
    /// The connection task has left `run` and is waiting for handlers to
    /// drain. Read without the lock by the two wait loops, which must not
    /// keep waiting for a peer nobody is reading from any more.
    gone: std.atomic.Value(bool) = .init(false),

    // ── the parking variant (`Dispatcher.io` set; inert otherwise) ───────
    //
    // Same scheme as above with blocking primitives in place of the spins:
    // `io_mu` stands in for `mu` (the same invariants 1–5, the same holders),
    // and `moved` is broadcast whenever something a waiter may be waiting
    // for has happened — `pump` processed a batch of frames, a handler
    // retired, the connection task left. Its counter `progress` is what makes
    // a wait immune to the lost wakeup: a waiter samples it under the lock
    // when it decides to wait, and sleeps only while it is unchanged.

    /// `Dispatcher.io`, hoisted.
    io: ?std.Io = null,
    io_mu: std.Io.Mutex = .init,
    moved: std.Io.Condition = .init,
    /// Bumped (under the lock) together with every `moved` broadcast, and
    /// on the OS-thread path (no `io`) the futex word a waiter parks on.
    /// Atomic because the kernel reads it outside the lock.
    progress: std.atomic.Value(u32) = .init(0),
    /// OS-thread path only: threads parked (or about to park) on
    /// `progress`. Changed under the lock; `announce` skips the wake
    /// syscall while it is zero. A waiter that registers after an
    /// `announce` it missed still cannot sleep through it: the futex
    /// compares `progress` against the value sampled before, and the
    /// announce bumped it.
    parked: u32 = 0,
    /// `Dispatcher.stall_timeout_ms`, hoisted (OS-thread path only).
    stall_ms: ?u32 = null,

    pub fn init(dispatcher: ?Dispatcher) Gate {
        const d = dispatcher orelse return .{};
        return .{ .threaded = true, .io = d.io, .stall_ms = d.stall_timeout_ms };
    }

    /// Take `mu` (no-op on the sequential path). Yield-spin: this lock is
    /// held across blocking writes, so a plain `spinLoopHint` spin could
    /// starve the holder on a busy core — same reasoning, same shape as
    /// `h2_upstream.lockBlocking`. With `Dispatcher.io` a contended lock
    /// parks instead (`io_mu`), which is what fibers of one thread need.
    pub fn lock(g: *Gate) void {
        if (!g.threaded) return;
        if (g.io) |io| return g.io_mu.lockUncancelable(io);
        while (!g.mu.tryLock()) std.Thread.yield() catch std.atomic.spinLoopHint();
    }

    pub fn unlock(g: *Gate) void {
        if (!g.threaded) return;
        if (g.io) |io| return g.io_mu.unlock(io);
        g.mu.unlock();
    }

    /// Tell every parked waiter that the connection moved. **Caller holds
    /// the lock.** No-op on the sequential path (nobody can be waiting).
    pub fn announce(g: *Gate) void {
        if (!g.threaded) return;
        _ = g.progress.fetchAdd(1, .release);
        if (g.io) |io| return g.moved.broadcast(io);
        if (g.parked != 0) futexIo().futexWake(u32, &g.progress.raw, std.math.maxInt(u32));
    }

    /// The `Io` the OS-thread path parks through. Its futex calls are the
    /// plain OS futex (no scheduler, no state of the instance), so any
    /// thread may use it -- the same choice as `zstd`'s worker pools. The
    /// clock read for the stall deadline goes through it too.
    pub fn futexIo() std.Io {
        return std.Io.Threaded.global_single_threaded.io();
    }

    /// One handler wait's stall clock (`Dispatcher.stall_timeout_ms`): the
    /// deadline is set by the first `waitForPeer` of a wait and kept by the
    /// ones after it, so a connection that keeps moving for OTHER streams
    /// cannot keep this one waiting forever. A caller declares a fresh one
    /// whenever its own stream moved.
    pub const Stall = struct {
        deadline_ns: ?i96 = null,
    };

    /// What `wait` waits past. **Caller holds the lock.**
    pub fn ticket(g: *const Gate) u32 {
        return g.progress.load(.monotonic);
    }

    /// Wait for the connection task to make progress (a WINDOW_UPDATE, more
    /// DATA). **Must not be called holding the lock**, nor on the
    /// sequential path. `seen` is `ticket` as
    /// the caller took it under the lock when it found it had to wait.
    ///
    /// Only the connection task may touch `in`, so a worker waits and
    /// re-checks; `gone` is what stops it waiting forever once nobody is
    /// reading any more. With
    /// `Dispatcher.io` it parks until `progress` moves past `seen` — if it
    /// already has, it returns at once, so a WINDOW_UPDATE processed between
    /// the caller's unlock and this call is not slept through.
    ///
    /// Only a handler waits here, and with `Dispatcher.io` the park is a
    /// cancelation point of that handler's `Io`: `error.Canceled` when the
    /// embedder cancels it (a handler deadline), so a handler stuck on a peer
    /// that never grants credit or never sends the body is released. The
    /// lock itself stays uncancelable -- it is only ever held briefly.
    ///
    /// Without `Dispatcher.io` (OS threads) the thread parks on a futex over
    /// `progress` -- it used to yield-spin, one core per waiting handler,
    /// for as long as the peer chose not to move (no-panic sweep
    /// 2026-10-28). The park is bounded by `stall` (`error.Stalled` once its
    /// deadline passed) and is a cancelation point of the calling thread
    /// when that thread belongs to a `std.Io.Threaded` (`error.Canceled`).
    pub fn wait(g: *Gate, seen: u32, stall: *Stall) error{ Closed, Canceled, Stalled }!void {
        if (g.io) |io| {
            g.io_mu.lockUncancelable(io);
            defer g.io_mu.unlock(io);
            while (g.progress.load(.monotonic) == seen and !g.gone.load(.acquire))
                try g.moved.wait(io, &g.io_mu);
            if (g.gone.load(.acquire)) return error.Closed;
            return;
        }
        if (g.gone.load(.acquire)) return error.Closed;
        const fio = futexIo();
        var timeout: std.Io.Timeout = .none;
        if (g.stall_ms) |ms| {
            const now = std.Io.Timestamp.now(fio, .awake).nanoseconds;
            const deadline = stall.deadline_ns orelse blk: {
                const d = now + @as(i96, ms) * std.time.ns_per_ms;
                stall.deadline_ns = d;
                break :blk d;
            };
            if (now >= deadline) return error.Stalled;
            timeout = .{ .duration = .{
                .raw = .fromNanoseconds(deadline - now),
                .clock = .awake,
            } };
        }
        g.lock();
        g.parked += 1;
        g.unlock();
        defer {
            g.lock();
            g.parked -= 1;
            g.unlock();
        }
        // Returns at once when `progress` already moved past `seen`; a
        // spurious or timed-out wake just sends the caller round its loop,
        // which re-checks its condition and comes back here (where the
        // deadline is checked first).
        try fio.futexWaitTimeout(u32, &g.progress.raw, seen, timeout);
        if (g.gone.load(.acquire)) return error.Closed;
    }

    /// Wait until no handler runs. **Caller holds the lock**; it is released
    /// while waiting. Parks like `wait` (a retiring handler announces),
    /// uncancelable: the session must not be freed under a handler still
    /// running on it.
    pub fn waitIdle(g: *Gate) void {
        if (g.io) |io| {
            while (g.inflight != 0) g.moved.waitUncancelable(io, &g.io_mu);
            return;
        }
        g.parked += 1;
        while (g.inflight != 0) {
            const seen = g.ticket();
            g.unlock();
            futexIo().futexWaitUncancelable(u32, &g.progress.raw, seen);
            g.lock();
        }
        g.parked -= 1;
    }
};

/// One request stream being assembled: HEADERS (+ CONTINUATION) decoded,
/// DATA possibly still streaming in. Owns its header list and body copy.
pub const Job = struct {
    id: u62,
    headers: hpack.HeaderList,
    /// Request trailer section (§8.1): the fields of a second HEADERS frame
    /// on this stream, surfaced to the handler as `Request.trailer`.
    trailers: ?hpack.HeaderList = null,
    body: std.ArrayList(u8) = .empty,
    /// Consumption cursor into `body` — only the streaming surface moves it
    /// (the buffered one hands the whole slice to the handler at once).
    read_pos: usize = 0,
    /// Received DATA octets whose §6.9 window credit has NOT been returned
    /// yet. Exactly one place decrements it (`credit`), so credit can be
    /// returned neither twice nor never, whichever policy applies.
    owed: usize = 0,
    /// Stream-level credit already taken off `owed` but not yet sent
    /// (coalesced, `Session.shouldSendCredit`).
    unsent: usize = 0,
    /// END_STREAM seen — the request is complete (body *and* trailers).
    complete: bool = false,
    /// Body crossed `max_body_bytes` (or memory ran out) → 413 + close.
    /// Buffered surface only; the streaming one enforces the cap as it reads.
    over_cap: bool = false,
    /// `Options.stream_request` said yes: dispatch at HEADERS, hand the
    /// handler an incremental body reader, replenish on consumption.
    streaming: bool = false,
    /// The handler is running against this job right now.
    dispatched: bool = false,
    /// The stream died under us while it was being served (peer RST_STREAM,
    /// or a stream-scoped violation we recovered from). The job survives
    /// until the handler returns — `serveJob` holds slices into it — so the
    /// reader and the response framer poll this instead.
    rst: bool = false,
    /// A `PeerWatch` / `Hold` of the handler running this job (dispatcher
    /// only), fired when `rst` is set or the connection ends. Set and
    /// cleared under the session lock, fired under it.
    watcher: ?*held.Watcher = null,

    /// Mark the stream dead under its handler and tell a watching one.
    /// **Caller holds the session lock.**
    pub fn kill(job: *Job) void {
        job.rst = true;
        if (job.watcher) |w| {
            job.watcher = null;
            w.fire();
        }
    }

    pub fn deinit(job: *Job, gpa: Allocator) void {
        job.headers.deinit(gpa);
        if (job.trailers) |*hl| hl.deinit(gpa);
        // The body is the caller's data -- credentials, payloads -- and this
        // block goes back to an allocator the next connection draws from.
        // The whole allocation, not just `items`: a streaming body that was
        // drained (`clearRetainingCapacity`) still has its bytes past `len`.
        // `zeroize`, not `std.crypto.secureZero` -- see `zeroize.zig`.
        zeroize.zeroize(job.body.allocatedSlice());
        job.body.deinit(gpa);
    }

    /// Received but not yet handed to the handler.
    pub fn unread(job: *const Job) []const u8 {
        return job.body.items[job.read_pos..];
    }

    /// The streaming reader took `n` more octets: advance the cursor and
    /// give back the consumed prefix. Fully drained, the buffer is cleared.
    /// Otherwise, once the prefix is at least `reclaim_min_bytes` and at
    /// least half the buffer, the unread tail moves to the front (it is
    /// never longer than the prefix, so the copying is amortized O(1) per
    /// octet). Before 2026-11-07 only a full drain reclaimed: a peer that
    /// kept the window full meant the cursor rarely met the end, and the
    /// buffer grew with the whole upload -- unbounded with
    /// `max_body_bytes = null` -- although the window bounds only the
    /// unread part.
    pub fn consume(job: *Job, n: usize) void {
        job.read_pos += n;
        const len = job.body.items.len;
        if (job.read_pos == len) {
            // `zeroize`, not `std.crypto.secureZero` -- see `zeroize.zig`.
            zeroize.zeroize(job.body.items);
            job.body.clearRetainingCapacity();
            job.read_pos = 0;
            return;
        }
        if (job.read_pos < reclaim_min_bytes or job.read_pos * 2 < len) return;
        const rest = len - job.read_pos;
        std.mem.copyForwards(u8, job.body.items[0..rest], job.body.items[job.read_pos..len]);
        zeroize.zeroize(job.body.items[rest..len]);
        job.body.shrinkRetainingCapacity(rest);
        job.read_pos = 0;
    }

    pub const reclaim_min_bytes = 16 * 1024;
};

/// What a served stream leaves behind: the connection goes on, or ends.
pub const Disposition = enum { keep, close };

/// What became of fields or of an end handed to the framing.
pub const Sent = enum {
    ok,
    /// The stream can take nothing more (reset, or unknown).
    gone,
    /// The connection can take nothing more.
    closed,
};

/// What became of body octets handed to the framing.
pub const Taken = union(enum) {
    /// So many of them, at least one. Fewer than offered is no error.
    some: usize,
    /// None now: wait until the connection moves, then offer them again.
    none,
    gone,
    closed,
};

/// Why a stream is given up.
pub const Abort = enum {
    /// The request breaks the protocol's rules (RFC 9113 §8.1.1).
    malformed,
    /// The response broke off after its head went out.
    internal,
    /// The handler was canceled, or its peer moved nothing for too long.
    canceled,
};

/// A request head that passed every rule, in the terms of a handler. The
/// slices are the decoded fields' own, `path` possibly a normalized copy.
pub const CheckedHead = struct {
    method_token: []const u8,
    method: http.Method,
    target: []const u8,
    path: []const u8,
    query: []const u8,
    authority: ?[]const u8,
    /// As declared by the peer.
    content_length: ?u64,
    /// The body is gzip, to be decoded for the handler.
    gzip: bool,
};

/// The rules a decoded request head is held to before a handler runs, whatever
/// framed it. `.malformed`: no request, the stream is given up; `.status`: a
/// request that is answered without a handler.
pub fn checkHead(arena: Allocator, fields: []const hpack.Field, opts: struct {
    allow_connect: bool,
    /// `Content-Encoding: gzip` is decoded here; false refuses it.
    decode_gzip: bool,
    /// Octets of the whole body; null while it is still arriving.
    body_len: ?usize,
}) error{OutOfMemory}!union(enum) { ok: CheckedHead, malformed, status: u16 } {
    // ── §8.3 pseudo-headers + §8.2 header validity ──────────────────
    //
    // Every field is held to §8.2.1 HERE, before anything below reads
    // it, because of what happens below: the decoded fields are
    // re-serialized into a CRLF block for `Request.header`/
    // `iterateHeaders`, and `:path` becomes `req.path` for the handler
    // and for whatever the handler forwards it to. A value with a CR/LF
    // in it would come out of that block as a header the peer never
    // legally sent; a `:path` with one would come out of a reverse
    // proxy's request line as a SECOND request (measured end to end
    // through `proxy.ProxyHandler`, 2026-09-04). HPACK frames each
    // field by length, so nothing on the h2 wire stops those bytes —
    // the check is the whole defence, and it is the same predicate set
    // the h1 parser applies to its own wire (`h1.isToken`,
    // `h1.isValidFieldValue`, `h1.isValidRequestTarget`, `h1.isValidHost`).
    var method_tok: ?[]const u8 = null;
    var path_full: ?[]const u8 = null;
    var scheme: ?[]const u8 = null;
    var authority: ?[]const u8 = null;
    var content_length: ?u64 = null;
    var content_encoding: ?[]const u8 = null;
    var content_encodings: usize = 0;
    var pseudo_done = false;
    var malformed = false;
    for (fields) |f| {
        if (f.name.len == 0) {
            malformed = true;
            break;
        }
        if (f.name[0] == ':') {
            if (pseudo_done) {
                malformed = true; // §8.3: pseudo-header after a regular one
                break;
            }
            const put: *?[]const u8 = if (std.mem.eql(u8, f.name, ":method"))
                &method_tok
            else if (std.mem.eql(u8, f.name, ":path"))
                &path_full
            else if (std.mem.eql(u8, f.name, ":scheme"))
                &scheme
            else if (std.mem.eql(u8, f.name, ":authority"))
                &authority
            else {
                malformed = true; // unknown/response pseudo-header (§8.3)
                break;
            };
            if (put.* != null) { // §8.3: no duplicates
                malformed = true;
                break;
            }
            put.* = f.value;
        } else {
            pseudo_done = true;
            // §8.2.1: a regular field name is a lowercase token, its
            // value carries no CR/LF/NUL/control byte and does not
            // start or end with whitespace.
            if (!regularFieldIsValid(f)) malformed = true;
            // §8.2.2: connection-specific headers are malformed;
            // `te` is allowed only as exactly "trailers".
            if (isConnectionSpecific(f.name)) malformed = true;
            if (std.mem.eql(u8, f.name, "te") and
                !std.mem.eql(u8, f.value, "trailers")) malformed = true;
            // §8.3.1: `host` beside `:authority` must name the same
            // thing; alone, it plays `:authority`'s part (it is what an
            // h1→h2 intermediary forwards). Either way it is checked as
            // a Host (h1 answers a bad one 400) and written into the
            // synthesized block exactly once, from `authority`.
            if (std.mem.eql(u8, f.name, "host")) {
                if (!h1.isValidHost(f.value)) {
                    malformed = true;
                } else if (authority) |a| {
                    if (!std.ascii.eqlIgnoreCase(a, f.value)) malformed = true;
                } else authority = f.value;
            }
            if (std.mem.eql(u8, f.name, "content-length")) {
                // Strict 1*DIGIT, matching the h1 parser: `parseInt`
                // would accept `+5` and `1_0`, and §8.1.1 makes a
                // duplicate with a different value malformed too.
                if (h1.parseContentLengthStrict(f.value)) |n| {
                    if (content_length) |prev| {
                        if (prev != n) malformed = true;
                    } else content_length = n;
                } else |_| malformed = true;
            }
            if (std.mem.eql(u8, f.name, "content-encoding")) {
                content_encoding = f.value;
                content_encodings += 1;
            }
            if (malformed) break;
        }
    }
    if (method_tok == null) malformed = true;
    // The pseudo-header VALUES, to the rule the h1 request line applies
    // to the same things: the method is a token, the target is a URI
    // (ASCII, no whitespace, no control byte), the authority is a Host.
    // `:scheme` is checked as a token — a superset of RFC 3986's scheme
    // grammar that still excludes every byte that could split a line.
    if (method_tok) |m| if (!h1.isToken(m)) {
        malformed = true;
    };
    if (path_full) |p| if (!h1.isValidRequestTarget(p)) {
        malformed = true;
    };
    if (scheme) |sc| if (!h1.isToken(sc)) {
        malformed = true;
    };
    if (authority) |a| if (!h1.isValidHost(a)) {
        malformed = true;
    };
    if (malformed) return .malformed;
    // Every token reaches the handler, as on h1 — except CONNECT, which
    // on h2 (RFC 9113 §8.5) turns the stream into a tunnel this server
    // does not provide.
    const method = http.Method.fromToken(method_tok.?);
    const is_connect = method == .connect;
    if (is_connect) {
        if (!opts.allow_connect) return .{ .status = 501 };
        // §8.5: :scheme and :path MUST be omitted, :authority is the target.
        if (scheme != null or path_full != null or authority == null) return .malformed;
    } else
    // §8.3.1: GET-family requests need :scheme and a non-empty :path.
    if (scheme == null or path_full == null or path_full.?.len == 0)
        return .malformed;
    // §8.1.1: a content-length must match the actual DATA total. On the
    // streaming surface the total is not known yet — nothing has been
    // received — so `StreamBody` enforces the same rule as it reads,
    // which is also how the h1 `ContentLengthReader` does it.
    if (content_length) |n| if (opts.body_len) |len| {
        if (n != len) return .malformed;
    };

    // `:path` is origin-form or "*" (§8.3.1); anything else is malformed.
    // "*" belongs to OPTIONS alone (RFC 9112 §3.2.4 — h1 parity).
    const target = if (is_connect) authority.? else path_full.?;
    if (!is_connect and target[0] != '/' and !std.mem.eql(u8, target, "*"))
        return .malformed;
    if (!is_connect and std.mem.eql(u8, target, "*") and method != .options)
        return .{ .status = 400 };
    var path: []const u8 = if (is_connect) "" else target;
    var query: []const u8 = "";
    if (!is_connect) if (std.mem.findScalar(u8, target, '?')) |i| {
        path = target[0..i];
        query = target[i + 1 ..];
    };
    // The h1 path guard and normalization, verbatim (`Server.
    // checkOriginPath` / `normalizePathInto`): 414 over the length
    // cap, 400 on NUL/`%00`, and `.`/`..` segments collapsed so a `..`
    // cannot walk a route prefix. The h1 loop does this on its serving
    // frame; here the copy is one arena allocation, taken only when a
    // dot-segment is actually present.
    if (path.len != 0 and path[0] == '/') {
        Server.checkOriginPath(path) catch |err| return .{ .status = switch (err) {
            error.PathTooLong => 414,
            error.PathForbidden => 400,
        } };
        if (Server.pathHasDotSegments(path)) {
            const norm_buf = try arena.alloc(u8, path.len);
            path = Server.normalizePathInto(norm_buf, path) catch return .{ .status = 414 };
        }
    }

    // Inbound Content-Encoding, h1 parity (`Server.serveOne`): a body
    // this server cannot decode never reaches the handler as opaque
    // bytes. `gzip` is decoded when `max_decompressed_request_bytes` is
    // set; any other non-identity coding -- and `gzip` with decoding
    // off -- is 415. Two fields are a coding list (RFC 9110 §5.3), which
    // h1 refuses too. Before the refusal the same gzip PUT was a 415 on
    // h1 and a stored compressed blob on h2 (the web-server consumer research register H9,
    // 2026-09-29).
    const req_encoding: gzip.RequestEncoding = if (content_encodings > 1)
        .unsupported
    else
        gzip.requestContentEncoding(content_encoding);
    const decode_gzip = req_encoding == .gzip and opts.decode_gzip;
    if (req_encoding == .unsupported or (req_encoding == .gzip and !decode_gzip))
        return .{ .status = 415 };

    return .{ .ok = .{
        .method_token = method_tok.?,
        .method = method,
        .target = target,
        .path = path,
        .query = query,
        .authority = authority,
        .content_length = content_length,
        .gzip = decode_gzip,
    } };
}

/// RFC 9113 §8.2.1 for one regular (non-pseudo) field: the name is a
/// lowercase token — no byte in 0x00–0x20, 0x41–0x5A or 0x7F–0xFF, and no
/// `:` — and the value carries no NUL, LF or CR (nor any other control
/// byte; `h1.isValidFieldValue` is the h1 wire rule and is applied
/// unchanged) and neither starts nor ends with SP/HTAB. A field failing
/// this makes the request malformed (§8.1.1).
pub fn regularFieldIsValid(f: hpack.Field) bool {
    if (!h1.isToken(f.name)) return false;
    for (f.name) |c| if (c >= 'A' and c <= 'Z') return false;
    if (!h1.isValidFieldValue(f.value)) return false;
    if (f.value.len != 0) {
        const first = f.value[0];
        const last = f.value[f.value.len - 1];
        if (first == ' ' or first == '\t' or last == ' ' or last == '\t') return false;
    }
    return true;
}

/// Whether a decoded trailer block may be surfaced: no pseudo-header field
/// (never legal in a trailer section, RFC 9113 §8.1) and every field
/// §8.2.1-valid. A block is admitted whole or dropped whole.
pub fn trailerBlockIsValid(list: hpack.HeaderList) bool {
    for (list.fields) |f| {
        if (f.name.len != 0 and f.name[0] == ':') return false;
        if (!regularFieldIsValid(f)) return false;
    }
    return true;
}

/// Connection-specific headers that must not cross the h1↔h2 boundary
/// (RFC 9113 §8.2.2).
pub fn isConnectionSpecific(name: []const u8) bool {
    const names = [_][]const u8{
        "connection", "transfer-encoding", "keep-alive", "proxy-connection", "upgrade",
    };
    for (names) |n| {
        if (std.ascii.eqlIgnoreCase(name, n)) return true;
    }
    return false;
}

/// `readVec` for a reader with only `stream` behind it. Zig 0.17's
/// `defaultReadVec` streams straight into the caller's slice whenever that
/// slice is at least the buffer's free tail, and nothing moves the unread
/// octets back to the front: once the buffer had been filled to its end,
/// every small `readSlice*` became its own `stream` call. Rebasing first
/// leaves the whole buffer free, so a small read refills it.
pub fn refillReadVec(r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
    const live = r.end - r.seek;
    @memmove(r.buffer[0..live], r.buffer[r.seek..r.end]);
    r.seek = 0;
    r.end = live;
    return std.Io.Reader.defaultReadVec(r, data);
}
