// SPDX-License-Identifier: MIT

//! What a server does with a request and its response between the framing of a
//! multiplexed protocol and the handler: the same for every such protocol.
//! `h2_server` is the first user.
//!
//! Most of this was written for HTTP/2 and moved here with its comments: section
//! numbers without a document are those of RFC 9113, and "frame", "window" and
//! "HPACK" there speak of what HTTP/2 does with a call.

const std = @import("std");
const builtin = @import("builtin");
const http = @import("root.zig");
const Server = @import("Server.zig");
const held = @import("held.zig");
const h1 = @import("h1.zig");
const hpack = @import("hpack.zig");
const gzip = @import("gzip.zig");
const zeroize = @import("zeroize.zig");
const priority = @import("priority.zig");
pub const LeftTunnel = @import("left_tunnel.zig").LeftTunnel;
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// The embedder's handle over one connection's detached streams. Over HTTP/2
/// without a dispatcher it is valid only inside `Options.on_detached_idle`
/// (nothing else runs on the connection while the hook does). Where handlers
/// run on other tasks (HTTP/2 with a dispatcher, HTTP/3) it comes with
/// `Options.on_detached` and may be used from any task, for as long as the
/// connection has a response whose `DetachedEvent.gone` has not returned. What a
/// protocol owes for that is at `Mux`.
///
/// Each call takes the connection's lock for a moment. **From `LeftTunnel.on_data`, which holds that lock**, it may
/// be used for responses of the same connection, without the embedder's own lock: who holds that one may be waiting
/// for the connection's. For those of another connection, or for anything that needs the embedder's lock, note the
/// octets there and publish them from another task: two connections whose `on_data` push to each other would wait
/// for each other for ever. Other hooks that run under the connection's lock (`stream_request`, `body_limits`,
/// `Dispatcher.spawn` and `finished`, `now`) call nothing of it.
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
    /// the stream is gone. Asking is all it does: a protocol that tells of room
    /// does so after a refused `push`, not after a small answer here.
    pub fn writable(d: Detached, id: u62) usize {
        return d.vtable.writable(d.ptr, id);
    }

    /// Stage `bytes` as DATA on detached stream `id` — all of it or none of
    /// it (`error.WouldBlock`). Staged, not flushed: call `flush` once the
    /// round of pushes is done. `error.StreamGone` means the stream is dead,
    /// or was never left open (`ResponseWriter.staysOpen`); call `close(id)`
    /// to retire it. `error.Overloaded`: not taken either, for a reason that no
    /// event tells the end of (more octets than the peer, or this side, may ever have
    /// room for at once; memory; nobody to send it): send less, try again later, or
    /// close the stream. `WouldBlock` has an event, but a peer may keep a stream
    /// without room for ever: a time limit for that is the embedder's.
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

/// What `Options.on_detached` is told of a response that stays open
/// (`ResponseWriter.detach`) beside handlers on other tasks, by the id of its
/// stream. Tags may be added: a `switch` over it in a program wants an `else`.
pub const DetachedEvent = union(enum) {
    /// `Detached.push` may be called for it, from any task. Its handler has
    /// returned.
    open: u62,
    /// It is over: ended by `Detached.close`, by the peer, or with the connection.
    /// Comes once for each `open`, after it, and is the last. A push may have found
    /// out before (`error.StreamGone`).
    gone: u62,
    /// A push said `error.WouldBlock`, and there is room now for as many octets as
    /// it had: push again. Once for that push, and for the latest one if several
    /// said it; a push of as much that succeeds meanwhile takes the event away.
    /// Another push may take the room first, but for one from inside the hook: until that returns the room is kept
    /// for this response. Only a refused `push` asks for it, not a
    /// `writable` that said little.
    room: u62,
};

/// What may still come of a request whose response is left open.
pub const Rest = struct {
    /// The peer has not ended it.
    incomplete: bool,
    /// Octets its body may still have by `Options.max_body_bytes`. Null: any.
    allowed: ?u64,
    /// Octets its declared `content-length` still has to bring. Null: none was
    /// declared.
    remaining: ?u64,
};

/// `Options.server_name` or `alt_svc` as it can go on the wire: without white
/// space around it. Null when nothing is left, or it holds CR, LF or NUL.
pub fn usableValue(given: ?[]const u8) ?[]const u8 {
    const value = std.mem.trim(u8, given orelse return null, " \t");
    return if (value.len != 0 and h1.isValidFieldValue(value)) value else null;
}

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
    /// A connection with tunnels that have no handler (`Server.LeftTunnel`)
    /// asks for one task more now and then, beside `max_concurrent_handlers`
    /// and from whatever task sends into a tunnel: it writes what they sent.
    /// Refused, such a send finds no room (`error.WouldBlock`). A connection with
    /// responses left open (`h2_server.Options.on_detached`) asks for the same
    /// one, from whatever task pushes or closes: refused, a push says
    /// `error.Overloaded`.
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
    /// Called once for every task that `spawn` took, on that task, when its
    /// handler is over and before the session starts the next ready stream in
    /// its place. That `spawn` comes out of `task.func` itself, so a dispatcher
    /// that counts what runs, to refuse at a limit, has to give the place back
    /// here: after `task.func` is too late, and the streams that waited for
    /// the place would be refused. The caller holds the session lock: do not
    /// wait, and do not call `spawn`.
    finished: ?*const fn (ctx: ?*anyopaque) void = null,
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

/// The limits of one request's body where they are not the connection's
/// (`Options.body_limits`). Every field is null by default: the connection's
/// value holds.
pub const BodyLimits = struct {
    /// `Limits.body_timeout` for this request, in nanoseconds. 0: no clock and no
    /// rate for its body, which may then stand still for as long as the
    /// connection lives and its handler waits (a conversation in both
    /// directions whose client is quiet for a while). Over HTTP/2 such a request
    /// is left out of `Waits.State.body` as well.
    ///
    /// As for the connection's, it is the clock of a body the server collects.
    /// A body that a handler reads (`stream_request`) has this clock only
    /// together with a rate, its own or the connection's: without one a value
    /// here does nothing for it, and its handler waits by the dispatcher's
    /// rules.
    timeout: ?u64 = null,
    /// `Limits.body_rate` for this request, in octets a second. 0: no rate. A
    /// body the server collects is then late after a `timeout` without an
    /// octet; one that a handler reads has no clock at all, also on a
    /// connection that has a rate.
    rate: ?u32 = null,
    /// `Options.max_body_bytes` for this request, in octets.
    /// `std.math.maxInt(u64)`: no limit. Held to a `content-length` when the
    /// head is taken in (413 before a body octet is kept, and only that
    /// stream ends), and to the octets as they arrive, as the connection's is.
    ///
    /// For a body the server collects (not `stream_request`) the sum over the
    /// connection still counts where the connection has a limit, against the
    /// larger of this and the connection's
    /// value: a collected body of a route with a larger limit can so put the
    /// bodies of other requests on its connection over theirs while it is
    /// held. Read a large body as it arrives (`stream_request`), where every
    /// request has its own count.
    max_bytes: ?u64 = null,
};

/// Asked once for a request that may bring a body, with `Options.context`,
/// when its head is decoded and before a body octet is looked at
/// (`Options.body_limits`). Runs with the session's lock held: a decision on
/// the fields, quick, and nothing that takes the lock.
pub const BodyLimitsFn = *const fn (?*anyopaque, RequestPreview) BodyLimits;

/// A decoded HEADERS block that asks for `CONNECT`.
pub fn isConnectFields(fields: []const hpack.Field) bool {
    for (fields) |f| {
        if (std.mem.eql(u8, f.name, ":method")) return std.mem.eql(u8, f.value, "CONNECT");
        if (f.name.len == 0 or f.name[0] != ':') return false;
    }
    return false;
}

/// A decoded HEADERS block with `:protocol` in it: an extended CONNECT (RFC
/// 8441 §4, RFC 9220 §3), or something malformed that looks like one.
fn namesProtocol(fields: []const hpack.Field) bool {
    for (fields) |f| {
        if (std.mem.eql(u8, f.name, ":protocol")) return true;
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
    /// pseudo-headers come first (§8.3). Empty for a request over HTTP/1.1,
    /// which has none: `get`, `method` and `path` read `first` there.
    fields: []const hpack.Field = &.{},
    /// A request over HTTP/1.1 (`Server.StreamOptions.body_limits`).
    first: ?Head1 = null,

    /// The head of a request over HTTP/1.1, parsed and past the checks of its
    /// framing.
    pub const Head1 = struct {
        head: *const h1.RequestHead,
        /// The target in origin form, as sent: of an absolute form what
        /// follows the authority, "" for a CONNECT's authority.
        target: []const u8,
        /// Its path as the handler will have it (`Request.path`): without the
        /// query and with dot segments removed.
        path: []const u8,
        tls: bool = false,
    };

    /// First value of `name` (exact match — h2 field names are lowercase
    /// on the wire, so pass them that way), or null.
    ///
    /// Over HTTP/1.1 the same names answer, whatever case the client wrote its
    /// fields in: `:method`, `:path` (the target), `:authority` (the host) and
    /// `:scheme` from the request line and the connection, the rest from the
    /// header fields.
    pub fn get(p: RequestPreview, name: []const u8) ?[]const u8 {
        if (p.first) |one| {
            if (std.mem.eql(u8, name, ":method")) return one.head.method;
            if (std.mem.eql(u8, name, ":path")) return one.target;
            if (std.mem.eql(u8, name, ":authority")) return one.head.host;
            if (std.mem.eql(u8, name, ":scheme")) return if (one.tls) "https" else "http";
            // No field of a head that was parsed has a name with a colon.
            return one.head.header(name);
        }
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

    /// `:path` up to the '?' ("" when absent), as sent. Over HTTP/1.1 the
    /// path the handler is routed on, which has its dot segments removed.
    pub fn path(p: RequestPreview) []const u8 {
        if (p.first) |one| return one.path;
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
    /// Frames are staged under it: encoding a field section and appending it to
    /// `wire` in one section keeps the HPACK dynamic table in step with the
    /// bytes the peer sees (invariant 1), and makes `wire` FIFO for every
    /// producer (invariant 2).
    ///
    /// **Deliberately outside the lock:** the handler body (the entire
    /// point), `in.peekGreedy` in `pump` (so a running handler never blocks
    /// the reading side), `Writer.writeAll` out of `StreamBody`
    /// (it re-enters `Framer`, which locks for itself), and the socket write
    /// (`leave`): a peer that takes nothing for a while stops whoever writes,
    /// never the task that reads what the peer sends meanwhile.
    mu: std.atomic.Mutex = .unlocked,
    /// `opts.dispatcher != null`, hoisted: when false every `lock`/`unlock`
    /// is a no-op and the sequential path is exactly what it always was.
    threaded: bool = false,
    /// Handlers dispatched and not yet retired on THIS connection.
    inflight: u32 = 0,
    /// Called by `unlock` in place of `release`, with the lock held: sends what
    /// the section staged and lets go of the lock. For a session whose
    /// handlers write the transport themselves (HTTP/2). Null: nothing to do.
    leave: ?*const fn (g: *Gate) void = null,
    /// Tasks inside `leave` with the lock let go. The session has to outlive
    /// them as it does the handlers (`waitIdle`).
    leaving: u32 = 0,
    /// A worker returned `.close`: stop dispatching and end the connection
    /// once the last handler is off it.
    closing: bool = false,
    /// The connection task has left `run` and is waiting for handlers to
    /// drain. Read without the lock by the two wait loops, which must not
    /// keep waiting for a peer nobody is reading from any more.
    gone: std.atomic.Value(bool) = .init(false),
    /// `Mux.begin` ran: a first request was admitted.
    begun: bool = false,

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
    /// Requests with `Job.tunnel` in `jobs`. Changed by whoever changes `jobs`,
    /// under the lock.
    tunnels: u32 = 0,
    /// Requests with `Job.left` in `jobs`, under the lock as well.
    left: u32 = 0,
    /// The peer said which responses it wants first (RFC 9218): they are started
    /// and their DATA is sent in the order of `Job.rank`. False costs nothing.
    ordered: bool = false,
    /// Handlers that wait for a response of a better rank.
    yielding: u32 = 0,
    /// Turns of incremental responses, counted.
    turns: u64 = 0,
    /// The thread that is in `LeftTunnel.on_data`, with the lock held; 0: none.
    hooked: std.atomic.Value(std.Thread.Id) = .init(0),
    /// Handlers that wait for the peer: for octets of their request's body, and
    /// for credit. Counted only for a session that asks (`wantsWaits`).
    awaiting_body: u32 = 0,
    awaiting_credit: u32 = 0,

    pub fn init(dispatcher: ?Dispatcher) Gate {
        const d = dispatcher orelse return .{};
        return .{ .threaded = true, .io = d.io, .stall_ms = d.stall_timeout_ms };
    }

    /// Take `mu` (no-op on the sequential path). Yield-spin: a plain
    /// `spinLoopHint` spin could starve the holder on a busy core — same shape
    /// as `h2_upstream.lockBlocking`. With `Dispatcher.io` a contended lock
    /// parks instead (`io_mu`), which is what fibers of one thread need.
    pub fn lock(g: *Gate) void {
        if (!g.threaded) return;
        if (g.io) |io| return g.io_mu.lockUncancelable(io);
        while (!g.mu.tryLock()) std.Thread.yield() catch std.atomic.spinLoopHint();
    }

    pub fn unlock(g: *Gate) void {
        if (!g.threaded) return;
        if (g.leave) |leave| return leave(g);
        g.release();
    }

    /// The caller is inside `LeftTunnel.on_data` of this connection, so the lock is his already. Asked without the
    /// lock: whoever else is in there has another id, and his own a thread reads as it wrote it. (Tasks that share a
    /// thread have one id. `on_data` waits for nothing, so none of the others runs meanwhile, but in `Dispatcher.spawn`,
    /// for which a session takes the id out.)
    pub fn inOnData(g: *const Gate) bool {
        if (builtin.single_threaded) return false;
        return g.hooked.load(.monotonic) == std.Thread.getCurrentId();
    }

    /// Somebody has the lock; on the sequential path, where there is none, always. For the assertion of a
    /// function that is called with it: a caller that came without is seen by every test that passes there,
    /// not only by one that loses the race.
    pub fn held(g: *const Gate) bool {
        if (!g.threaded) return true;
        if (g.io != null) return g.io_mu.state.load(.monotonic) != .unlocked;
        return @atomicLoad(std.atomic.Mutex, &g.mu, .monotonic) == .locked;
    }

    /// Let go of the lock and do nothing else.
    pub fn release(g: *Gate) void {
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
        /// False: this wait has no end of its own.
        bounded: bool = true,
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
        if (if (stall.bounded) g.stall_ms else null) |ms| {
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
        g.release();
        defer {
            g.lock();
            g.parked -= 1;
            g.release();
        }
        // Returns at once when `progress` already moved past `seen`; a
        // spurious or timed-out wake just sends the caller round its loop,
        // which re-checks its condition and comes back here (where the
        // deadline is checked first).
        try fio.futexWaitTimeout(u32, &g.progress.raw, seen, timeout);
        if (g.gone.load(.acquire)) return error.Closed;
    }

    /// The awake clock `waitUntil` reads, `ms` from now.
    pub fn deadlineIn(g: *const Gate, ms: u32) std.Io.Timestamp {
        const now = std.Io.Clock.awake.now(g.io orelse futexIo()).nanoseconds;
        return .{ .nanoseconds = now + @as(i96, ms) * std.time.ns_per_ms };
    }

    /// `wait` with an end of the caller's choosing, for a wait that is the caller's own affair and
    /// not a peer that stalls (a datagram that may never come): `error.Timeout` once `deadline`
    /// (`deadlineIn`) has passed, also when it had passed before the call. `stall` does not bound it.
    /// Like `wait` it may return for nothing, and the caller looks again. **Must not be called
    /// holding the lock.**
    pub fn waitUntil(g: *Gate, seen: u32, deadline: std.Io.Timestamp) error{ Closed, Canceled, Timeout }!void {
        const timeout: std.Io.Timeout = .{ .deadline = .{ .raw = deadline, .clock = .awake } };
        if (g.io) |io| {
            g.io_mu.lockUncancelable(io);
            defer g.io_mu.unlock(io);
            while (g.progress.load(.monotonic) == seen and !g.gone.load(.acquire))
                try g.moved.waitTimeout(io, &g.io_mu, timeout);
            if (g.gone.load(.acquire)) return error.Closed;
            return;
        }
        if (g.gone.load(.acquire)) return error.Closed;
        const fio = futexIo();
        if (std.Io.Clock.awake.now(fio).nanoseconds >= deadline.nanoseconds) return error.Timeout;
        g.lock();
        g.parked += 1;
        g.release();
        defer {
            g.lock();
            g.parked -= 1;
            g.release();
        }
        // A wake that timed out returns as any other: the caller comes back, and the deadline is
        // looked at first.
        try fio.futexWaitTimeout(u32, &g.progress.raw, seen, timeout);
        if (g.gone.load(.acquire)) return error.Closed;
    }

    /// Wait until no handler runs or sends. **Caller holds the lock**; it is released
    /// while waiting. Parks like `wait` (a retiring handler announces),
    /// uncancelable: the session must not be freed under a handler still
    /// running on it.
    pub fn waitIdle(g: *Gate) void {
        if (g.io) |io| {
            while (g.inflight + g.leaving != 0) g.moved.waitUncancelable(io, &g.io_mu);
            return;
        }
        g.parked += 1;
        while (g.inflight + g.leaving != 0) {
            const seen = g.ticket();
            g.release();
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
    /// Received DATA octets that no handler has taken yet. Exactly one place
    /// decrements it (`credit`), so credit can be returned neither twice nor
    /// never, whichever policy applies.
    owed: usize = 0,
    /// Stream-level credit already taken off `owed` but not yet sent
    /// (coalesced, `Session.shouldSendCredit`).
    unsent: usize = 0,
    /// END_STREAM seen — the request is complete (body *and* trailers).
    complete: bool = false,
    /// Body crossed `max_body_bytes` (or memory ran out) → 413 + close.
    /// Buffered surface only; the streaming one enforces the cap as it reads.
    over_cap: bool = false,
    /// Its head declares more octets than its limit allows (`bodyCap`): it is
    /// answered 413 before a body octet is kept or a handler runs, and only its
    /// stream ends (`stopReading`, unless its end came first). Its octets are
    /// dropped uncounted, so it is never short or long by them; a head that is
    /// malformed is reset as any other. Set with `over_cap`, on either surface.
    too_long: bool = false,
    /// `over_cap` for want of memory, not for what the client sent.
    no_memory: bool = false,
    /// The request was refused for what the client sent, and `Options.on_error`
    /// hears so (`refused`): what else is wrong with it, and what its handler's
    /// read of the body fails with for that, is no second report.
    reported: bool = false,
    /// `Options.stream_request` said yes: dispatch at HEADERS, hand the
    /// handler an incremental body reader, replenish on consumption.
    streaming: bool = false,
    /// The request names a `:protocol`: its octets are no body but one direction
    /// of a tunnel, once the handler accepts it. No trailers, no body cap. Of a
    /// CONNECT without one: its 2xx head is out (`Framer.sendHead`).
    tunnel: bool = false,
    /// `Server.Upgraded.shutdown`: the handler's reads end.
    cut: bool = false,
    /// `Admission.early_data`.
    early_data: bool = false,
    /// The handler is running against this job right now, or it has left its
    /// tunnel to the connection: `left` is in the handler's place then, and
    /// what may not touch the job of a handler may not touch this one.
    dispatched: bool = false,
    /// `Server.Upgraded.leave`: who hears the octets of this tunnel.
    left: ?*LeftTunnel = null,
    /// With `left`: the handler has returned.
    returned: bool = false,
    /// The stream died under us while it was being served (peer RST_STREAM,
    /// or a stream-scoped violation we recovered from). The job survives
    /// until the handler returns — `serveJob` holds slices into it — so the
    /// reader and the response framer poll this instead.
    rst: bool = false,
    /// A `PeerWatch` / `Hold` of the handler running this job (dispatcher
    /// only), fired when `rst` is set or the connection ends. Set and
    /// cleared under the session lock, fired under it.
    watcher: ?*held.Watcher = null,
    /// The owner's clock of this request, if it keeps one: when it was started,
    /// and the count of what restarts it as it was then. The core leaves both
    /// alone.
    since: ?u64 = null,
    mark: u32 = 0,
    /// The clock of a body its session waits for (`h2_server.Limits.body_rate`),
    /// the session's as well: octets that arrived, and how many of them had when
    /// the window began; how long the clock has run in the window, and since when
    /// it runs, null while it stands.
    arrived: u64 = 0,
    base: u64 = 0,
    /// Of `arrived`, those of a frame of this stream that is not whole yet
    /// (HTTP/2).
    begun: usize = 0,
    waited: u64 = 0,
    runs: ?u64 = null,
    /// Its handler waits for octets of the body. Set only for a session with
    /// `awaitsBody`.
    reads: bool = false,
    /// What `Options.body_limits` said of this request. The session's clocks
    /// read `timeout` and `rate`, the code here `max_bytes`.
    limits: BodyLimits = .{},
    /// Octets a declared `content-length` still has to bring (§8.1.1), counted
    /// as they arrive. Null: none was declared, or the body is collected, whose
    /// total `checkHead` compares.
    remaining: ?u64 = null,
    /// Its place in the order, when `Gate.ordered`. The session's to set.
    priority: priority.Priority = .{},
    turn: u64 = 0,
    /// Its handler is in a write and has octets left for the stream.
    wants: bool = false,

    /// The most octets its body may have: its own limit, else `connection`'s
    /// (`Options.max_body_bytes`). Null: none.
    pub fn bodyCap(job: *const Job, connection: ?u64) ?u64 {
        const cap = job.limits.max_bytes orelse return connection;
        return if (cap == std.math.maxInt(u64)) null else cap;
    }

    /// `Options.body_limits` took its body out of every clock: nobody is to
    /// count the wait for it.
    pub fn bodyUntimed(job: *const Job) bool {
        return if (job.limits.timeout) |t| t == 0 else false;
    }

    pub fn rank(job: *const Job) priority.Rank {
        return .{ .priority = job.priority, .turn = job.turn };
    }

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
        @memmove(job.body.items[0..rest], job.body.items[job.read_pos..len]);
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
    /// The `:protocol` of an extended CONNECT. `method` is then `.get`: that is
    /// what the same request is over HTTP/1.1 (RFC 6455 §4.1), so routes and
    /// rules by method hold for it on every protocol.
    connect_protocol: ?[]const u8 = null,
};

/// The rules a decoded request head is held to before a handler runs, whatever
/// framed it. `.malformed`: no request, the stream is given up; `.status`: a
/// request that is answered without a handler.
pub fn checkHead(arena: Allocator, fields: []const hpack.Field, opts: struct {
    allow_connect: bool,
    /// Take an extended CONNECT for `websocket`.
    websocket: bool = false,
    /// Further `:protocol` names to take, each as `websocket` is taken; one in neither is answered 501. Without
    /// this and without `websocket`, `:protocol` is an unknown pseudo-header. Compared without regard to case,
    /// as protocol names of `Upgrade` are (RFC 9110 §7.8, which RFC 8441 and RFC 9220 take them from).
    connect_protocols: []const []const u8 = &.{},
    /// `Content-Encoding: gzip` is decoded here; false refuses it.
    decode_gzip: bool,
    /// Octets of the whole body; null while it is still arriving.
    body_len: ?usize,
    /// RFC 9114 §4.3.1: an http(s) request names its authority, and it is not
    /// empty. HTTP/2 serves one without.
    needs_authority: bool,
    /// The session has held these fields to the rules of octets already (its `fields_checked`), and they are
    /// not applied again: a regular name is a lowercase token, a value has no control octet and no whitespace
    /// at its ends, no field is connection-specific, `te` says `trailers`; `:method`, `:scheme` and `:protocol`
    /// are tokens and `:path` is a request target (`h1.isValidRequestTarget`). What the head is made of, a
    /// `host`, an authority and a `content-length` are looked at in any case.
    fields_checked: bool = false,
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
    // With `opts.fields_checked` the session has applied them where it
    // decoded the fields, and only `h1.isValidHost` is applied here.
    var method_tok: ?[]const u8 = null;
    var path_full: ?[]const u8 = null;
    var scheme: ?[]const u8 = null;
    var authority: ?[]const u8 = null;
    var protocol: ?[]const u8 = null;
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
            else if ((opts.websocket or opts.connect_protocols.len != 0) and std.mem.eql(u8, f.name, ":protocol"))
                &protocol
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
            if (!opts.fields_checked) {
                // §8.2.1: a regular field name is a lowercase token, its
                // value carries no CR/LF/NUL/control byte and does not
                // start or end with whitespace.
                if (!regularFieldIsValid(f)) malformed = true;
                // §8.2.2: connection-specific headers are malformed;
                // `te` is allowed only as exactly "trailers".
                if (isConnectionSpecific(f.name)) malformed = true;
                if (std.mem.eql(u8, f.name, "te") and
                    !std.mem.eql(u8, f.value, "trailers")) malformed = true;
            }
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
    if (!opts.fields_checked) {
        if (method_tok) |m| if (!h1.isToken(m)) {
            malformed = true;
        };
        if (path_full) |p| if (!h1.isValidRequestTarget(p)) {
            malformed = true;
        };
        if (scheme) |sc| if (!h1.isToken(sc)) {
            malformed = true;
        };
        if (protocol) |p| if (!h1.isToken(p)) {
            malformed = true;
        };
    }
    if (authority) |a| if (!h1.isValidHost(a)) {
        malformed = true;
    };
    if (malformed) return .malformed;
    // Every token reaches the handler, as on h1 — except CONNECT, which
    // on h2 (RFC 9113 §8.5) turns the stream into a tunnel this server
    // does not provide.
    var method_token = method_tok.?;
    var method = http.Method.fromToken(method_token);
    if (protocol) |p| {
        // RFC 8441 §4: with CONNECT only, and then `:scheme`, `:path` and the
        // authority say what they say for a GET.
        if (method != .connect or scheme == null or path_full == null or authority == null or authority.?.len == 0) return .malformed;
        if (!takenProtocol(p, opts.websocket, opts.connect_protocols)) return .{ .status = 501 };
        method = .get;
        method_token = method.token();
    }
    const is_connect = method == .connect;
    if (is_connect) {
        if (!opts.allow_connect) return .{ .status = 501 };
        // §8.5: :scheme and :path MUST be omitted, :authority is the target.
        if (scheme != null or path_full != null or authority == null) return .malformed;
    } else
    // §8.3.1: GET-family requests need :scheme and a non-empty :path.
    if (scheme == null or path_full == null or path_full.?.len == 0)
        return .malformed;
    if (opts.needs_authority and authority == null) {
        for ([_][]const u8{ "http", "https" }) |sc|
            if (std.ascii.eqlIgnoreCase(scheme.?, sc)) return .malformed;
    }
    // §8.1.1: a content-length must match the actual DATA total. A streamed
    // body has none yet: `takeBody` and `takeEnd` hold it to the same rule as
    // it arrives.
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

    // What a tunnel carries is no content (RFC 9110 §9.3.6): it is not decoded. An extended CONNECT is a GET by now.
    return .{ .ok = .{
        .method_token = method_token,
        .method = method,
        .target = target,
        .path = path,
        .query = query,
        .authority = authority,
        .content_length = if (protocol == null) content_length else null,
        .gzip = decode_gzip and !is_connect and protocol == null,
        .connect_protocol = protocol,
    } };
}

/// What was wrong with a head that `checkHead`, or the session before it, did
/// not take, by name (`Server.ErrorKind.request_refused`). It looks at the
/// fields once more, which only a refused request pays. A head with several
/// faults has the name of one of them.
pub fn headFault(fields: []const hpack.Field, opts: struct {
    /// What `checkHead` answers with; null: `.malformed`.
    status: ?u16 = null,
    /// As `checkHead` was given them.
    needs_authority: bool,
    body_len: ?usize = null,
    /// An extended CONNECT is taken, for some protocol.
    extended_connect: bool,
}) Server.RefusedError {
    var method: []const u8 = "";
    var target: ?[]const u8 = null;
    var scheme: []const u8 = "";
    var authority: ?[]const u8 = null;
    var host: ?[]const u8 = null;
    var length: ?u64 = null;
    var extended = false;
    for (fields) |f| {
        if (std.mem.eql(u8, f.name, ":method")) method = f.value;
        if (std.mem.eql(u8, f.name, ":path")) target = f.value;
        if (std.mem.eql(u8, f.name, ":scheme")) scheme = f.value;
        if (std.mem.eql(u8, f.name, ":authority")) authority = f.value;
        if (std.mem.eql(u8, f.name, ":protocol")) extended = true;
        if (std.mem.eql(u8, f.name, "host")) host = f.value;
        if (std.mem.eql(u8, f.name, "content-length")) length = h1.parseContentLengthStrict(f.value) catch null;
    }
    // An extended one has the target of a GET.
    const connect = !extended and std.mem.eql(u8, method, "CONNECT");
    if (opts.status) |status| switch (status) {
        414 => return error.TargetTooLong,
        415 => return error.UnsupportedContentEncoding,
        501 => return if (extended) error.UnsupportedConnectProtocol else error.TunnelNotServed,
        else => {},
    };
    if (extended and !opts.extended_connect) return error.UnsupportedConnectProtocol;
    if (authority) |a| if (host) |h| if (!std.ascii.eqlIgnoreCase(a, h)) return error.HostMismatch;
    if (!connect) if (target) |t| if (t.len != 0) {
        const any = std.mem.eql(u8, t, "*");
        if (if (any) !std.mem.eql(u8, method, "OPTIONS") else t[0] != '/') return error.BadTarget;
        if (opts.status != null) return error.ForbiddenPath;
        const web = std.ascii.eqlIgnoreCase(scheme, "http") or std.ascii.eqlIgnoreCase(scheme, "https");
        if (opts.needs_authority and web and authority == null and host == null) return error.MissingHost;
    };
    if (opts.body_len) |len| if (length) |n| if (n != len) return error.BodyLengthMismatch;
    return error.MalformedHead;
}

fn takenProtocol(p: []const u8, websocket: bool, named: []const []const u8) bool {
    if (websocket and std.ascii.eqlIgnoreCase(p, "websocket")) return true;
    for (named) |n| if (std.ascii.eqlIgnoreCase(p, n)) return true;
    return false;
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

/// Whether a decoded trailer section keeps to RFC 9113: no pseudo-header field
/// (§8.1), every field §8.2.1-valid, none connection-specific and no TE, which
/// §8.2.2 has in a request head only. With one that does not, the request is
/// malformed.
pub fn trailerBlockIsValid(list: hpack.HeaderList) bool {
    for (list.fields) |f| {
        if (f.name.len != 0 and f.name[0] == ':') return false;
        if (!regularFieldIsValid(f)) return false;
        if (isConnectionSpecific(f.name) or std.ascii.eqlIgnoreCase(f.name, "te")) return false;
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

/// The requests of a connection by stream, in the order they arrived.
pub fn Jobs(comptime StreamId: type) type {
    return std.AutoArrayHashMapUnmanaged(StreamId, Job);
}

/// What the framing knows of a request besides its fields.
pub const Admission = struct {
    /// The request ended with its head: neither body nor trailers follow.
    complete: bool,
    /// `Server.Request.early_data`.
    early_data: bool = false,
};

/// The options that mean the same over every protocol. The options of a
/// protocol have each of these fields, of the same type; what they do is
/// written at `h2_server.Options`.
pub const Options = struct {
    handler: Server.Handler,
    context: ?*anyopaque = null,
    server_name: ?[]const u8 = null,
    alt_svc: ?[]const u8 = null,
    error_headers: []const http.Header = &.{},
    now: ?Server.StreamOptions.Now = null,
    peer: ?std.Io.net.IpAddress = null,
    is_tls: bool = false,
    max_body_bytes: ?u64 = 1 << 20,
    response_buffer_size: usize = 4 * 1024,
    compression: ?gzip.Compression = null,
    gzip_scratch: ?*gzip.Scratch = null,
    encoder_provider: ?Server.EncoderProvider = null,
    max_decompressed_request_bytes: u64 = 0,
    verify_inbound_trailer: bool = false,
    on_conn_state: ?Server.ConnStateFn = null,
    on_conn_state_ctx: ?*anyopaque = null,
    on_error: ?Server.ErrorFn = null,
    on_error_ctx: ?*anyopaque = null,
    stream_request: ?StreamRequestFn = null,
    body_limits: ?BodyLimitsFn = null,
    allow_connect: bool = false,
    websocket: bool = false,
    /// `checkHead.connect_protocols`: extended CONNECT of these names too. Borrowed for the connection. A session
    /// whose options have no such field takes none.
    connect_protocols: []const []const u8 = &.{},
    dispatcher: ?Dispatcher = null,
};

/// Says what a session lacks, or has in another shape, by name, instead of
/// leaving it to the line in the core that trips over it.
fn checkTransport(comptime S: type) void {
    const who = "mux: " ++ @typeName(S);
    for (.{ "StreamId", "protocol", "inline_handlers" }) |n|
        if (!@hasDecl(S, n)) @compileError(who ++ " has no `pub const " ++ n ++ "`");
    const id = @typeInfo(S.StreamId);
    if (id != .int or id.int.signedness != .unsigned or id.int.bits > 62)
        @compileError(who ++ ".StreamId is " ++ @typeName(S.StreamId) ++ ", not an unsigned integer of at most 62 bits");
    for (.{
        .{ "gpa", Allocator },
        .{ "gate", Gate },
        .{ "jobs", Jobs(S.StreamId) },
        .{ "req_index", u32 },
    }) |f| checkField(who, S, f[0], f[1]);
    if (!@hasField(S, "opts")) @compileError(who ++ " has no field `opts`");
    for (@typeInfo(Options).@"struct".field_names) |n| {
        // One a session may leave out: it takes "websocket" at most then.
        if (std.mem.eql(u8, n, "connect_protocols") and !@hasField(@FieldType(S, "opts"), n)) continue;
        checkField(who ++ ".opts", @FieldType(S, "opts"), n, @FieldType(Options, n));
    }
    const Id = S.StreamId;
    for (.{
        .{ "sendFields", fn (*S, Id, []const hpack.Field, bool) Sent },
        .{ "sendInterim", fn (*S, Id, []const hpack.Field) Sent },
        .{ "sendData", fn (*S, Id, []const u8, bool) Taken },
        .{ "sendEnd", fn (*S, Id) Sent },
        .{ "sendAnswer", fn (*S, Id, []const hpack.Field, []const u8) Disposition },
        .{ "abort", fn (*S, Id, Abort) Disposition },
        .{ "stopReading", fn (*S, Id) void },
        .{ "tunnelOpened", fn (*S, Id) void },
        .{ "overCap", fn (*S, Id) Disposition },
        .{ "credit", fn (*S, Id, usize) void },
        .{ "released", fn (*S, usize) void },
        .{ "refuse", fn (*S, Id) void },
        .{ "goAway", fn (*S) void },
        .{ "wakeOwner", fn (*S) void },
        .{ "countRequest", fn (*S) void },
        .{ "publishIdle", fn (*S) void },
        .{ "server", fn (*S) ?*Server },
        .{ "canDetach", fn (*const S) bool },
        .{ "detach", fn (*S, Id, Rest) bool },
    }) |f| checkFn(who, S, f[0], f[1]);
    if (S.inline_handlers) {
        checkFn(who, S, "pump", fn (*S) error{Closed}!void);
        checkFn(who, S, "sendStaged", fn (*S) Writer.Error!void);
    }
    if (@hasDecl(S, "stageLeft") or @hasDecl(S, "unlockLeft")) {
        checkFn(who, S, "stageLeft", fn (*S, Id, []const u8) LeftTunnel.SendError!void);
        checkFn(who, S, "unlockLeft", fn (*S) void);
    }
    if (@hasDecl(S, "tellDetached")) checkFn(who, S, "tellDetached", fn (*S) void);
}

fn checkField(comptime who: []const u8, comptime S: type, comptime name: []const u8, comptime T: type) void {
    if (!@hasField(S, name)) @compileError(who ++ " has no field `" ++ name ++ ": " ++ @typeName(T) ++ "`");
    if (@FieldType(S, name) != T)
        @compileError(who ++ "." ++ name ++ " is " ++ @typeName(@FieldType(S, name)) ++ ", not " ++ @typeName(T));
}

fn checkFn(comptime who: []const u8, comptime S: type, comptime name: []const u8, comptime T: type) void {
    if (!@hasDecl(S, name)) @compileError(who ++ " has no `pub fn " ++ name ++ "`: " ++ @typeName(T));
    if (@TypeOf(@field(S, name)) != T)
        @compileError(who ++ "." ++ name ++ " is " ++ @typeName(@TypeOf(@field(S, name))) ++ ", not " ++ @typeName(T));
}

/// Everything between "a field section arrived" and "octets of the response go
/// out" that does not depend on the protocol: the pseudo-header rules, the
/// limits, the handler, the response as fields and body octets, and the
/// handlers running beside the connection. `Session` is one connection of a
/// protocol, HTTP/2 or HTTP/3, and does the framing.
///
/// This is a seam for protocol modules. An application uses `Server`.
///
/// ## Who runs what
///
/// The **owner** is the task that reads the connection. It calls `admit`,
/// `takeTrailers`, `takeBody`, `takeEnd`, `dropJob`, `dispatchReady` and, when it leaves,
/// `drain`. Without a dispatcher it also runs the handlers (`takeReady`,
/// `serveJob`, `finishJob`), and only then may `Session.pump` be called.
/// With one, handlers run on other tasks. **A call may block the task of a
/// handler, never the owner's**: every wait for the peer is in `Gate.wait`,
/// and only a handler gets there.
///
/// What the owner does, with the gate held, when something arrives:
///   * a head: `admit`. On an error it still owns the fields, and turns the
///     request away;
///   * body octets: add them to `Job.owed`; for a job that is not `streaming`
///     call `credit` at once (nobody else will); then `takeBody`;
///   * trailers: `takeTrailers`; the end of the request: `takeEnd`;
///   * if one of these three says false, the request is malformed: `abort` with
///     `.malformed`, then `dropJob`;
///   * a stream the peer gave up: `dropJob`. One the owner gives up: `abort`,
///     then `dropJob`, which puts nothing on the wire;
///   * then `gate.announce`, and `dispatchReady`.
///
/// The owner also bounds how many requests are open at once (HTTP/2:
/// `Limits.max_concurrent_streams`). Nothing here does, and `takeBody` walks
/// all of `jobs` to hold the buffered bodies to `Options.max_body_bytes`.
///
/// What `credit` returns it takes off `Job.owed`, so that every received octet
/// is given back exactly once, by `credit` or by `released`.
///
/// ## The lock
///
/// `Session.gate` guards `jobs` and everything the functions below touch. The
/// code here takes it, calls the function, and lets it go. A function of
/// `Session` therefore
///   * is called **with the gate held**, except `pump`, `canDetach` and
///     `server`. The last two answer from what does not change while handlers
///     run, or from what may be read without the gate;
///   * may copy a bounded number of octets and write what it has. It must not
///     wait for the peer's credit, wait on the gate, or call a handler or a
///     hook. A session that writes its transport from the tasks of handlers does
///     it in `Gate.leave`, when the code here lets the gate go (HTTP/2);
///   * must not call back into this code, except `removeJob` from `refuse`.
///
/// `Options.on_error`, `on_conn_state` and the handler run without the gate.
/// Four hooks run with it, so they must be quick and never take it:
/// `stream_request` and `body_limits`, which are decisions on the fields; `Watcher.fire` of a
/// `PeerWatch` or `Hold`, which sets a flag and wakes; and `Options.now`, when
/// the server answers by itself (for a handler's response it runs without).
///
/// ## Who wakes the owner
///
/// `wakeOwner` says one thing, that a handler ended the connection. An owner
/// that sleeps while handlers stage octets, credit, resets or refusals for it
/// has to be woken by the session itself, in the functions that stage them:
/// `sendFields`, `sendData`, `sendEnd`, `sendAnswer`, `abort`, `stopReading`,
/// `credit`, `released` and `refuse` are all called on the task of a handler.
/// HTTP/2 writes its socket as such a task leaves the gate and needs no wake.
///
/// ## The end of a connection
///
/// A response can end it: a handler that asks for `Connection: close`, an
/// `overCap` or a send that says so. `gate.closing` is then set, `wakeOwner`
/// called, and every request that has no handler goes through `refuse` (not
/// over HTTP/2, whose owner drops the connection). Handlers that run go on. An
/// owner that sees `gate.closing` admits nothing more (`dispatchReady` refuses
/// what it still does) and ends the connection once `gate.inflight` is 0, with
/// `drain` as always.
///
/// ## Who wakes a waiting handler
///
/// A handler in `Gate.wait` looks again at its stream after every
/// `gate.announce`. The owner calls it, with the gate held, after
///   * body octets, trailers or the end of a request (`takeBody`, …);
///   * new credit for sending;
///   * a stream given up: `dropJob(id)` first, then `announce`. The handler's
///     next read fails, and no more octets of its response are offered to
///     `sendData`;
///   * the end of the connection: `drain`, which announces by itself, makes
///     every wait return `error.Closed`, and returns once no handler runs.
/// Nothing else ends a wait but the handler's own cancelation and
/// `Dispatcher.stall_timeout_ms`.
///
/// ## What `Session` has to have
///
/// Fields: `gpa: Allocator`, `gate: Gate`, `jobs: Jobs(StreamId)`,
/// `req_index: u32`, and `opts` with the fields of the shared options
/// (`h2_server.Options`). The first `admit` clears a `server_name` or `alt_svc`
/// that cannot go on the wire.
///
/// Constants: `StreamId`, an unsigned integer of at most 62 bits, and
/// `protocol: Server.Request.Protocol`; `inline_handlers: bool`. False: the
/// session has no `pump`, handlers never run on the owner's task, and
/// `Options.dispatcher` is not optional. The first `admit` asserts it, so refuse
/// such options where the connection is made. Optional `fields_checked: bool`.
/// True: every head given to `admit` has passed the session's own check of its
/// octets, which is at least as strict as what `checkHead.fields_checked` leaves
/// out, so the fields are not scanned a second time. A session that says so
/// without it lets a CR or LF of a value into the block a handler reads.
///
/// Functions. After the end of a stream or an `abort`, a call for it is
/// allowed and does nothing (`.gone`, `.keep`); the same for the connection.
/// `sendFields`, `sendEnd` and `sendAnswer` do not wait, so they are called for
/// a job that was given up too: whether its stream still takes them is for the
/// session to say, which has aborted it or heard of its reset.
///
/// | function | what it does |
/// |---|---|
/// | `sendFields` | a head or trailer section, whole or not at all. Copies `fields`. `.gone`: the stream takes nothing more, `.closed`: the connection |
/// | `sendData` | takes a part of the octets, or answers `.none`; then the handler waits and offers the rest again. `end` counts once the last octet is taken. A short count is no error |
/// | `sendEnd` | the end of a response whose octets are all taken |
/// | `sendAnswer` | a short answer of the server's own, whole: the head, the text, the end. With an empty text (the answer to HEAD) the head carries the end itself (HTTP/2: END_STREAM on HEADERS, no DATA frame). With no room for all of it: `abort` |
/// | `abort` | gives the stream up, with the code the protocol has for the reason. Octets taken before it and not sent yet may be lost. A stream whose response is complete and whose request still arrives has nothing to give up: the code, if one goes out, is `stopReading`'s. A closed stream gets nothing |
/// | `stopReading` | the handler is done, the request still arrives: tell the peer to stop, without an error |
/// | `tunnelOpened` | the handler accepted a CONNECT, extended or not: the stream stays open for as long as the handler runs, and may be quiet or slow without harm to the others |
/// | `overCap` | the 413 for a body over the cap is out: end what must end, the connection or only the reading |
/// | `credit` | the handler took so many octets of a stream; may be called for one that is gone |
/// | `released` | octets nobody will read are thrown away; what is left to credit is the connection's |
/// | `refuse` | no handler for this request: turn it away as one that was not processed (the peer may repeat it), and `removeJob` it |
/// | `goAway` | the response asked for the end of the connection: take no new streams |
/// | `wakeOwner` | a handler ended the connection: the owner may sit in a read |
/// | `countRequest` | a request gets its handler |
/// | `publishIdle` | tell whoever drains the server whether anything is open |
/// | `wantsWaits` | optional. True: `publishIdle` is called also when a handler begins to wait for its peer and when it stops, with `Gate.awaiting_body` and `awaiting_credit` counted (not a body that `Options.body_limits` gave a `timeout` of 0); and `starves` first, when it is credit it waits for |
/// | `awaitsBody` | optional, with `wantsWaits`: `awaitsBody(id, begins)`, the handler of this stream begins to wait for octets of its body, or stops. Before `publishIdle` |
/// | `server` | the `Server` this connection belongs to, or null |
/// | `canDetach`, `detach` | whether a response may stay open for `Detached`, and take over one that does |
/// | `tellDetached` | optional: called with the gate held on the task of a handler that has returned, and lets it go around each call of `Options.on_detached` that is due. A session whose owner tells them all has none |
/// | `stageLeft`, `unlockLeft` | optional, both or neither: tunnels whose handler has returned (`Server.Upgraded.leave`). `stageLeft(id, bytes)` takes all of the octets or answers `WouldBlock`, and is called on any task, the owner's too. `unlockLeft()` lets the gate go in place of `unlock`, and sees that what was staged leaves, without waiting for the peer. The owner calls `takeLeft(false)` with the gate held after each batch of the peer's, and `endLeft` with what it gave once the gate is free |
/// | `pump` | only with `inline_handlers = true`: read the connection until something happened. Called without the gate, by the owner |
/// | `sendStaged` | only with `inline_handlers = true`: a handler flushes, and nobody else sends what is staged before it returns |
///
/// ## `Detached` over a session with a dispatcher
///
/// `Detached.VTable` belongs to the session, and its functions are called by
/// whoever holds the `Detached`, never by the code here. Without a dispatcher
/// nothing else runs, and HTTP/2's functions take no gate. A session whose
/// `canDetach` is true while handlers run on other tasks owes more:
///   * each function of the table takes the gate itself. The caller has not,
///     and handlers run beside it. None waits for the peer, and none calls
///     `Options.on_detached` on the caller's stack: he may hold a lock that the
///     hook takes;
///   * `detach` is called with the gate held, on the task of the handler, after
///     everything the handler wrote was taken. The job is removed next. From
///     then on the stream is the session's own: it hears of a reset without
///     `dropJob` and reports it (`DetachedEvent.gone`);
///   * the request need not be complete (`Rest`). Nobody will read what is left
///     of it: a session where that can be said without ending the response is
///     told `stopReading` right after `detach`. HTTP/2 cannot say it; it drops
///     the octets, gives their window back, and no more of the stream's than
///     `Rest.allowed`;
///   * nothing here wakes the owner for it. If the owner may be waiting, and has
///     to push to the stream or to count it as open, `detach` wakes it, and so
///     does `push` or `flush` when called from another task.
///
/// ## Received octets that nobody reads
///
/// `credit` is called when a handler took octets, so a handler that never
/// reads holds at most the stream's receive window. How long it may hold it has
/// no bound here. One belongs to the owner: it knows when octets arrived, sees
/// `Job.owed` with the gate held, and can end the stream (`abort`, `dropJob`,
/// `announce`) whatever the handler does (`h2_server.Limits.unread_timeout`).
/// It needs no wait of its own, so nothing in `Gate` stands in its way.
pub fn Mux(comptime Session: type) type {
    checkTransport(Session);
    return struct {
        const StreamId = Session.StreamId;

        fn connectProtocols(s: *const Session) []const []const u8 {
            return if (@hasField(@TypeOf(s.opts), "connect_protocols")) s.opts.connect_protocols else &.{};
        }

        /// A handler has nothing to do until its peer moves: wait for that
        /// (`Gate.wait`), or, with no other task to do it, read the connection.
        /// **Must not be called holding the lock.**
        fn waitForPeer(s: *Session, id: StreamId, seen: u32, stall: *Gate.Stall, what: Awaited) error{ Closed, Canceled, Stalled }!void {
            const told = if (comptime @hasDecl(Session, "wantsWaits")) (what == .body or what == .credit) and s.wantsWaits() else false;
            // Whether the wait is counted is decided once: the job may be gone
            // when the wait ends.
            const counted = told and countWait(s, id, what, true, true);
            defer if (told) {
                _ = countWait(s, id, what, false, counted);
            };
            if (Session.inline_handlers and !s.gate.threaded) return s.pump();
            return s.gate.wait(seen, stall);
        }

        /// `turn`: for another stream's response, not for the peer. `tunnel`: for octets the peer does not owe.
        const Awaited = enum { body, credit, turn, tunnel };

        /// `counts`: as the call that began this wait returned. A body that
        /// `Options.body_limits` took out of the clocks is waited for without
        /// being counted (`Gate.awaiting_body`): whoever reads that number
        /// measures how long a client may leave a body standing.
        fn countWait(s: *Session, id: StreamId, what: Awaited, begins: bool, counts: bool) bool {
            s.gate.lock();
            defer s.gate.release();
            const counted = if (!begins) counts else what != .body or !(if (s.jobs.getPtr(id)) |job| job.bodyUntimed() else false);
            const n = if (what == .body) &s.gate.awaiting_body else &s.gate.awaiting_credit;
            if (counted) {
                if (begins) n.* += 1 else n.* -= 1;
            }
            if (begins and what == .credit) s.starves();
            if (what == .body) if (comptime @hasDecl(Session, "awaitsBody")) s.awaitsBody(id, begins);
            s.publishIdle();
            return counted;
        }

        /// The connection task leaves: no handler may still hold a `*Job` or the
        /// socket writer, or be sending, when `deinit` frees them. `gone` first, so
        /// that one parked in `Gate.wait` stops waiting for a task that has left.
        pub fn drain(s: *Session) void {
            s.gate.gone.store(true, .release);
            const over = over: {
                s.gate.lock();
                defer s.gate.unlock();
                killWatched(s);
                s.gate.announce(); // wakes workers parked in `Gate.wait`
                s.gate.waitIdle();
                break :over takeLeft(s, true);
            };
            // Whoever sends into one of these holds a lock that its `on_end`
            // takes, so once they are all told nobody is in the session.
            endLeft(over);
        }

        // ── tunnels without a handler (`Server.Upgraded.leave`) ──────────

        /// A session takes them if it can send without waiting: `stageLeft` and
        /// `unlockLeft`.
        const takes_left = @hasDecl(Session, "stageLeft");

        const left_vtable: LeftTunnel.VTable = .{ .send = leftSend, .finish = leftFinish };

        /// The tunnels that are over and have no handler any more, or all
        /// (`every`: the connection ends, and no handler runs), out of `jobs`.
        /// **Caller holds the lock**, and hands them to `endLeft` without it.
        pub fn takeLeft(s: *Session, every: bool) ?*LeftTunnel {
            var list: ?*LeftTunnel = null;
            if (s.gate.left == 0) return list;
            var i: usize = 0;
            while (i < s.jobs.count()) {
                const job = &s.jobs.values()[i];
                const t = job.left orelse {
                    i += 1;
                    continue;
                };
                if (!every and !(job.returned and (job.rst or job.complete))) {
                    i += 1;
                    continue;
                }
                t.why = if (t.ended) .ended else if (job.rst) .reset else if (job.complete) .peer_ended else .closed;
                t.next = list;
                list = t;
                const id = s.jobs.keys()[i];
                // The client's end is answered with ours.
                if (t.why == .peer_ended) stageLeftEnd(s, id, if (t.midway) .reset else .end, true);
                forgetLeft(s, job);
                job.dispatched = false;
                removeJob(s, id);
            }
            return list;
        }

        /// Tells them. **Without the lock.**
        pub fn endLeft(list: ?*LeftTunnel) void {
            var at = list;
            while (at) |t| {
                at = t.next; // the memory is the owner's once it is told
                t.over.store(true, .release);
                t.on_end(t, t.why);
            }
        }

        fn forgetLeft(s: *Session, job: *Job) void {
            job.left = null;
            s.gate.left -= 1;
        }

        /// The stream of a tunnel that ends by our own word. **Caller holds the
        /// lock.**
        fn stageLeftEnd(s: *Session, id: StreamId, how: LeftTunnel.Next, complete: bool) void {
            if (how == .reset) {
                _ = s.abort(id, .canceled);
                return;
            }
            _ = s.sendEnd(id);
            if (!complete) s.stopReading(id);
        }

        /// What the client sent goes to whoever has the tunnel, and its window is
        /// given back at once. **Caller holds the lock.**
        fn giveLeft(s: *Session, id: StreamId, t: *LeftTunnel, bytes: []const u8) void {
            if (!builtin.single_threaded) s.gate.hooked.store(std.Thread.getCurrentId(), .monotonic);
            const next = t.on_data(t, bytes);
            s.gate.hooked.store(0, .monotonic);
            if (next == .proceed) return;
            const job = s.jobs.getPtr(id).?;
            stageLeftEnd(s, id, next, job.complete);
            t.ended = true;
            job.rst = true;
        }

        fn leftSend(ctx: *anyopaque, id: u62, bytes: []const u8, held_already: bool) LeftTunnel.SendError!void {
            if (comptime !takes_left) unreachable;
            const s: *Session = @ptrCast(@alignCast(ctx));
            if (!held_already) s.gate.lock();
            defer if (!held_already) s.unlockLeft();
            if (s.gate.gone.load(.acquire)) return error.Closed;
            const sid: StreamId = @intCast(id);
            const job = s.jobs.getPtr(sid) orelse return error.Closed;
            // From inside `on_data` also when the client has ended its side: what it
            // said before `leave` is told after that, and our end is still to come.
            if (job.left == null or job.rst or (job.complete and !held_already)) return error.Closed;
            return s.stageLeft(sid, bytes);
        }

        fn leftFinish(ctx: *anyopaque, id: u62, how: LeftTunnel.Next) bool {
            if (comptime !takes_left) unreachable;
            const s: *Session = @ptrCast(@alignCast(ctx));
            s.gate.lock();
            defer s.unlockLeft();
            if (s.gate.gone.load(.acquire)) return false;
            const sid: StreamId = @intCast(id);
            const job = s.jobs.getPtr(sid) orelse return false;
            if (job.left == null or job.rst or job.complete) return false;
            stageLeftEnd(s, sid, how, false);
            forgetLeft(s, job);
            if (job.returned) {
                job.dispatched = false;
                removeJob(s, sid);
            } else job.rst = true; // its handler still runs, and `finishJob` has the rest
            s.publishIdle();
            return true;
        }

        pub fn fireConnState(s: *Session, state: Server.ConnState) void {
            if (s.opts.on_conn_state) |hook| hook(s.opts.on_conn_state_ctx, s.opts.peer, state);
        }

        /// `Options.on_error`. **Without the gate.**
        pub fn reportError(s: *Session, kind: Server.ErrorKind, err: ?anyerror, status: u16) void {
            if (s.opts.on_error) |hook| hook(s.opts.on_error_ctx, kind, err, status, s.opts.peer);
        }

        /// The owner ends the stream `id` for what the client sent, and reports
        /// that itself (`reportError`, once it has let the gate go): a handler
        /// whose read of the body fails for it is not reported again. Before
        /// `dropJob`. False: the request was reported before, and is not to be
        /// once more. **Caller holds the gate.**
        pub fn refused(s: *Session, id: StreamId) bool {
            const job = s.jobs.getPtr(id) orelse return true;
            if (job.reported) return false;
            job.reported = true;
            return true;
        }

        /// What is checked once per connection. `admit` does it: no response can
        /// be written before a request was admitted, so no session can forget it.
        ///
        /// Everything in a response head is held to RFC 9113 §8.2.1, and almost
        /// all of it is guaranteed before it gets here: header names and values
        /// reach the framer through `setHeader`, which rejects
        /// CR/LF/NUL/control bytes at set time and is the only way into the
        /// table, and the rest are literals or generated (the date, the
        /// content-length digits).
        ///
        /// `server_name` and `alt_svc` are the exception -- they come straight
        /// from the caller -- so they are checked ONCE, here, instead of on every
        /// field of every response. A value that cannot go on the wire is dropped
        /// rather than refused: the header is optional, and a server that will
        /// not start because its own banner is malformed helps nobody.
        fn begin(s: *Session) void {
            // A session without `pump` runs no handler itself: it needs
            // `Options.dispatcher`.
            std.debug.assert(Session.inline_handlers or s.gate.threaded);
            s.gate.begun = true;
            s.opts.server_name = usableValue(s.opts.server_name);
            s.opts.alt_svc = usableValue(s.opts.alt_svc);
        }

        /// Take a request in, once its head is decoded. On success the record owns
        /// `headers`.
        pub fn admit(s: *Session, id: StreamId, headers: hpack.HeaderList, how: Admission) error{OutOfMemory}!void {
            if (!s.gate.begun) begin(s);
            // The incremental-request opt-in is decided HERE and only here —
            // the one moment at which "buffer the body first" and "run the
            // handler now" are still both possible.
            const streaming = (if (s.opts.stream_request) |pred|
                pred(s.opts.context, .{ .fields = headers.fields })
            else
                false) or (s.opts.allow_connect and isConnectFields(headers.fields)) or
                // Also one that will be refused: its stream may never end.
                namesProtocol(headers.fields);
            const tunnel = (s.opts.websocket or connectProtocols(s).len != 0) and namesProtocol(headers.fields);
            // A request that ended with its head has no body to limit, and a
            // tunnel's octets are none. (An extended CONNECT the server does not
            // take is no tunnel here and is asked for, then refused.)
            const limits: BodyLimits = if (how.complete or tunnel) .{} else if (s.opts.body_limits) |ask|
                ask(s.opts.context, .{ .fields = headers.fields })
            else
                .{};
            // What it says its body comes to, held to its limit here: the octets
            // need not come for the answer. (One whose head ends it brings none,
            // whatever it declares; that is `checkHead`'s.)
            const declared = if (how.complete) null else declaredLength(headers.fields);
            var job: Job = .{
                .id = id,
                .headers = headers,
                .complete = how.complete,
                .streaming = streaming,
                .tunnel = tunnel,
                .early_data = how.early_data,
                .limits = limits,
                .remaining = if (streaming) declaredLength(headers.fields) else null,
            };
            if (declared) |length| if (job.bodyCap(s.opts.max_body_bytes)) |most| {
                job.too_long = length > most;
                job.over_cap = job.too_long;
            };
            try s.jobs.put(s.gpa, id, job);
            s.gate.tunnels += @intFromBool(tunnel);
        }

        /// What the body of a request has to come to. A tunnel's has no length
        /// (RFC 9110 §9.3.6). A value that is none is `checkHead`'s to refuse.
        fn declaredLength(fields: []const hpack.Field) ?u64 {
            if (isConnectFields(fields)) return null;
            for (fields) |f| if (std.mem.eql(u8, f.name, "content-length"))
                return h1.parseContentLengthStrict(f.value) catch null;
            return null;
        }

        /// The request's trailer section arrived. Takes `list` over. False: it
        /// breaks the rules (`trailerBlockIsValid`) or is the second one, the
        /// request is malformed (RFC 9113 §8.1.1, RFC 9114 §4.1.2) and the owner
        /// ends its stream. Nothing of the section is kept: a `:path` after the
        /// handler has its request would override the routing, and a CR/LF
        /// would inject a field into `Request.trailer`'s CRLF form.
        pub fn takeTrailers(s: *Session, job: *Job, list: *hpack.HeaderList) bool {
            // A tunnel carries DATA alone (RFC 9113 §8.5).
            if (job.tunnel or job.trailers != null or !trailerBlockIsValid(list.*)) {
                list.deinit(s.gpa);
                return false;
            }
            job.trailers = list.*; // ownership moves into the job
            return true;
        }

        /// The request ends here. False: its body is shorter than declared, the
        /// request is malformed (RFC 9113 §8.1.1, RFC 9114 §4.1.2).
        pub fn takeEnd(job: *Job) bool {
            // Refused at its head: its octets were dropped uncounted, so it is
            // not judged by them, and its 413 is still owed. (Nothing waits
            // for its end, and its owner stops nothing of a stream that ended.)
            if (job.too_long) return true;
            // Given up: `takeBody` drops what comes for it, so this is not the end
            // of what its reader has. The job is not judged by it either.
            if (job.rst) return true;
            // One that is short gets no end: its reader would take it for whole.
            if ((job.remaining orelse 0) != 0) return false;
            job.complete = true;
            return true;
        }

        /// Body octets of a request arrived. False: they are more than declared,
        /// the request is malformed.
        pub fn takeBody(s: *Session, job: *Job, bytes: []const u8) bool {
            // Refused at its head: nothing of it is kept, on either surface.
            if (job.too_long) return true;
            if (job.left) |t| {
                if (job.rst) return true;
                const id: StreamId = @intCast(job.id);
                giveLeft(s, id, t, bytes);
                s.credit(id, bytes.len); // nobody reads later
                return true;
            }
            if (job.streaming) {
                // Given up. What is kept is still read, so nothing may follow a gap.
                if (job.rst) return true;
                if (job.remaining) |left| {
                    if (bytes.len > left) return false;
                    job.remaining = left - bytes.len;
                }
                zeroize.appendSliceWiped(s.gpa, &job.body, bytes) catch {
                    // Overloaded. The window has not been re-advertised, so
                    // dropping is safe accounting-wise; fail the read instead of
                    // silently truncating the body.
                    job.kill();
                    // The rest of it is of no use to anybody. The answer to the
                    // failed read, or the lack of one, is `finishJob`'s. (HTTP/2
                    // says nothing here: the only word it has ends the response.)
                    if (!Session.inline_handlers) s.stopReading(@intCast(job.id));
                };
                return true;
            }
            if (job.over_cap or job.dispatched) return true; // shedding / already handed over
            // This request's limit: its own (`Options.body_limits`), else the
            // connection's. Its own octets are held to it.
            const cap = job.bodyCap(s.opts.max_body_bytes);
            if (cap) |most| if (job.body.items.len + bytes.len > most) {
                job.over_cap = true;
                return true;
            };
            if (s.opts.max_body_bytes) |max| if (cap) |most| {
                // A1 http F2: this used to compare only `job`'s OWN bytes to
                // `max`, so the cap was per-STREAM — with
                // `Limits.max_concurrent_streams` buffered bodies live on one
                // connection at once, a single h2c connection could hold
                // `max_concurrent_streams * max_body_bytes` (150 MB at the
                // shipped defaults of 100 streams × 1 MiB), against an h1
                // connection's single ~46 KiB slab for the SAME `max_body_bytes`
                // value. Checking the CONNECTION-WIDE total as well restores
                // the doc's claim that this one number bounds memory the same
                // way on both protocols.
                //
                // With a limit of its own the sum is held to the larger of the
                // two: what one connection can make the server hold is then the
                // largest limit a route has.
                if (totalBufferedBodyBytes(s) + bytes.len > @max(max, most)) {
                    job.over_cap = true;
                    return true;
                }
            };
            zeroize.appendSliceWiped(s.gpa, &job.body, bytes) catch {
                job.over_cap = true; // overloaded: shed like an over-limit body
                job.no_memory = true;
            };
            return true;
        }

        /// Sum of buffered (non-streaming) request-body bytes across every job
        /// on this connection right now (A1 http F2) — computed fresh rather
        /// than kept as a running counter, because a `Job` leaves `s.jobs`
        /// through several paths (served to completion, evicted for capacity,
        /// reset-and-reaped) and a counter would need every one of them to
        /// remember to decrement it by exactly the right amount; summing the
        /// buffers themselves cannot drift. `Limits.max_concurrent_streams`
        /// bounds how many jobs there ever are (100 by default), so this is
        /// cheap relative to the DATA frame that triggers it.
        fn totalBufferedBodyBytes(s: *const Session) usize {
            var total: usize = 0;
            for (s.jobs.values()) |*job| {
                if (!job.streaming) total += job.body.items.len;
            }
            return total;
        }

        /// Next request ready for the handler, in stream-arrival order. Over-cap
        /// streams are "ready" too — they answer 413 immediately — and a
        /// streaming stream is ready the moment its headers are in, which is the
        /// whole difference between the two surfaces.
        ///
        /// With `Gate.ordered` the one of the best rank, among equals the oldest.
        pub fn takeReady(s: *Session) ?StreamId {
            if (s.gate.ordered) return takeBest(s);
            for (s.jobs.keys()) |id| {
                const job = s.jobs.getPtr(id).?;
                if (job.streaming or job.complete or job.over_cap) return id;
            }
            return null;
        }

        fn takeBest(s: *Session) ?StreamId {
            var best: ?usize = null;
            for (s.jobs.values(), 0..) |*job, i| {
                if (job.dispatched or !(job.streaming or job.complete or job.over_cap)) continue;
                if (best) |b| if (!job.rank().before(s.jobs.values()[b].rank())) continue;
                best = i;
            }
            return s.jobs.keys()[best orelse return null];
        }

        /// Whether the DATA of `id` has to wait for that of another stream: one of
        /// a better rank whose handler has octets for it and that has credit of its
        /// own. **Caller holds the gate.**
        ///
        /// Nobody waits for good. Of the streams with octets and credit the best
        /// waits for none of them, so it sends, or it waits for what no stream can
        /// do without either: the connection's window, the transport. Whatever
        /// takes it out of the way is announced: its end, its reset, a window of
        /// its own that ran out (`tookTurn`), and what the peer sends.
        fn yields(s: *const Session, id: StreamId) bool {
            // A session that orders its own frames never sets `ordered`.
            if (comptime !@hasDecl(Session, "hasCredit")) return false;
            if (!s.gate.ordered) return false;
            const me = s.jobs.getPtr(id) orelse return false;
            if (me.tunnel) return false;
            const mine = me.rank();
            for (s.jobs.keys(), s.jobs.values()) |other, *o| {
                if (o.wants and !o.rst and o.rank().before(mine) and s.hasCredit(other)) return true;
            }
            return false;
        }

        /// `id` had its turn and got `taken`; `left` octets it had before.
        /// **Caller holds the gate.**
        fn tookTurn(s: *Session, id: StreamId, taken: Taken, left: usize) void {
            const job = s.jobs.getPtr(id) orelse return;
            // A tunnel is nobody's competitor: it may have octets for hours.
            job.wants = !job.tunnel and switch (taken) {
                .some => |n| n < left,
                .none => true,
                .gone, .closed => false,
            };
            if (taken == .some and job.priority.incremental) {
                s.gate.turns += 1;
                job.turn = s.gate.turns;
            }
            // Without room nothing has changed for who waits for this one. It would be woken itself
            // by its own word, and ask again without end.
            if (taken != .none and s.gate.yielding != 0) s.gate.announce();
        }

        fn wantsNoMore(s: *Session, id: StreamId) void {
            if (s.jobs.getPtr(id)) |job| job.wants = false;
            if (s.gate.yielding != 0) s.gate.announce();
        }

        /// `takeReady`, skipping streams already handed to a worker — the
        /// threaded path's selector. **Caller holds `mu`.**
        fn takeReadyUndispatched(s: *Session) ?StreamId {
            if (s.gate.ordered) return takeBest(s);
            for (s.jobs.keys()) |id| {
                const job = s.jobs.getPtr(id).?;
                if (job.dispatched) continue;
                if (job.streaming or job.complete or job.over_cap) return id;
            }
            return null;
        }

        /// Hand every ready-and-undispatched stream to `Options.dispatcher`, up
        /// to the per-connection cap. **Caller holds `mu`.**
        ///
        /// Called from two places, and it needs both: the connection task's loop
        /// (a stream became ready because bytes arrived) and the tail of every
        /// worker task (a slot freed). Without the second, a stream held back by
        /// the cap would wait for the *next wire event* to be dispatched, which
        /// on an idle connection never comes.
        pub fn dispatchReady(s: *Session) void {
            const d = s.opts.dispatcher orelse return;
            if (s.gate.closing) {
                // A response ended the connection: what was admitted and has no
                // handler gets none. The peer may repeat it. HTTP/2 does not need
                // this and keeps its octets: its owner drops the connection as
                // soon as no handler runs, and the GOAWAY before it says which
                // streams were taken.
                if (!Session.inline_handlers) refuseWaiting(s);
                return;
            }
            // ⚠ Why the per-connection cap DEFERS while a full pool REFUSES, and
            // why that is not an inconsistency to "fix".
            //
            // The owner ruling is "when the pool is full, refuse — do not queue".
            // What that rules out is **unbounded** queueing: work piling up behind
            // a saturated pool across every connection in the fleet, which is the
            // shape that turns a load spike into an outage. `spawn` returning
            // false is exactly that case, and `refuse` answers it below.
            //
            // A stream held back by THIS loop's condition is a different thing. It
            // is not queued anywhere new — it stays in `jobs`, which
            // `Limits.max_concurrent_streams` already bounds (100 by default), and
            // it waits precisely as every stream waits on today's sequential
            // engine. Refusing at the cap instead would cut a client's usable
            // parallelism on one connection from the 100 we advertise in our own
            // SETTINGS to 8, i.e. it would answer a DoS question by breaking
            // ordinary multiplexed traffic. So: bounded wait here, refusal there.
            while (s.gate.inflight < d.max_concurrent_handlers) {
                // Ruling #1: only a stream whose HEADERS block is complete and
                // admitted is here at all — nothing half-decoded reaches a thread.
                const id = takeReadyUndispatched(s) orelse return;
                const job = s.jobs.getPtr(id).?;
                job.dispatched = true;
                const h = s.gpa.create(Handoff) catch {
                    // Cannot even describe the work: shed the stream, keep the
                    // connection (same policy as `onHeaders`' allocation failure).
                    job.dispatched = false; // never handed to a thread
                    s.refuse(id);
                    continue;
                };
                h.* = .{ .s = s, .id = id, .req_index = s.req_index };
                s.req_index += 1;
                s.gate.inflight += 1;
                if (d.spawn(d.ctx, .{ .func = Handoff.entry, .ctx = h })) continue;
                // Ruling #4: the pool is full ⇒ refuse, never queue.
                s.gate.inflight -= 1;
                s.gpa.destroy(h);
                // Never handed to a thread, so nothing holds it (see `removeJob`'s
                // assertion). `job` may have moved: `spawn` can run other tasks.
                if (s.jobs.getPtr(id)) |j| j.dispatched = false;
                s.refuse(id);
            }
        }

        /// Turn away every request no handler was started for. **Caller holds the
        /// gate.**
        fn refuseWaiting(s: *Session) void {
            var i: usize = 0;
            while (i < s.jobs.count()) {
                const id = s.jobs.keys()[i];
                if (s.jobs.values()[i].dispatched) {
                    i += 1;
                    continue;
                }
                s.refuse(id);
                std.debug.assert(!s.jobs.contains(id)); // `refuse` removes it
            }
        }

        /// One dispatched stream's ticket. Heap-allocated because it outlives
        /// `dispatchReady`'s frame; freed by the worker that runs it.
        const Handoff = struct {
            s: *Session,
            id: StreamId,
            req_index: u32,

            fn entry(ctx: *anyopaque) void {
                const h: *Handoff = @ptrCast(@alignCast(ctx));
                const s = h.s;
                const id = h.id;
                fireConnState(s, .active);
                const disp = serveJob(s, id, h.req_index);
                // Everything that touches `s` outside the lock happens BEFORE
                // `inflight` drops, or is counted in `Gate.leaving`: with both at 0
                // the drain in `run` takes the Session for one that may be
                // destroyed, and it can only observe that after the `unlock` below.
                s.gpa.destroy(h);
                fireConnState(s, .idle);
                s.gate.lock();
                finishJob(s, id, disp);
                // It may have been over before its handler was. (`inflight` still
                // counts this task: the session outlives the call.)
                if (takeLeft(s, false)) |over| {
                    s.gate.unlock();
                    endLeft(over);
                    s.gate.lock();
                }
                // That its response stays open, among others.
                if (comptime @hasDecl(Session, "tellDetached")) s.tellDetached();
                if (disp == .close) {
                    s.gate.closing = true;
                    // Before `inflight` drops: until then the connection task
                    // cannot leave, and what it owns is alive.
                    s.wakeOwner();
                }
                s.gate.inflight -= 1;
                s.gate.announce(); // the drain in `run` waits for `inflight == 0`
                if (s.opts.dispatcher) |d| if (d.finished) |finished| finished(d.ctx);
                // A slot just freed: pull the next ready stream in now rather
                // than at the next wire event (see `dispatchReady`).
                dispatchReady(s);
                // The connection task may be waiting for the peer already.
                s.publishIdle();
                s.gate.unlock();
            }
        };

        /// The connection ends: every watched handler hears its peer is gone.
        /// **Caller holds the session lock.**
        fn killWatched(s: *Session) void {
            for (s.jobs.values()) |*job| if (job.watcher != null) job.kill();
        }

        /// `held.StreamLiveness` over this session (dispatcher only).
        fn attachWatcher(ctx: *anyopaque, id: u62, w: *held.Watcher) bool {
            const s: *Session = @ptrCast(@alignCast(ctx));
            // `id` is the one `serveJob` put in this session's `StreamLiveness`,
            // an HTTP/2 stream id; a wider one names no stream.
            const sid = std.math.cast(StreamId, id) orelse return false;
            s.gate.lock();
            defer s.gate.unlock();
            if (s.gate.gone.load(.acquire)) return false;
            const job = s.jobs.getPtr(sid) orelse return false;
            if (job.rst) return false;
            job.watcher = w;
            return true;
        }

        fn detachWatcher(ctx: *anyopaque, id: u62) void {
            const s: *Session = @ptrCast(@alignCast(ctx));
            const sid = std.math.cast(StreamId, id) orelse return;
            s.gate.lock();
            defer s.gate.unlock();
            if (s.jobs.getPtr(sid)) |job| job.watcher = null;
        }

        /// The stream is gone (peer RST_STREAM, or our own stream-scoped
        /// recovery). Frees the job — unless its handler is running, in which
        /// case `serveJob` holds slices into it and only a flag may be set.
        ///
        /// **Invariant 4.** This used to hang on a single `serving` slot, which
        /// is the shape of "one handler at a time" written into the data model:
        /// with N handlers in flight there is no single current stream, so the
        /// question "may I free this job?" is answered by the job itself.
        /// `dispatched` is set under `mu` before the worker is spawned, so there
        /// is no window in which a job is on its way to a thread and still
        /// looks free.
        pub fn dropJob(s: *Session, id: StreamId) void {
            // The map and the job are the lock's (invariants 1 to 5), and a handler may be in either.
            std.debug.assert(s.gate.held());
            if (s.jobs.getPtr(id)) |job| {
                if (job.dispatched) {
                    job.kill();
                    return;
                }
            }
            removeJob(s, id);
        }

        /// Take stream `id` out of the request lifecycle with its response left
        /// open — the second half of `ResponseWriter.detach`. Returns false when
        /// the stream cannot be detached (response head never flushed, stream
        /// already dead), in which case the caller finishes the response
        /// normally. The request may still be arriving: whether its end came
        /// with the head is the network's doing, not the handler's. The rest of
        /// it is thrown away. `body`: what the handler left of the body cap.
        fn detachJob(s: *Session, f: *Framer, rw: *Server.ResponseWriter, id: StreamId, body: *const StreamBody) bool {
            {
                s.gate.lock();
                defer s.gate.unlock();
                const job = s.jobs.getPtr(id) orelse return false;
                if (job.rst) return false;
            }
            // Everything the handler wrote — head included — must reach the
            // wire now: nothing may stay held for an END_STREAM that is not
            // coming, and the framer's memory dies with `serveJob`'s frame.
            rw.flush() catch return false;
            if (f.dead) return false;
            // A response that never produced a byte, nor was committed, has
            // no head; there is nothing on the wire to keep open.
            if (!f.headers_sent) return false;
            s.gate.lock();
            defer s.gate.unlock();
            // The owner may have ended the stream since the flush.
            const job = s.jobs.getPtr(id) orelse return false;
            if (job.rst) return false;
            const unread = job.unread().len;
            const rest: Rest = .{
                .incomplete = !job.complete,
                .allowed = if (body.budget) |left| left -| unread else null,
                .remaining = job.remaining,
            };
            if (!s.detach(id, rest)) return false;
            if (rest.incomplete and !Session.inline_handlers) s.stopReading(id);
            job.dispatched = false;
            removeJob(s, id);
            return true;
        }

        /// **Invariant 4, enforced rather than assumed.** `serveJob` keeps
        /// slices into the job (`Request.path`/`.target`, the decoded field
        /// list, the buffered body) alive for the whole handler call, so freeing
        /// a job whose handler is still running is a use-after-free whose
        /// symptom is *silence* — measured: with `dropJob`'s guard deleted the
        /// entire `http` suite still passed. The assertion is what makes that
        /// mistake loud. Callers legitimately retiring a dispatched job clear
        /// the flag first (`finishJob`, `refuse`).
        pub fn removeJob(s: *Session, id: StreamId) void {
            if (s.jobs.fetchOrderedRemove(id)) |kv| {
                var job = kv.value;
                std.debug.assert(!job.dispatched);
                s.gate.tunnels -= @intFromBool(job.tunnel);
                s.released(job.owed);
                job.deinit(s.gpa);
            }
        }

        /// Retire a served stream. A streaming handler may well have answered
        /// without reading the request to its end; §8.1 says to tell the peer so
        /// with RST_STREAM(NO_ERROR) — explicitly *not* an error — rather than
        /// leaving it uploading into a stream nobody is listening to. That, plus
        /// `removeJob` handing the unread octets' credit back, is what keeps a
        /// handler which never reads the body from wedging the connection.
        pub fn finishJob(s: *Session, id: StreamId, disp: Disposition) void {
            if (s.jobs.getPtr(id)) |job| {
                if (job.left != null) {
                    job.returned = true; // and the tunnel goes on
                    return;
                }
                // A job given up (`rst`) is not stopped again: its peer reset
                // the stream, or whoever called `dropJob` aborted it. `takeBody`
                // gives one up too, and a handler that swallows the failed read
                // leaves its response without an end: the abort is for that one,
                // and does nothing for the others.
                if (job.rst) {
                    _ = s.abort(id, .internal);
                } else if ((disp != .close or !Session.inline_handlers) and !job.complete and (!job.over_cap or job.too_long)) {
                    // (HTTP/2 drops the connection at once for `.close`; any
                    // other owner has the open responses to finish first, and
                    // would wait for the end of an upload nobody reads.)
                    s.stopReading(id);
                }
                // The handler has returned: nothing points into the job any more.
                job.dispatched = false;
            }
            removeJob(s, id);
        }

        /// Map one request stream onto the shared handler types, run the
        /// handler, and re-frame its HTTP/1.1 response as h2 frames.
        ///
        /// `id` rather than a `*Job`: the job stays in `s.jobs` for the whole
        /// call (see the field's doc) and every pump can rehash the map, so the
        /// pointer is re-derived at each use and never held.
        /// Threaded: this whole function runs on a **worker** thread. It holds
        /// `mu` only in the short sections that touch the session; the handler
        /// call itself is the point of the exercise and runs without it.
        pub fn serveJob(s: *Session, id: StreamId, req_index: u32) Disposition {
            s.gate.lock();
            s.countRequest();
            const job = s.jobs.getPtr(id).?;
            job.dispatched = true;
            const streaming = job.streaming;
            const early_data = job.early_data;
            // The decoded header list is a heap slice: rehashing moves the `Job`
            // struct and never these bytes, and the job outlives this call
            // (`dropJob` may only flag a dispatched job, never free it) — so it
            // survives the unlock below. **Invariant 5**: the `*Job` itself does
            // not, and is re-derived under `mu` at every later use.
            const req_headers = job.headers;
            const over_cap = job.over_cap;
            const too_long = job.too_long;
            const no_memory = job.no_memory;
            const body_cap = job.bodyCap(s.opts.max_body_bytes);
            const short = job.complete and (job.remaining orelse 0) != 0; // the head ended it
            // Buffered surface only: the whole body is already in, and nothing
            // appends to a dispatched buffered job (`onData` guards on it), so
            // this slice is stable for the handler's lifetime.
            const buffered_body: []const u8 = if (streaming) "" else job.body.items;
            const may_bring_more = streaming and !(job.complete and job.unread().len == 0);
            s.gate.unlock();

            if (over_cap and !too_long) {
                // h1 parity: over-limit body → 413 (the rest of the body is
                // unbounded — never drain it).
                if (no_memory) {
                    reportError(s, .server_failed, error.OutOfMemory, 413);
                    _ = respondError(s, id, 413);
                } else _ = refuseRequest(s, id, error.BodyTooLarge, 413);
                s.gate.lock();
                defer s.gate.unlock();
                return s.overCap(id);
            }

            if (short) return protocolError(s, id, error.BodyLengthMismatch);

            var arena_state = std.heap.ArenaAllocator.init(s.gpa);
            defer arena_state.deinit();
            const arena = arena_state.allocator();

            const whole_body: ?usize = if (streaming or too_long) null else buffered_body.len;
            const checked = checkHead(arena, req_headers.fields, .{
                .allow_connect = s.opts.allow_connect,
                .websocket = s.opts.websocket,
                .connect_protocols = connectProtocols(s),
                .decode_gzip = s.opts.max_decompressed_request_bytes != 0,
                .body_len = whole_body,
                .needs_authority = Session.protocol == .h3,
                .fields_checked = comptime @hasDecl(Session, "fields_checked") and Session.fields_checked,
            }) catch return .close;
            // Refused by the length it declared, as over HTTP/1.1 once the head
            // is known to be a request: no octet of it holds the connection's
            // window, so the connection goes on, and `finishJob` tells the peer
            // to send no more of it.
            if (too_long and checked != .malformed) return refuseRequest(s, id, error.BodyTooLarge, 413);
            const rh = switch (checked) {
                .ok => |ok| ok,
                // §8.1.1: a malformed request is a STREAM ERROR of type
                // PROTOCOL_ERROR -- RST_STREAM, not a 400. This used to answer 400
                // with a body, which a client reads as a response to a request it
                // never fully made; every h2 conformance suite (h2spec 8.1.2.x)
                // expects the reset, and so does every peer.
                .malformed => return protocolError(s, id, headFault(req_headers.fields, .{
                    .needs_authority = Session.protocol == .h3,
                    .body_len = whole_body,
                    .extended_connect = s.opts.websocket or connectProtocols(s).len != 0,
                })),
                .status => |status| return refuseRequest(s, id, headFault(req_headers.fields, .{
                    .status = status,
                    .needs_authority = Session.protocol == .h3,
                    .extended_connect = s.opts.websocket or connectProtocols(s).len != 0,
                }), status),
            };
            const authority = rh.authority;
            const content_length = rh.content_length;
            const tunnel = rh.connect_protocol != null;
            const decode_gzip = rh.gzip;

            // ── synthesize the h1-shaped request the handler expects ────────
            // `Request.header`/`iterateHeaders` read a raw header block, so one
            // is rebuilt from the decoded fields (:authority becomes `host`,
            // matching its §8.3.1 role as the h1 Host; a `host` field the peer
            // sent has already been folded into `authority` above, so it is not
            // written a second time). Every name and value here passed
            // `regularFieldIsValid`, which is what makes a `print` of them into
            // CRLF framing sound.
            // The size is known before the first byte is written, so the block has
            // exactly that many octets at the end of the slab below and is written
            // through a fixed Writer: the two loops skip the same fields, and a
            // `print` that found no room would mean they no longer do.
            var block_len: usize = 0;
            if (authority) |a| block_len += "host: \r\n".len + a.len;
            for (req_headers.fields) |f| {
                if (f.name[0] == ':' or std.mem.eql(u8, f.name, "host")) continue;
                block_len += f.name.len + ": \r\n".len + f.value.len;
            }
            // ── one arena block for every request-scoped buffer ──────────────
            // Body scratch, the response buffer and the framer's interface buffer
            // are all fixed sizes known right here, so they are cut from a single
            // allocation. As four separate `arena.alloc` calls they also made the
            // arena take a second chunk from the gpa, so the saving is both the
            // arena's own bookkeeping and one malloc/free pair per request.
            //
            // The header block lies at its end, for the same reason: allocated
            // first and by itself it was the arena's first chunk, and the slab,
            // a hundred times larger, never fitted beside it.
            //
            // ⭐ The `ResponseWriter` too, at the front of the slab. It is ~6 KB
            // (`header_buf` alone is 4 KiB) of which a small response touches a
            // few hundred bytes, and as a local it made this frame 15 KB: on a
            // fiber-per-connection server every connection kept the pages that
            // frame had touched -- spread over five, all dead between requests,
            // measured in the web-server consumer under h2 saturation (2026-09-30). In the arena it
            // goes back after every stream and the next stream reuses it warm.
            const RW = Server.ResponseWriter;
            const scratch_len = 4096;
            // What a tunnel's reader holds is also what its protocol can see at once (`Reader.peek`):
            // as much as over HTTP/1.1 by default.
            const body_len: usize = if (tunnel) 16 * 1024 else scratch_len;
            const framer_buf_len = 256;
            const slab = arena.alignedAlloc(
                u8,
                .of(RW),
                @sizeOf(RW) + body_len + @as(usize, if (streaming) scratch_len else 0) +
                    s.opts.response_buffer_size + framer_buf_len + block_len,
            ) catch return .close;
            var block: Writer = .fixed(slab[slab.len - block_len ..]);
            if (authority) |a| block.print("host: {s}\r\n", .{a}) catch return .close;
            for (req_headers.fields) |f| {
                if (f.name[0] == ':' or std.mem.eql(u8, f.name, "host")) continue;
                block.print("{s}: {s}\r\n", .{ f.name, f.value }) catch return .close;
            }
            const head: h1.RequestHead = .{
                .method = rh.method_token,
                .target = rh.target,
                .http1_0 = false,
                .http2 = true,
                .header_block = block.buffered(),
                .host = authority,
                // Buffered: the exact total, already known. Streaming: whatever
                // the peer declared (null when it declared nothing — legal in
                // h2, where DATA framing carries the length instead).
                .content_length = if (streaming)
                    content_length
                else if (buffered_body.len != 0) buffered_body.len else null,
                .undeclared_body = may_bring_more and content_length == null and !tunnel,
            };
            // The body reader mirrors the h1 shape exactly: a ContentLength
            // decoder (write-through, empty interface buffer) over the collected
            // bytes — a bare `.fixed` Reader would lose its buffered tail on the
            // `discard` path (std drops partial counts under EndOfStream).
            var body_inner: Reader = .fixed(buffered_body);
            // The slab was taken above, with the header block.
            const rw: *RW = @ptrCast(slab[0..@sizeOf(RW)]);
            const body_scratch = slab[@sizeOf(RW)..][0..body_len];
            var cut: usize = @sizeOf(RW) + body_len;
            // Only one of the two body surfaces is ever wired into `body`, so
            // they share `body_scratch`; the streaming one needs a second buffer
            // (see `StreamBody.scratch`) and only takes its slice when it is live.
            var stream_scratch: []u8 = &.{};
            if (streaming) {
                stream_scratch = slab[cut..][0..scratch_len];
                cut += scratch_len;
            }
            // The body passes through these on its way to the handler; zero them
            // before the arena hands the slab back (defers run in reverse, so
            // this runs first). See `Job.deinit`. `zeroize`, not
            // `std.crypto.secureZero` -- this runs on every h2 stream, GET
            // included, and secureZero's byte-at-a-time store showed up as a
            // measured regression on the no-body path (see `zeroize.zig`).
            // Only when a body exists: without one the request body is `.none`
            // below and nothing ever writes `body_scratch`, so a GET pays no
            // 4 KiB wipe of bytes it never touched.
            const body_present = streaming or buffered_body.len != 0;
            defer if (body_present) zeroize.zeroize(body_scratch);
            defer zeroize.zeroize(stream_scratch);
            const body_buf = slab[cut..][0..s.opts.response_buffer_size];
            cut += s.opts.response_buffer_size;
            const framer_buf = slab[cut..][0..framer_buf_len];
            var sb: StreamBody = .init(s, id, arena, .{
                .budget = body_cap,
                .buffer = body_scratch,
                .scratch = stream_scratch,
            });
            // A tunnel has no body, as over HTTP/1.1: its octets are `upgrade_in`'s, once the
            // handler has accepted it. Read as a body they would have no limit at all.
            var body: Server.RequestBody = if (streaming and !tunnel)
                .{ .external = &sb.reader }
            else if (buffered_body.len != 0)
                .{ .limited = .init(&body_inner, buffered_body.len, body_scratch) }
            else
                .{ .none = .fixed("") };
            // Request trailers (§8.1) → the stock `Request.trailer` surface:
            // the decoded fields are re-serialized as a raw CRLF block, which is
            // the shape `Request` already reads on the h1 chunked path. On the
            // streaming surface the trailer HEADERS frame has not arrived yet —
            // it comes after the last DATA — so `StreamBody` fills the very same
            // field in when the body ends. ONE trailer surface either way.
            var trailer_block: ?[]const u8 = null;
            if (!streaming) {
                s.gate.lock();
                const hl_opt = s.jobs.getPtr(id).?.trailers;
                s.gate.unlock();
                if (hl_opt) |hl| {
                    // The field bytes are heap slices owned by the job, which
                    // outlives this call; only the `*Job` needed the lock.
                    var tb: Writer.Allocating = .init(arena);
                    for (hl.fields) |f|
                        tb.writer.print("{s}: {s}\r\n", .{ f.name, f.value }) catch return .close;
                    trailer_block = tb.written();
                }
            }
            var req: Server.Request = .{
                .method = rh.method,
                .method_token = rh.method_token,
                .target = rh.target,
                .path = rh.path,
                .query = rh.query,
                .head = head,
                .body = &body,
                .trailer_block = trailer_block,
                .context = s.opts.context,
                .peer = s.opts.peer,
                .is_tls = s.opts.is_tls,
                .conn_request_index = req_index,
                .io = if (s.server()) |srv| srv.io else null,
                .stream_id = id,
                .protocol = Session.protocol,
                .connect_protocol = rh.connect_protocol,
                .early_data = early_data,
            };
            // Dispatched handlers run beside the connection task, which sees a
            // reset or the end of the connection: `PeerWatch` / `Hold` attach
            // here. Sequential handlers own the connection's only reader.
            const live: held.StreamLiveness = .{
                .ctx = s,
                .id = id,
                .server = s.server(),
                .can_block = s.gate.io == null,
                .attachFn = attachWatcher,
                .detachFn = detachWatcher,
            };
            if (s.opts.dispatcher != null and s.gate.threaded) req.h2_live = &live;
            // Inbound gzip decoding, as `Server.serveOne` wires it: the handler's
            // `req.reader()` reads the plaintext through the flate decoder under
            // the decompressed-byte cap, while `body` stays the raw source. The
            // working memory comes from the stream's arena, and only here, so a
            // stream without a gzip body pays nothing; it held plaintext, so it
            // is zeroed before the arena takes it back, like `body_scratch`.
            var gunzip_body: Server.GunzipBody = undefined;
            const gunzip_scratch: ?*Server.GunzipScratch = if (decode_gzip)
                arena.create(Server.GunzipScratch) catch return .close
            else
                null;
            defer if (gunzip_scratch) |sc| zeroize.zeroize(std.mem.asBytes(sc));
            if (gunzip_scratch) |sc| {
                const src = body.reader();
                const container: std.compress.flate.Container = if (s.opts.verify_inbound_trailer) .raw else .gzip;
                const padded = sc.start(src, container);
                gunzip_body = .init(&sc.decompress.reader, s.opts.max_decompressed_request_bytes, &sc.out);
                gunzip_body.scratch = sc;
                if (s.opts.verify_inbound_trailer) gunzip_body.trailer_check = .{ .source = padded };
                req.decoded = &gunzip_body.reader;
                req.decoded_exceeded = &gunzip_body.exceeded;
            }
            if (streaming) req.body_exceeded = &sb.exceeded;

            // ── run the handler against the stock ResponseWriter ────────────
            var date_buf: [Server.http_date_len]u8 = undefined;
            const date: ?[]const u8 = if (s.opts.now) |n|
                Server.httpDateInto(n, &date_buf)
            else
                null;
            var chunk_buf: [64]u8 = undefined;
            const compression_on = s.opts.compression != null and s.opts.gzip_scratch != null;
            const accept_gzip = compression_on and gzip.acceptsGzip(head.header("accept-encoding"));
            // Dispatched handlers run concurrently on one connection, so the
            // connection's one `gzip_scratch` would be shared between streams (a
            // data race on the deflate state): each such stream that compresses
            // gets its own from the stream's arena instead.
            const gzip_scratch: ?*gzip.Scratch = if (!accept_gzip)
                null
            else if (s.opts.dispatcher != null)
                arena.create(gzip.Scratch) catch return .close
            else
                s.opts.gzip_scratch;
            // The handler writes an ordinary HTTP/1.1 response, as it always
            // has — into the re-framer instead of into memory. Everything
            // `ResponseWriter` gives an h1 handler (gzip, ranges, conditional
            // requests, content negotiation, the trailer surface) therefore
            // works on h2 unchanged, because none of it knows the difference.
            var framer: Framer = .init(s, id, arena, .{
                .hold_cap = @max(s.opts.response_buffer_size, 1),
                .buffer = framer_buf,
                .asks_tunnel = tunnel,
                .connects = rh.method == .connect,
            });
            // §8.1.2.1 wants the pseudo-header first and the sink sees the status
            // last, so its slot is reserved now and filled in `sinkHeadDone`.
            framer.fields.append(arena, .{ .name = ":status", .value = "" }) catch return .close;
            // `initAt`, not `rw.* = .init(...)`: `init` returns by value, and the
            // value was built in a second 6 KB temporary in this frame and copied.
            Server.ResponseWriter.initAt(rw, &framer.interface, body_buf, &chunk_buf, .{
                .head_request = rh.method == .head,
                // No `content-length` on a 2xx to CONNECT (RFC 9110 §9.3.6).
                .tunnelable = rh.method == .connect,
                .upgradable = tunnel,
                .upgrade_in = if (tunnel) &sb.reader else null,
                .date = date,
                .server_name = s.opts.server_name,
                .alt_svc = s.opts.alt_svc,
                .compression = if (compression_on) s.opts.compression else null,
                .gzip_scratch = gzip_scratch,
                .accept_gzip = accept_gzip,
                .encoder_provider = if (compression_on and s.opts.encoder_provider != null) &s.opts.encoder_provider.? else null,
                .accept_encoding = head.header("accept-encoding"),
                // The head crosses as fields: it never becomes HTTP/1.1 text, and
                // nothing parses it back (worth 6,354 instructions per response).
                .field_sink = framer.sink(),
            });
            // Every return below, a detached stream's included: the writer is
            // this stream's (the arena's), and `Detached` pushes raw DATA, never
            // through it.
            defer rw.releaseEncoder();
            sb.req = &req;
            var failed = false;
            var handler_err: ?anyerror = null;
            s.opts.handler(&req, rw) catch |err| {
                failed = true;
                handler_err = err;
            };
            if (framer.left) {
                if (!failed) return .keep;
                reportError(s, .handler_failed, handler_err, 0);
                s.gate.lock();
                defer s.gate.unlock();
                const at = s.jobs.getPtr(id) orelse return .keep;
                if (at.left != null and !at.rst) {
                    stageLeftEnd(s, id, .reset, at.complete);
                    at.rst = true;
                }
                return .keep;
            }
            // A detach intercepts BEFORE `rw.end`, which would terminate the
            // response the handler is asking to keep open. Where the framing
            // cannot keep one, the flag is ignored and the response ends
            // normally — as `ResponseWriter.detach` documents.
            if (!failed and rw.staysOpen() and !rw.handed_over and s.canDetach()) {
                if (detachJob(s, &framer, rw, id, &sb)) return .keep;
            }
            if (!failed) rw.end() catch {
                failed = true; // e.g. body ≠ declared Content-Length
            };
            // Flush what `ResponseWriter` still holds in the framer's own buffer
            // — `end` deliberately does not touch `out`. NOT `framer.interface
            // .flush()`, which is the handler-facing "get it out now" and would
            // release the held DATA frame that END_STREAM has to ride.
            if (!failed) Writer.defaultFlush(&framer.interface) catch {
                failed = true;
            };

            if (framer.unaccepted) {
                // The 2xx of a handler that knows of no tunnel. To the client it
                // would say that one is open (RFC 8441 §5).
                return refuseRequest(s, id, error.TunnelNotServed, 501);
            }
            if (framer.dead) return framer.disp; // stream or connection gone
            if (failed) {
                if (!framer.headers_sent) {
                    // Nothing has touched the wire yet, so the staged response is
                    // simply discarded and a clean status takes its place —
                    // exactly the old behavior, which held for every response
                    // because every response was staged whole.
                    //
                    // As h1 reports it: a body over a cap is the request's fault.
                    if (sb.exceeded) return refuseRequest(s, id, error.BodyTooLarge, 413);
                    if (gunzip_scratch != null and gunzip_body.exceeded) return refuseRequest(s, id, error.DecompressedBodyTooLarge, 413);
                    if (!sb.cut or !wasReported(s, id)) reportError(s, if (handler_err != null) .handler_failed else .server_failed, handler_err, 500);
                    return respondError(s, id, 500);
                }
                if (!sb.cut or !wasReported(s, id)) reportError(s, if (handler_err != null) .handler_failed else .server_failed, handler_err, 0);
                // Part of the response IS on the wire and cannot be retracted.
                // h1 closes the connection here; h2 can do better and kill just
                // this stream (§5.4.2) — the client sees a failed stream instead
                // of a truncated body silently passed off as complete.
                s.gate.lock();
                defer s.gate.unlock();
                // A tunnel that breaks off says CANCEL (RFC 8441 §5, RFC 9220 §3).
                return s.abort(id, if (framer.tunnel) .canceled else .internal);
            }
            if (framer.finish() == .close) return .close;
            if (rw.connectionMustClose()) {
                // The handler asked for `Connection: close` — h2 has no such
                // header, the equivalent is a graceful GOAWAY (§6.8).
                s.gate.lock();
                defer s.gate.unlock();
                s.goAway();
                return .close;
            }
            return .keep;
        }

        /// RST_STREAM(PROTOCOL_ERROR): the answer to a malformed request
        /// (§8.1.1). No response head goes out first -- the RFC permits one, but
        /// a peer that sees HEADERS on a stream it is about to have reset has to
        /// guess which of the two is the answer, and the conformance suites
        /// read the first frame.
        fn protocolError(s: *Session, id: StreamId, why: Server.RefusedError) Disposition {
            reportRefusal(s, id, why, 0);
            s.gate.lock();
            defer s.gate.unlock();
            return s.abort(id, .malformed);
        }

        /// A request that is answered without its handler, or in its place, for
        /// what the client sent.
        fn refuseRequest(s: *Session, id: StreamId, why: Server.RefusedError, status: u16) Disposition {
            reportRefusal(s, id, why, status);
            return respondError(s, id, status);
        }

        /// Once for a request: the owner may find another fault in what comes
        /// behind, or has found one already.
        fn reportRefusal(s: *Session, id: StreamId, why: Server.RefusedError, status: u16) void {
            const first = first: {
                s.gate.lock();
                defer s.gate.release();
                break :first refused(s, id);
            };
            if (first) reportError(s, .request_refused, why, status);
        }

        /// `Job.reported`.
        fn wasReported(s: *Session, id: StreamId) bool {
            s.gate.lock();
            defer s.gate.release();
            return if (s.jobs.getPtr(id)) |job| job.reported else false;
        }

        /// Minimal error response on one stream (h1 `respondError` parity:
        /// status + text/plain reason body, END_STREAM), leaving the connection
        /// alive. To a HEAD request the head alone goes out, the same one,
        /// `content-length` included (RFC 9110 §9.3.2). Always returns `.keep`
        /// so callers can `return respondError(s, ...)`.
        ///
        /// **Invariant 1** (the other HPACK encode site besides `Framer
        /// .sendHead`): the whole response — encode, stage, flush — is one
        /// critical section. Callers must NOT hold `mu`.
        fn respondError(s: *Session, id: StreamId, status: u16) Disposition {
            s.gate.lock();
            defer s.gate.unlock();
            // The job of the request is there until the answer is out.
            const preview: RequestPreview = .{ .fields = s.jobs.getPtr(id).?.headers.fields };
            return answer(s, id, status, preview.method() == .head);
        }

        /// The same for a request that never became a job: its head was too
        /// large to read, say. The fields every answer of the server's own has
        /// (`date`, `server`, `alt-svc`, `error_headers`) are on it too.
        /// `head_only`: it is known to be a HEAD request. `on_error` is not
        /// told. **Caller holds the gate.**
        pub fn answer(s: *Session, id: StreamId, status: u16, head_only: bool) Disposition {
            const reason = Server.reasonPhrase(status);
            var status_buf: [8]u8 = undefined;
            var len_buf: [8]u8 = undefined;
            var body_buf: [64]u8 = undefined;
            const status_str = std.mem.print(&status_buf, "{d}", .{status}) catch unreachable;
            const body_text = std.mem.print(&body_buf, "{s}\n", .{reason}) catch unreachable;
            const len_str = std.mem.print(&len_buf, "{d}", .{body_text.len}) catch unreachable;
            // h1 parity (`Server.writeErrorResponse`): `date` and `server` on the
            // codec's own answers too. RFC 9110 §6.6.1 wants `Date` on a 4xx from
            // a server with a clock, and these are the answers no handler ever
            // saw to add one.
            var date_buf: [Server.http_date_len]u8 = undefined;
            var fields: [6 + Server.max_error_headers]hpack.Field = undefined;
            var lower_names: [Server.max_error_headers][64]u8 = undefined;
            var n: usize = 0;
            fields[n] = .{ .name = ":status", .value = status_str };
            n += 1;
            if (s.opts.now) |now| {
                fields[n] = .{ .name = "date", .value = Server.httpDateInto(now, &date_buf) };
                n += 1;
            }
            if (s.opts.server_name) |sn| {
                fields[n] = .{ .name = "server", .value = sn };
                n += 1;
            }
            if (s.opts.alt_svc) |v| if (status != 421) {
                var named = false;
                var eh = Server.usableErrorHeaders(s.opts.error_headers);
                while (eh.next()) |h| named = named or std.ascii.eqlIgnoreCase(h.name, "alt-svc");
                if (!named) {
                    fields[n] = .{ .name = "alt-svc", .value = v };
                    n += 1;
                }
            };
            fields[n] = .{ .name = "content-type", .value = "text/plain" };
            n += 1;
            fields[n] = .{ .name = "content-length", .value = len_str };
            n += 1;
            var it = Server.usableErrorHeaders(s.opts.error_headers);
            var used: usize = 0;
            while (it.next()) |h| {
                if (h.name.len > lower_names[used].len) continue; // a name over 64 bytes is not a security header
                fields[n] = .{ .name = std.ascii.lowerString(&lower_names[used], h.name), .value = h.value };
                n += 1;
                used += 1;
            }
            return s.sendAnswer(id, fields[0..n], if (head_only) "" else body_text);
        }

        /// Cap on one line of the staged chunked framing (a chunk-size line or a
        /// trailer field): the cap is here so that a framing bug cannot become
        /// unbounded growth. (Its companion `max_staged_head` went away with the
        /// staged head itself -- the response head now crosses as fields, bounded by
        /// `ResponseWriter`'s own `max_response_headers`.)
        const max_staged_line: usize = 4096;
        /// A trailer may be one another server sent (`ResponseWriter.endWithTrailers`).
        const max_trailer_line: usize = 64 * 1024;

        /// Re-frames the HTTP/1.1 response `ResponseWriter` produces into HTTP/2
        /// frames **while it is being produced** — a `std.Io.Writer` the response
        /// writer drains into, instead of the `Writer.Allocating` it used to fill.
        ///
        /// ## Why this shape, and what the alternatives would have cost
        ///
        /// The old path staged the whole HTTP/1.1 response in memory, waited for the
        /// handler to return, and re-framed it. That staging is what buys h2 every
        /// h1 response feature for free — gzip, ranges, conditional requests,
        /// content negotiation, the response-trailer surface are each written once,
        /// against `ResponseWriter`, and none of them knows which protocol it is on.
        /// What it costs is that no byte can leave before the last byte is written,
        /// so an unbounded response has to fit in memory first.
        ///
        /// The transformation here is the SAME one, moved from "after" to "during":
        /// an HTTP/1.1 response is self-describing, so re-framing it as a pipe needs
        /// nothing that re-framing it from a buffer did not already need. That is
        /// the entire argument for this design — there is exactly ONE response path,
        /// not a streaming one beside a buffered one, so no `ResponseWriter` feature
        /// can quietly work on one and not the other, and neither can rot.
        ///
        /// The two alternatives, and their price:
        ///   * **A streaming-only second handler type** taking an h2-native writer.
        ///     It never has to parse anything, which is genuinely simpler — but
        ///     every `ResponseWriter` feature would then be either reimplemented
        ///     against it or missing from it, and the two would drift on exactly the
        ///     details (framing, END_STREAM placement, trailer rules) where drift is
        ///     silent rather than loud.
        ///   * **Teaching `ResponseWriter` an h2 framing mode**, so no HTTP/1.1
        ///     bytes are generated at all. Less work at runtime, and no parser — but
        ///     it puts a protocol branch through the one type every h1 handler and
        ///     all 373 tests already run through, and it inverts the module's
        ///     layering: `Server.zig` would have to know about HPACK.
        ///
        /// ## Framing: one frame of lookahead, in two places
        ///
        /// So that a response fitting the `ResponseWriter` buffer is framed
        /// BYTE-IDENTICALLY to the old staging path — HEADERS, then one DATA frame
        /// carrying END_STREAM — while a longer one streams:
        ///   * the response HEADERS frame is withheld until either the first body
        ///     octet or a `commitHead` (it then goes out **without** END_STREAM,
        ///     which gets an empty DATA frame if no body follows, after a HEAD, 204
        ///     or 304 too) or `finish` (it then
        ///     carries END_STREAM, when there is neither body nor trailer section);
        ///   * up to `hold_cap` body octets are withheld, so END_STREAM can ride the
        ///     final DATA frame rather than needing an empty one behind it (§8.1).
        ///
        /// `interface.flush` — what a handler calls to push an SSE event out — is
        /// the deliberate exception: it releases the held octets, and pays for it
        /// with one empty END_STREAM DATA frame at the end of the response.
        const Framer = struct {
            s: *Session,
            id: StreamId,
            /// Request-scoped; holds the HPACK field names/values until they are
            /// encoded, the framer's own interface buffer, and every list below --
            /// nothing in a framer outlives its request, so nothing needs an
            /// allocator that does.
            arena: Allocator,
            hold_cap: usize,
            /// Backs the `:status` field's value until `sendHead` encodes it.
            status_buf: [5]u8 = undefined,
            /// Backs the `content-length` value until `sendHead` encodes it.
            clen_buf: [20]u8 = undefined,

            /// Set once the head has crossed as fields; body octets may follow.
            head_done: bool = false,
            /// Parsed response fields, waiting for `sendHead`.
            fields: std.ArrayList(hpack.Field) = .empty,
            headers_sent: bool = false,
            /// `ResponseWriter.commitHead`: a flush sends the head without a body.
            committed: bool = false,
            /// The staged response uses chunked framing (declared trailers, gzip, or
            /// a body that outgrew the `ResponseWriter` buffer).
            chunked: bool = false,
            /// Body octets withheld so END_STREAM can ride the last DATA frame.
            held: std.ArrayList(u8) = .empty,
            /// The request is an extended CONNECT; `tunnel`: the handler took it.
            asks_tunnel: bool,
            tunnel: bool = false,
            /// The handler left it to the connection: nothing more comes through here.
            left: bool = false,
            /// The request is a CONNECT without a `:protocol`.
            connects: bool,
            /// It was answered with a 2xx and not taken: nothing of that is sent.
            unaccepted: bool = false,
            /// The staged trailer section, as h2 fields (§8.1).
            trailers: std.ArrayList(hpack.Field) = .empty,

            // Chunked-decoder state (push mode: the pull-mode `h1.ChunkedReader`
            // needs a reader to pull from, and the whole point here is that there is
            // no complete buffer to give it).
            cstate: enum { size, data, data_crlf, trailer, done } = .size,
            cleft: usize = 0,
            crlf_seen: u8 = 0,
            line: std.ArrayList(u8) = .empty,

            /// Sticky: nothing more may be sent on this stream. `disp` is what
            /// `serveJob` should return.
            dead: bool = false,
            disp: Disposition = .keep,
            interface: Writer,

            const InitOptions = struct { hold_cap: usize, buffer: []u8, asks_tunnel: bool, connects: bool };

            fn init(s: *Session, id: StreamId, arena: Allocator, opts: InitOptions) Framer {
                return .{
                    .s = s,
                    .id = id,
                    .arena = arena,
                    .hold_cap = opts.hold_cap,
                    .asks_tunnel = opts.asks_tunnel,
                    .connects = opts.connects,
                    .interface = .{
                        .vtable = &.{ .drain = drainFn, .flush = flushFn },
                        .buffer = opts.buffer,
                    },
                };
            }

            /// The response head reaches the framer as fields: the handler's writer
            /// calls `sinkPut` per field and `sinkHeadDone` at the end, and no HTTP/1.1
            /// text is produced or parsed anywhere on the way.
            fn sink(f: *Framer) Server.ResponseWriter.FieldSink {
                return .{ .ctx = f, .put = sinkPut, .head_done = sinkHeadDone, .interim = sinkInterim, .commit = sinkCommit, .tunnel = sinkTunnel, .undo = sinkUndo, .cut = sinkCut, .leave = sinkLeave };
            }

            /// `Server.Upgraded.leave`, with everything written before it flushed.
            fn sinkLeave(ctx: *anyopaque, t: *LeftTunnel, pending: []const u8) LeftTunnel.LeaveError!void {
                if (comptime !takes_left) return error.Unsupported;
                const f: *Framer = @ptrCast(@alignCast(ctx));
                const s = f.s;
                if (!s.gate.threaded) return error.Unsupported;
                if (f.dead) return error.Closed;
                std.debug.assert(f.tunnel and f.headers_sent and !f.left);
                s.gate.lock();
                defer s.gate.unlock();
                if (s.gate.gone.load(.acquire)) return error.Closed;
                const job = s.jobs.getPtr(f.id) orelse return error.Closed;
                if (job.rst or job.cut) return error.Closed;
                t.session = s;
                t.vtable = &left_vtable;
                t.id = f.id;
                t.ended = false;
                t.midway = false;
                t.next = null;
                t.over.store(false, .release);
                job.left = t;
                s.gate.left += 1;
                f.left = true;
                // What came before, in its order: first what the handler's reader
                // had taken already, then what waits here.
                if (pending.len != 0) giveLeft(s, f.id, t, pending);
                const unread = job.unread();
                const n = unread.len;
                if (n != 0) {
                    if (!job.rst) giveLeft(s, f.id, t, unread);
                    job.consume(n);
                    s.credit(f.id, n);
                }
                // Nothing waits there any more, and a tunnel lives long.
                job.body.clearAndFree(s.gpa);
            }

            fn sinkCommit(ctx: *anyopaque) void {
                const f: *Framer = @ptrCast(@alignCast(ctx));
                f.committed = true;
            }

            /// The head that comes next opens the tunnel. The flush behind it sends it.
            fn sinkTunnel(ctx: *anyopaque) void {
                const f: *Framer = @ptrCast(@alignCast(ctx));
                std.debug.assert(f.asks_tunnel);
                f.tunnel = true;
            }

            fn sinkUndo(ctx: *anyopaque) void {
                const f: *Framer = @ptrCast(@alignCast(ctx));
                f.fields.shrinkRetainingCapacity(1); // `:status`
                f.tunnel = false;
            }

            fn sinkCut(ctx: *anyopaque) void {
                const f: *Framer = @ptrCast(@alignCast(ctx));
                f.s.gate.lock();
                defer f.s.gate.unlock();
                const job = f.s.jobs.getPtr(f.id) orelse return;
                job.cut = true;
                f.s.gate.announce();
            }

            fn sinkInterim(ctx: *anyopaque, status: u16, headers: []const http.Header) Writer.Error!void {
                const f: *Framer = @ptrCast(@alignCast(ctx));
                if (f.dead) return error.WriteFailed;
                const list = f.arena.alloc(hpack.Field, headers.len + 1) catch return f.die(.close);
                var digits: [5]u8 = undefined;
                list[0] = .{ .name = ":status", .value = std.mem.print(&digits, "{d}", .{status}) catch unreachable };
                for (headers, list[1..]) |hd, *to| to.* = .{
                    .name = std.ascii.allocLowerString(f.arena, hd.name) catch return f.die(.close),
                    .value = std.mem.trim(u8, hd.value, " \t"),
                };
                f.s.gate.lock();
                defer f.s.gate.unlock();
                switch (f.s.sendInterim(f.id, list)) {
                    .ok => {},
                    .gone => return f.die(.keep),
                    .closed => return f.die(.close),
                }
            }

            fn sinkPut(ctx: *anyopaque, name: []const u8, value: []const u8) Writer.Error!void {
                const f: *Framer = @ptrCast(@alignCast(ctx));
                // §8.2.2: connection-specific headers never cross into h2.
                if (isConnectionSpecific(name)) return;
                // §8.2.1 is settled before a field reaches here, by construction rather
                // than by re-walking every octet of every field of every response (a
                // check here measured 600 instructions per response -- 4% of the whole
                // h2 path -- to re-answer a question with two known answers):
                //
                //   * names: `setHeader` is the only way into the header table and
                //     rejects anything that is not a token; `ResponseWriter.lowerName`
                //     lowercases what it hands over. The rest are literals in this file.
                //   * values: `setHeader` rejects CR/LF/NUL/control bytes at set time, `begin`
                //     holds `server_name` and `alt_svc` once per connection, and the others are
                //     generated here (the date, the content-length digits).
                //
                // The assert is what keeps that a fact rather than a belief: it runs in
                // Debug and ReleaseSafe, which is what the test suite and the gate build,
                // so a new path that forwards a field from somewhere else trips it there
                // instead of putting it on the wire.
                // The assert is what keeps that a fact rather than a belief: it runs in
                // Debug and ReleaseSafe, which is what the test suite and the gate build,
                // so a new path that forwards a field from somewhere else trips it there
                // instead of putting it on the wire. In ReleaseFast the whole block is
                // gone -- measured at 15 instructions per response, inside the
                // instrument's own noise.
                if (std.debug.runtime_safety) {
                    for (name) |c| std.debug.assert(!std.ascii.isUpper(c) and h1.isTchar(c));
                    std.debug.assert(h1.isValidFieldValue(value));
                }
                f.fields.append(f.arena, .{ .name = name, .value = value }) catch
                    return f.die(.close);
            }

            fn sinkHeadDone(
                ctx: *anyopaque,
                status: u16,
                chunked: bool,
                content_length: ?u64,
            ) Writer.Error!void {
                const f: *Framer = @ptrCast(@alignCast(ctx));
                if (f.dead) return error.WriteFailed;
                if (f.asks_tunnel and !f.tunnel and status >= 200 and status < 300) {
                    f.unaccepted = true;
                    return f.die(.keep);
                }
                f.chunked = chunked;
                f.fields.items[0].value = std.mem.print(&f.status_buf, "{d}", .{status}) catch
                    return f.die(.close);
                if (content_length) |n| {
                    const text = std.mem.print(&f.clen_buf, "{d}", .{n}) catch
                        return f.die(.close);
                    f.fields.append(f.arena, .{ .name = "content-length", .value = text }) catch
                        return f.die(.close);
                }
                f.head_done = true;
            }

            fn drainFn(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
                const f: *Framer = @alignCast(@fieldParentPtr("interface", w));
                const buffered = w.buffer[0..w.end];
                w.end = 0;
                try f.feed(buffered);
                var consumed: usize = 0;
                for (data[0 .. data.len - 1]) |d| {
                    try f.feed(d);
                    consumed += d.len;
                }
                const last = data[data.len - 1];
                for (0..splat) |_| try f.feed(last);
                consumed += last.len * splat;
                return consumed;
            }

            /// A handler-driven flush (`ResponseWriter.flush`: SSE, long poll,
            /// progressive output) means "these bytes must reach the client now", so
            /// the held DATA frame goes out too — the one case where END_STREAM
            /// cannot ride the last body frame and gets an empty one of its own.
            fn flushFn(w: *Writer) Writer.Error!void {
                const f: *Framer = @alignCast(@fieldParentPtr("interface", w));
                try Writer.defaultFlush(w);
                // Without a body octet so far. A mere flush has no head to send then:
                // nothing is lost if the response turns into an error yet.
                if ((f.tunnel or f.committed) and !f.headers_sent) {
                    if (f.dead or !f.head_done) return error.WriteFailed;
                    try f.sendHead(false);
                    if (f.tunnel) {
                        f.s.gate.lock();
                        defer f.s.gate.unlock();
                        f.s.tunnelOpened(f.id);
                    }
                }
                if (f.held.items.len != 0) {
                    try f.emit(f.held.items, false);
                    f.held.clearRetainingCapacity();
                }
                // Nobody else sends what is staged before the handler returns.
                if (Session.inline_handlers and !f.s.gate.threaded and !f.dead)
                    f.s.sendStaged() catch return f.die(.close);
            }

            /// Mark the stream unusable and report it to `ResponseWriter` as a write
            /// failure, which is how the handler learns to stop.
            fn die(f: *Framer, disp: Disposition) Writer.Error {
                if (!f.dead) {
                    f.dead = true;
                    f.disp = disp;
                }
                return error.WriteFailed;
            }

            /// The stream ends by our own word. No more of the request comes then, so a handler
            /// that reads on is told, instead of waiting for it. With the gate held.
            fn giveUp(f: *Framer, why: Abort) Writer.Error {
                const disp = f.s.abort(f.id, why);
                if (f.s.jobs.getPtr(f.id)) |job| job.kill();
                // Another task of the handler may be the one that reads.
                f.s.gate.announce();
                return f.die(disp);
            }

            /// Body octets only. The head never comes through here: the writer hands it
            /// over as fields (`sinkPut`/`sinkHeadDone`) before any body byte drains, so
            /// what arrives is either the body itself or, when the response is chunked,
            /// the body inside chunked framing that this strips back off.
            fn feed(f: *Framer, bytes: []const u8) Writer.Error!void {
                if (f.dead or f.left) return error.WriteFailed;
                // A body before a head would mean a `ResponseWriter` that drained
                // without calling `writeHead`, which it does not do.
                std.debug.assert(f.head_done);
                var rest = bytes;
                while (rest.len != 0) {
                    if (!f.chunked) {
                        try f.push(rest);
                        return;
                    }
                    rest = try f.feedChunked(rest);
                }
            }

            /// One step of the push-mode chunked decoder; returns the unconsumed
            /// tail. Chunk payload becomes DATA, the trailer section becomes h2
            /// trailer fields (§8.1).
            fn feedChunked(f: *Framer, bytes: []const u8) Writer.Error![]const u8 {
                switch (f.cstate) {
                    .size, .trailer => {
                        const nl = std.mem.findScalar(u8, bytes, '\n') orelse {
                            try f.appendLine(bytes);
                            return "";
                        };
                        try f.appendLine(bytes[0 .. nl + 1]);
                        const rest = bytes[nl + 1 ..];
                        const line = std.mem.trimEnd(u8, f.line.items, "\r\n");
                        defer f.line.clearRetainingCapacity();
                        if (f.cstate == .size) {
                            if (line.len == 0) return rest; // tolerate a stray CRLF
                            const end = std.mem.findScalar(u8, line, ';') orelse line.len;
                            const n = std.fmt.parseInt(usize, line[0..end], 16) catch
                                return f.die(.close);
                            if (n == 0) {
                                f.cstate = .trailer; // the last-chunk line
                            } else {
                                f.cleft = n;
                                f.cstate = .data;
                            }
                        } else if (line.len == 0) {
                            f.cstate = .done; // blank line: end of the trailer section
                        } else {
                            const colon = std.mem.findScalar(u8, line, ':') orelse
                                return f.die(.close);
                            // The names were already vetted by `ResponseWriter`'s
                            // trailer filter (RFC 9110 §6.5.1 + the `Trailer`
                            // advert), which is also what keeps a pseudo-header out
                            // of this block — `:`-prefixed names never make it into
                            // the staged response at all.
                            const name = std.ascii.allocLowerString(
                                f.arena,
                                std.mem.trim(u8, line[0..colon], " \t"),
                            ) catch return f.die(.close);
                            const value = f.arena.dupe(
                                u8,
                                std.mem.trim(u8, line[colon + 1 ..], " \t"),
                            ) catch return f.die(.close);
                            f.trailers.append(f.arena, .{ .name = name, .value = value }) catch
                                return f.die(.close);
                        }
                        return rest;
                    },
                    .data => {
                        const n = @min(f.cleft, bytes.len);
                        try f.push(bytes[0..n]);
                        f.cleft -= n;
                        if (f.cleft == 0) f.cstate = .data_crlf;
                        return bytes[n..];
                    },
                    .data_crlf => {
                        const n = @min(@as(usize, 2 - f.crlf_seen), bytes.len);
                        f.crlf_seen += @intCast(n);
                        if (f.crlf_seen == 2) {
                            f.crlf_seen = 0;
                            f.cstate = .size;
                        }
                        return bytes[n..];
                    },
                    .done => return "", // nothing follows the trailer section
                }
            }

            fn appendLine(f: *Framer, bytes: []const u8) Writer.Error!void {
                f.line.appendSlice(f.arena, bytes) catch return f.die(.close);
                if (f.cstate != .trailer) return if (f.line.items.len > max_staged_line) f.die(.close);
                if (f.line.items.len <= max_trailer_line) return;
                // The handler's affair: the other streams of the connection go on.
                f.s.gate.lock();
                defer f.s.gate.unlock();
                return f.giveUp(.internal);
            }

            /// Body octets, framing already stripped: everything above `hold_cap`
            /// goes to the wire now, the tail waits for END_STREAM.
            fn push(f: *Framer, bytes: []const u8) Writer.Error!void {
                if (bytes.len == 0) return;
                if (!f.headers_sent) try f.sendHead(false); // a body exists: no END_STREAM
                if (f.held.items.len + bytes.len <= f.hold_cap) {
                    f.held.appendSlice(f.arena, bytes) catch return f.die(.close);
                    return;
                }
                if (f.held.items.len != 0) {
                    try f.emit(f.held.items, false);
                    f.held.clearRetainingCapacity();
                }
                if (bytes.len > f.hold_cap) {
                    const n = bytes.len - f.hold_cap;
                    try f.emit(bytes[0..n], false);
                    f.held.appendSlice(f.arena, bytes[n..]) catch return f.die(.close);
                } else {
                    f.held.appendSlice(f.arena, bytes) catch return f.die(.close);
                }
            }

            /// **Invariant 1 — stateful HPACK.** The encoder's dynamic table is
            /// connection-global and every emitted block is an *edit* to it, so the
            /// encode and the append to `wire` are ONE critical section.
            /// Split them across two threads and each block is still individually
            /// well-formed while referring to a table state the peer never reached:
            /// silent corruption of somebody else's headers, not a crash. (The
            /// send is outside it: `Gate.leave`.)
            fn sendHead(f: *Framer, end_stream: bool) Writer.Error!void {
                f.s.gate.lock();
                defer f.s.gate.unlock();
                switch (f.s.sendFields(f.id, f.fields.items, end_stream)) {
                    .ok => f.headers_sent = true,
                    .gone => return f.die(.keep),
                    .closed => return f.die(.close),
                }
                if (!f.connects or f.fields.items[0].value[0] != '2') return;
                const job = f.s.jobs.getPtr(f.id) orelse return;
                job.tunnel = true;
                f.s.gate.tunnels += 1;
                f.s.tunnelOpened(f.id);
                // A task that waits for a body waits for a tunnel's octets now.
                f.s.gate.announce();
            }

            /// Put `body` on the wire as DATA under §5.2 flow control: send what the
            /// connection + stream windows allow (`Session.sendData`), and when both
            /// are shut keep reading the connection until a WINDOW_UPDATE opens room.
            ///
            /// The pump is what makes bidirectional streaming work: a handler
            /// blocked writing its response keeps the receive side live, so the
            /// request body it is also reading continues to arrive.
            /// **Invariant 3 — flow control is check-then-act.** The two windows are
            /// signed and §6.9.1 forbids them going negative; if they do, it is the
            /// **peer** that GOAWAYs us. Reading the window and consuming it are one
            /// critical section here, so two handlers cannot both observe the same
            /// room and both spend it. What is deliberately outside the section is
            /// the *wait*: yielding while holding `mu` would keep the connection task
            /// from ever delivering the WINDOW_UPDATE being waited for.
            fn emit(f: *Framer, body: []const u8, end_stream: bool) Writer.Error!void {
                const s = f.s;
                var off: usize = 0;
                var stall: Gate.Stall = .{};
                // Waits for a better stream, not for the peer (`yields`).
                var later = false;
                while (off < body.len) {
                    var seen: u32 = undefined;
                    const taken: Taken = blk: {
                        s.gate.lock();
                        defer s.gate.unlock();
                        seen = s.gate.ticket();
                        if (later) s.gate.yielding -= 1;
                        later = false;
                        // A job given up ends the wait for room, whatever the
                        // session knows of its stream (`dropJob`, `takeBody`).
                        if (s.jobs.getPtr(f.id)) |job| if (job.rst) break :blk .gone;
                        if (yields(s, f.id)) {
                            s.jobs.getPtr(f.id).?.wants = true;
                            later = true;
                            s.gate.yielding += 1;
                            // The peer is not who holds it up.
                            stall = .{ .bounded = false };
                            break :blk .none;
                        }
                        if (!stall.bounded) stall = .{};
                        const taken = s.sendData(f.id, body[off..], end_stream);
                        if (s.gate.ordered) tookTurn(s, f.id, taken, body.len - off);
                        break :blk taken;
                    };
                    switch (taken) {
                        .some => |n| {
                            off += n;
                            stall = .{}; // the stream moved: a new wait, a new clock
                        },
                        .none => waitForPeer(s, f.id, seen, &stall, if (later) .turn else .credit) catch |err| switch (err) {
                            // (`yielding` stays: nobody looks at it any more.)
                            error.Closed => return f.die(.close),
                            // The handler was canceled waiting for credit, or the
                            // peer granted none for `stall_timeout_ms`. Part of the
                            // response is on the wire: end just this stream
                            // (§5.4.2), the connection stays.
                            error.Canceled, error.Stalled => {
                                s.gate.lock();
                                defer s.gate.unlock();
                                if (later) s.gate.yielding -= 1;
                                if (s.gate.ordered) wantsNoMore(s, f.id);
                                return f.giveUp(.canceled);
                            },
                        },
                        .gone => return f.die(.keep),
                        .closed => return f.die(.close),
                    }
                }
                if (end_stream and body.len == 0) {
                    // Post-flush: the last real DATA frame is long gone, so
                    // END_STREAM needs a frame of its own.
                    s.gate.lock();
                    defer s.gate.unlock();
                    switch (s.sendEnd(f.id)) {
                        .ok => {},
                        .gone => return f.die(.keep),
                        .closed => return f.die(.close),
                    }
                }
            }

            /// The handler is done and `ResponseWriter.end` has run: release the
            /// held frames with END_STREAM in the one place §8.1 allows it.
            ///
            /// §8.1: END_STREAM belongs on the LAST thing sent. With a trailer
            /// section that is the trailing HEADERS frame — never the response
            /// HEADERS, and never the final DATA frame. Getting this wrong loses the
            /// trailers *silently*: measured against curl 8.18/nghttp2 1.68, a peer
            /// that already saw END_STREAM discards the later HEADERS frame and
            /// still reports the transfer as successful, so nothing but an explicit
            /// "were the trailers surfaced?" check catches it.
            fn finish(f: *Framer) Disposition {
                if (f.dead) return f.disp;
                // `ResponseWriter.end` always terminates a chunked body (0-chunk +
                // the blank line), so by now the decoder must have reached the end
                // of the staged message. If it has not, the staged framing and this
                // decoder disagree and the body would be silently truncated — kill
                // the stream instead of shipping a short body as a complete one.
                if (f.chunked and f.cstate != .done) {
                    if (f.headers_sent) {
                        f.s.gate.lock();
                        defer f.s.gate.unlock();
                        return f.s.abort(f.id, .internal);
                    }
                    return respondError(f.s, f.id, 500);
                }
                if (!f.head_done) return respondError(f.s, f.id, 500);
                const has_trailers = f.trailers.items.len != 0;
                var ended = false;
                if (!f.headers_sent) {
                    ended = f.held.items.len == 0 and !has_trailers;
                    f.sendHead(ended) catch return f.disp;
                }
                if (f.held.items.len != 0) {
                    f.emit(f.held.items, !has_trailers) catch return f.disp;
                    f.held.clearRetainingCapacity();
                } else if (!has_trailers and !ended) {
                    f.emit("", true) catch return f.disp;
                }
                if (has_trailers) {
                    // **Invariant 1** again: the trailer block is a second edit to
                    // the same dynamic table.
                    f.s.gate.lock();
                    defer f.s.gate.unlock();
                    switch (f.s.sendFields(f.id, f.trailers.items, true)) {
                        .ok => {},
                        .gone => return .keep,
                        .closed => return .close,
                    }
                }
                return .keep;
            }
        };

        /// The handler-facing request body on the streaming surface (§8.1 read
        /// side): DATA frames as they land, rather than after the last one.
        ///
        /// Reads block only while nothing has arrived — pumping the connection,
        /// which advances every other stream and keeps the response side live —
        /// and end at END_STREAM, never at a lull in the DATA frames. Taking octets
        /// is what returns their §6.9 window credit (`Session.credit`), so unread
        /// octets cannot outgrow the advertised receive window however slowly the
        /// handler reads. `Options.max_body_bytes` still bounds the whole body, the
        /// way `RequestBody.Capped` does it on the h1 chunked path: the read fails
        /// once it is crossed, and `serveJob` turns that into a 413 when nothing has
        /// been sent yet.
        const StreamBody = struct {
            s: *Session,
            id: StreamId,
            arena: Allocator,
            /// Set by `serveJob` before the handler runs: where the trailer section
            /// is deposited once the body ends, so `Request.trailer` /
            /// `iterateTrailers` are the same surface on both protocols.
            req: ?*Server.Request = null,
            trailers_done: bool = false,
            /// `max_body_bytes` still allowed; null = unlimited, as a tunnel is.
            budget: ?u64,
            /// The cap was crossed — `serveJob` answers 413 rather than 500.
            exceeded: bool = false,
            /// A read failed because the stream is gone: reset by either side, or
            /// cut. A handler that fails after that may do so for that reason.
            cut: bool = false,
            /// A staging copy of the octets handed over. The handler's sink can
            /// re-enter `pump` (an echo handler writes into the response framer,
            /// which pumps when the send window shuts), and a slice into the job's
            /// body would not survive that: `onData` may append to — and therefore
            /// reallocate — the very buffer we would be copying out of.
            scratch: []u8,
            reader: Reader,

            const InitOptions = struct {
                budget: ?u64,
                buffer: []u8,
                scratch: []u8,
            };

            fn init(s: *Session, id: StreamId, arena: Allocator, opts: InitOptions) StreamBody {
                return .{
                    .s = s,
                    .id = id,
                    .arena = arena,
                    .budget = opts.budget,
                    .scratch = opts.scratch,
                    .reader = .{
                        .vtable = &.{ .stream = streamFn, .readVec = refillReadVec },
                        .buffer = opts.buffer,
                        .seek = 0,
                        .end = 0,
                    },
                };
            }

            const Step = enum { copied, wait, eof, fail, exceeded };

            fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
                const b: *StreamBody = @alignCast(@fieldParentPtr("reader", r));
                // Every call returns as soon as it copied something, so one call is
                // one wait: its clock starts at the first `waitForPeer`.
                var stall: Gate.Stall = .{};
                // Nobody reads the connection any more. What it brought last may
                // have arrived together with its end: look once more.
                var closed = false;
                while (true) {
                    var n: usize = 0;
                    var seen: u32 = undefined;
                    // **Invariants 4+5**: the `*Job` is re-derived under `mu` and
                    // never leaves this section — `onData` may append to (and so
                    // reallocate) `job.body` from the connection task at any moment,
                    // and the map rehashes when a new stream is admitted.
                    const step: Step = blk: {
                        b.s.gate.lock();
                        defer b.s.gate.unlock();
                        seen = b.s.gate.ticket();
                        const job = b.s.jobs.getPtr(b.id) orelse break :blk .fail;
                        if (job.cut) break :blk .fail;
                        if (job.tunnel) {
                            // It has no size, and may be quiet for as long as it likes.
                            b.budget = null;
                            stall.bounded = false;
                        }
                        const src = limit.sliceConst(job.unread());
                        if (src.len != 0) {
                            n = @min(src.len, b.scratch.len);
                            if (b.budget) |left| {
                                if (n > left) break :blk .exceeded;
                                b.budget = left - n;
                            }
                            @memcpy(b.scratch[0..n], src[0..n]);
                            break :blk .copied;
                        }
                        // Only END_STREAM ends the body — a lull in the DATA frames
                        // does not, and neither does a trailer section that has not
                        // landed.
                        if (job.complete) {
                            b.materializeTrailers();
                            break :blk .eof;
                        }
                        // The loss is told after what arrived before it, as on
                        // HTTP/1.1: a cut body ends in an error, never in an end.
                        if (job.rst or closed) break :blk .fail;
                        break :blk .wait;
                    };
                    switch (step) {
                        .fail => {
                            b.cut = true;
                            return error.ReadFailed;
                        },
                        .exceeded => {
                            b.exceeded = true;
                            return error.ReadFailed;
                        },
                        .eof => return error.EndOfStream,
                        // Canceled and Stalled too: `Reader.Error` cannot carry them.
                        // The job's body is then unread, and `finishJob` resets the
                        // stream.
                        .wait => waitForPeer(b.s, b.id, seen, &stall, if (stall.bounded) .body else .tunnel) catch |err| switch (err) {
                            error.Closed => closed = true,
                            error.Canceled, error.Stalled => return error.ReadFailed,
                        },
                        .copied => {
                            // Outside the lock on purpose: this write can re-enter
                            // the connection through `Framer` (see `scratch`), which
                            // takes `mu` for itself.
                            try w.writeAll(b.scratch[0..n]);
                            b.s.gate.lock();
                            defer b.s.gate.unlock();
                            const jp = b.s.jobs.getPtr(b.id) orelse return error.ReadFailed;
                            // Reclaims the consumed prefix so a long upload does not
                            // accumulate behind the cursor (`Job.consume`).
                            jp.consume(n);
                            b.s.credit(b.id, n);
                            return n;
                        },
                    }
                }
            }

            /// Re-serialize the request's trailer HEADERS frame as the raw CRLF
            /// block `Request.trailer` reads — the same representation the buffered
            /// surface builds, just built at the moment the trailers are known.
            fn materializeTrailers(b: *StreamBody) void {
                if (b.trailers_done) return;
                b.trailers_done = true;
                const req = b.req orelse return;
                const job = b.s.jobs.getPtr(b.id) orelse return;
                const hl = job.trailers orelse return;
                var tb: Writer.Allocating = .init(b.arena);
                for (hl.fields) |f|
                    tb.writer.print("{s}: {s}\r\n", .{ f.name, f.value }) catch return;
                req.trailer_block = tb.written();
            }
        };
    };
}
