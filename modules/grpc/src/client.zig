// SPDX-License-Identifier: MIT

//! A gRPC client that keeps itself connected: `Client` is to `Channel` what a
//! `grpc.ClientConn` is to one HTTP/2 connection. It finds the addresses of
//! its target, dials them with gRPC's backoff, hands each call to a
//! connection that works, and repeats a call that a policy allows to repeat.
//!
//! ## Who does what
//!
//! | task | how many | does |
//! |---|---|---|
//! | `runSub` | one for each connection | waits out the backoff, dials, and then stays the connection's reader |
//! | `watch` | one, while there is a connection | ends a connection whose server is silent or takes nothing |
//! | `ping` | one for each PING, short | writes it, for `watch` must not wait |
//! | `runResolve` | at most one, for a target that is a name | asks the `Resolver` |
//! | the callers' own | any number | `ClientCall`, one or two for each |
//!
//! Two kinds of locks: the client's `mutex` (addresses, connections, who
//! waits), and one for each HTTP/2 session (`Session.Sync`), held while a
//! frame is made, not while it is written. The order is session, then client;
//! what holds the client's lock never writes to a socket.
//!
//! Everything that waits does so on `changed` with the client's lock, in a
//! loop that looks again; what it had taken it gives back by `defer`, so that a
//! task canceled in a wait leaves no count behind.
//!
//! Provenance: written from the published documents of the gRPC project
//! (`connection-backoff.md`, `connectivity-semantics-and-api.md`, `naming.md`,
//! `wait-for-ready.md`, `service_config.md`, gRFC A6 and A8). grpc-go is run
//! as a black-box peer, and where a document leaves a choice open its
//! behaviour was looked up; no code was ported.

const std = @import("std");
const builtin = @import("builtin");
const http = @import("http");
const deadline = @import("deadline");
const protobuf = @import("protobuf");
const call_mod = @import("call.zig");
const conn_mod = @import("conn.zig");
const compress = @import("compress.zig");
const frame = @import("frame.zig");
const metadata = @import("metadata.zig");
const retry = @import("retry.zig");
const status_mod = @import("status.zig");
const target_mod = @import("target.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Timestamp = Io.Clock.Timestamp;
const h2c = http.h2_client;
const hpack = http.hpack;
const Address = target_mod.Address;
const Conn = conn_mod.Conn;
const Status = status_mod.Status;
const nowMs = conn_mod.nowMs;

/// `doc/connectivity-semantics-and-api.md`.
pub const State = enum {
    /// Not connected, and nobody asked for it: the next call connects.
    idle,
    connecting,
    ready,
    /// The last tries failed; calls that do not wait for ready fail at once
    /// with the reason in their message.
    transient_failure,
    /// `close` was called.
    shutdown,
};

pub const Balancing = enum {
    /// One connection, to the first address that takes one.
    pick_first,
    /// A connection to each address; calls go to them in turn.
    round_robin,
};

pub const ClientOptions = struct {
    /// Message limits, codec subtype, compression, `user-agent` and hooks of
    /// every call. The hooks run once for a call, however many attempts it
    /// takes. `scheme` is set by `tls`.
    call: call_mod.Options = .{},
    /// Where to connect, in place of asking for the target's name; the target
    /// then only says who is expected there.
    addresses: ?[]const Address = null,
    resolver: target_mod.Resolver = .system,
    balancing: Balancing = .pick_first,
    /// null: cleartext HTTP/2 with prior knowledge.
    tls: ?conn_mod.Tls = null,
    /// `:authority` of every call; null: the target as it was written.
    authority: ?[]const u8 = null,
    service_config: retry.ServiceConfig = .{},
    backoff: retry.Backoff = .{},
    /// null, the default: no PINGs. A server that is gone without a word is then
    /// found by a call's deadline, or by TCP when something is sent.
    keepalive: ?retry.Keepalive = null,
    /// How long one turn of writing to the server may last (some 200 KiB at the
    /// most, 64 KiB of one call) before the connection is ended. What other calls
    /// of the connection send waits behind it; their deadlines hold meanwhile.
    write_timeout_ms: u64 = 20_000,
    /// Addresses `round_robin` connects to at the most; more are left out.
    max_connections: u32 = 64,
    /// Calls that wait for a connection, or for a place on one whose server
    /// limits its streams; one more fails with RESOURCE_EXHAUSTED.
    max_waiting_calls: u32 = 1024,
    /// Octets of sent messages kept for a retry, for one call and for all of
    /// them. A call that would go over sends on, but is not repeated any more.
    max_retry_buffer_per_call: usize = 256 * 1024,
    max_retry_buffer: usize = 16 * 1024 * 1024,
    /// The least time between two questions to the resolver.
    min_resolve_interval_ms: u64 = 30_000,
    h2: h2c.Options = .{},
    read_buffer_size: usize = 32 * 1024,
    write_buffer_size: usize = 32 * 1024,
};

pub const ClientCallOptions = struct {
    /// For the whole call: the wait for a connection, every attempt, what it
    /// sends and the pauses between. null: no deadline but the service config's.
    /// One thing may outlast it: a piece of a message that is being written when
    /// it passes is not cut, for the connection is other calls' too. That is
    /// over within `ClientOptions.write_timeout_ms`, whatever the message's size.
    timeout: ?call_mod.Timeout = null,
    metadata: []const metadata.Entry = &.{},
    failure: ?*call_mod.Failure = null,
    /// While the client cannot connect: wait (true) or fail with UNAVAILABLE.
    /// null: as the service config says, else false.
    wait_for_ready: ?bool = null,
};

/// `Error` of a call that a `Client` runs. What went wrong below gRPC arrives
/// as a status (`error.Unavailable` with the reason in the message), so the
/// transport's own errors of the set are never returned.
pub const ClientError = call_mod.Error || error{
    /// `sendMessage` on a call that has ended: `finish` has the status.
    CallEnded,
};

pub const InitError = target_mod.ParseError || retry.ServiceConfig.Error || retry.Backoff.Error ||
    error{ OutOfMemory, InvalidAuthority, InvalidOptions };

/// Safe for concurrent use: any number of tasks may have calls at once. What
/// the options point to (hooks, service config, certificate bundle, resolver
/// context) is borrowed for the client's life, and `gpa` must be thread-safe.
pub const Client = struct {
    gpa: Allocator,
    io: Io,
    options: ClientOptions,
    /// Copies of the target and of what is derived from it.
    arena: std.heap.ArenaAllocator,
    target: target_mod.Target,
    cfg: conn_mod.Config,
    system_ca: http.Client.CaBundle = .{},

    mutex: Io.Mutex = .init,
    /// Something below may have changed for one who waits.
    changed: Io.Condition = .init,
    /// The owner's, and one for each call.
    refs: usize = 1,
    group: Io.Group = .init,
    subs: std.ArrayList(*Sub) = .empty,
    conns: std.ArrayList(*Conn) = .empty,
    next: usize = 0,
    /// Calls in `pick`, and calls that are not over.
    waiting: u32 = 0,
    running: usize = 0,
    retry_bytes: usize = 0,
    throttle: ?retry.Throttle,
    closing: bool = false,
    closed: bool = false,
    /// `updateAddresses` was called: the resolver is not asked any more.
    told: bool = false,
    /// `watch` runs.
    watching: bool = false,
    /// `Keepalive.time_ms` as it is now; a server's GOAWAY can double it.
    keepalive_ms: u64,
    resolving: bool = false,
    resolve_failed: bool = false,
    resolve_failures: u32 = 0,
    resolve_not_before: i64 = 0,
    /// The `Io` had no task to give: the next try, and how many failed in a row.
    /// 0: it gives.
    no_task_until: i64 = 0,
    no_task_failures: u32 = 0,
    /// Why the last dial or lookup failed.
    reason_buf: [256]u8 = undefined,
    reason_len: usize = 0,

    /// No I/O yet: the first call (or `connect`) connects.
    pub fn init(gpa: Allocator, io: Io, target: []const u8, options: ClientOptions) InitError!*Client {
        try options.service_config.check();
        try options.backoff.check();
        if (options.max_connections == 0 or options.read_buffer_size == 0 or options.write_timeout_ms == 0) return error.InvalidOptions;
        if (options.keepalive) |k| if (k.timeout_ms == 0) return error.InvalidOptions;
        const c = try gpa.create(Client);
        errdefer gpa.destroy(c);
        var arena: std.heap.ArenaAllocator = .init(gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        const t = try target_mod.Target.parse(try a.dupe(u8, target));
        const authority = if (options.authority) |text| try a.dupe(u8, text) else t.authority;
        const name = target_mod.hostOf(authority) catch return error.InvalidAuthority;
        if (!http.h1.isValidHost(authority)) return error.InvalidAuthority;
        c.* = .{
            .gpa = gpa,
            .io = io,
            .options = options,
            .arena = arena,
            .target = t,
            .cfg = .{
                .gpa = gpa,
                .io = io,
                .tls = options.tls,
                .server_name = if (options.tls) |tls| tls.server_name orelse name else name,
                .authority = authority,
                .system_ca = undefined,
                .call = options.call,
                .h2 = options.h2,
                .read_buffer_size = options.read_buffer_size,
                .write_buffer_size = options.write_buffer_size,
            },
            .keepalive_ms = if (options.keepalive) |k| @max(k.time_ms, retry.Keepalive.min_time_ms) else 0,
            .throttle = if (options.service_config.retry_throttling) |rt| .init(rt) else null,
        };
        c.cfg.system_ca = &c.system_ca;
        errdefer c.freeSubs();
        if (options.addresses) |list| {
            if (list.len == 0) return error.InvalidOptions;
            try c.setAddresses(list);
        } else if (t.literals != 0) {
            const list = try gpa.alloc(Address, t.literals);
            defer gpa.free(list);
            for (list, 0..) |*out, i| out.* = t.literal(i);
            try c.setAddresses(list);
        }
        return c;
    }

    /// `close(0)`, and the memory: it goes with the last call that has not
    /// been released yet, so calls of other tasks may end after this. No new
    /// one may start.
    pub fn deinit(c: *Client) void {
        c.close(0);
        c.unref();
    }

    /// End in good order: no new calls, `grace_ms` for the running ones, then
    /// the connections are closed (GOAWAY first) and what still runs ends as
    /// CANCELLED. Calls that wait for a connection end at once. When this
    /// returns, no task of the client runs any more.
    pub fn close(c: *Client, grace_ms: u64) void {
        c.lock();
        defer c.unlock();
        if (c.closing) {
            while (!c.closed) c.changed.waitUncancelable(c.io, &c.mutex);
            return;
        }
        c.closing = true;
        c.changed.broadcast(c.io);
        if (deadline.fromMillis(c.io, grace_ms)) |until| {
            while (c.running != 0) {
                c.waitChanged(.{ .deadline = until }) catch |err| switch (err) {
                    error.Timeout => break,
                    // The closing task was canceled: no more grace, and it
                    // finds the cancelation again at its next wait.
                    error.Canceled => {
                        c.io.recancel();
                        break;
                    },
                };
            }
        }
        c.reap(.all);
        c.unlock();
        c.group.cancel(c.io);
        c.lock();
        c.closed = true;
        c.changed.broadcast(c.io);
    }

    fn isClosing(c: *Client) bool {
        c.lock();
        defer c.unlock();
        return c.closing;
    }

    /// Leave IDLE now instead of at the first call.
    pub fn connect(c: *Client) void {
        c.lock();
        defer c.unlock();
        c.kick();
    }

    pub fn state(c: *Client) State {
        c.lock();
        defer c.unlock();
        return c.stateNow();
    }

    /// Wait until the state is another one than `from`, and return it. At most
    /// `timeout_ms`; 0: no limit.
    pub fn waitForStateChange(c: *Client, from: State, timeout_ms: u64) error{ Timeout, Canceled }!State {
        const until: Io.Timeout = if (deadline.fromMillis(c.io, timeout_ms)) |at| .{ .deadline = at } else .none;
        c.lock();
        defer c.unlock();
        while (true) {
            const now = c.stateNow();
            if (now != from) return now;
            c.waitChanged(until) catch |err| {
                const last = c.stateNow();
                return if (err == error.Timeout and last != from) last else err;
            };
        }
    }

    /// The addresses are these from now on: for a caller that is told of
    /// changes by itself. The resolver is not asked any more. A connection to
    /// an address that is not in the list takes no new call and ends with its
    /// last one. An empty list is `error.NoAddresses` and changes nothing.
    pub fn updateAddresses(c: *Client, list: []const Address) error{ OutOfMemory, NoAddresses }!void {
        if (list.len == 0) return error.NoAddresses;
        c.lock();
        defer c.unlock();
        if (c.closing) return;
        c.told = true;
        c.resolve_failed = false;
        try c.setAddresses(list);
        c.reap(.idle);
    }

    /// Start a call: find it a connection and send its head. Fails with the
    /// status when there is none to be had; `opts.failure` then has the reason.
    pub fn start(c: *Client, path: []const u8, opts: ClientCallOptions) ClientError!ClientCall {
        return .{ .x = try Exchange.start(c, path, opts) };
    }

    /// One message there, exactly one back, and the status.
    pub fn unary(
        c: *Client,
        comptime Req: type,
        comptime Rep: type,
        path: []const u8,
        request: Req,
        opts: ClientCallOptions,
    ) (ClientError || protobuf.EncodeError || protobuf.DecodeError)!protobuf.Decoded(Rep) {
        var s = try ClientStream(Req, Rep).start(c, path, opts);
        defer s.deinit();
        s.sendEnd(request) catch |err| switch (err) {
            error.CallEnded => {}, // the answer says why
            else => |e| return e,
        };
        var reply = try s.receive() orelse {
            try s.finish();
            return error.MissingMessage;
        };
        errdefer reply.deinit();
        if (try s.receive()) |second| {
            var extra = second;
            extra.deinit();
            return error.UnexpectedMessage;
        }
        try s.finish();
        return reply;
    }

    // ── addresses and connections (under `mutex`) ───────────────────────────

    /// One address of `round_robin`, or all of them for `pick_first`: what has
    /// one connection at a time, and one state.
    const Sub = struct {
        addresses: []Address,
        state: State = .idle,
        conn: ?*Conn = null,
        /// `runSub` is there for it.
        running: bool = false,
        /// A call (or `connect`) asked for a connection.
        wanted: bool = false,
        removed: bool = false,
        /// Dials failed in a row.
        failures: u32 = 0,
        not_before: i64 = 0,
        /// `addresses` got one it had not: a dial begun before is broken off.
        renewals: u32 = 0,
    };

    fn lock(c: *Client) void {
        c.mutex.lockUncancelable(c.io);
    }

    fn unlock(c: *Client) void {
        c.mutex.unlock(c.io);
    }

    fn unref(c: *Client) void {
        c.lock();
        c.refs -= 1;
        const last = c.refs == 0;
        c.unlock();
        if (!last) return;
        const gpa = c.gpa;
        c.freeSubs();
        c.conns.deinit(gpa);
        c.system_ca.deinit(gpa);
        c.arena.deinit();
        gpa.destroy(c);
    }

    fn freeSubs(c: *Client) void {
        for (c.subs.items) |sub| c.freeSub(sub);
        c.subs.deinit(c.gpa);
    }

    fn freeSub(c: *Client, sub: *Sub) void {
        c.gpa.free(sub.addresses);
        c.gpa.destroy(sub);
    }

    fn stateNow(c: *Client) State {
        if (c.closing) return .shutdown;
        if (c.subs.items.len == 0) {
            if (c.resolve_failed) return .transient_failure;
            return if (c.resolving) .connecting else .idle;
        }
        var seen: std.EnumSet(State) = .empty;
        for (c.subs.items) |sub| seen.insert(sub.state);
        for ([_]State{ .ready, .connecting, .idle }) |s| if (seen.contains(s)) return s;
        return .transient_failure;
    }

    fn giveReason(c: *Client, comptime fmt: []const u8, args: anytype) void {
        var w: Io.Writer = .fixed(&c.reason_buf);
        w.print(fmt, args) catch {}; // cut at the end
        c.reason_len = w.end;
    }

    /// Make the client try, wherever it does not.
    fn kick(c: *Client) void {
        if (c.closing) return;
        const now = nowMs(c.io);
        if (c.subs.items.len == 0) {
            if (now >= c.resolve_not_before) c.resolve_failed = false;
            c.requestResolve();
        }
        for (c.subs.items) |sub| {
            sub.wanted = true;
            // Nobody asked while the backoff ran out: a new try, for which a
            // call waits, not a failure it is told of.
            if (!sub.running and sub.state == .transient_failure and now >= sub.not_before) sub.state = .idle;
            c.ensure(sub);
        }
    }

    fn ensure(c: *Client, sub: *Sub) void {
        if (sub.running or sub.removed or c.closing or nowMs(c.io) < c.no_task_until) return;
        sub.running = true;
        c.group.concurrent(c.io, runSub, .{ c, sub }) catch {
            sub.running = false;
            c.noTask();
            c.giveReason("the Io has no task to give to a connection", .{});
            c.fail(sub, c.no_task_until);
            return;
        };
        c.no_task_until = 0;
        c.no_task_failures = 0;
        if (sub.state == .idle) sub.state = .connecting;
        c.changed.broadcast(c.io);
    }

    /// Not again at once: who waits would do nothing else (`pick`).
    fn noTask(c: *Client) void {
        c.no_task_until = nowMs(c.io) +| @as(i64, @intCast(@max(1, c.options.backoff.delayMs(c.no_task_failures, randomBits(c.io)))));
        c.no_task_failures +|= 1;
    }

    /// `giveReason` goes ahead of it.
    fn fail(c: *Client, sub: *Sub, retry_at: i64) void {
        sub.failures +|= 1;
        sub.not_before = retry_at;
        sub.state = .transient_failure;
        sub.wanted = c.waiting != 0;
        c.changed.broadcast(c.io);
    }

    fn setAddresses(c: *Client, given: []const Address) Allocator.Error!void {
        const gpa = c.gpa;
        var list: std.ArrayList(Address) = .empty;
        defer list.deinit(gpa);
        for (given) |*a| {
            if (list.items.len == c.options.max_connections) break;
            if (!has(list.items, a)) try list.append(gpa, a.*);
        }
        switch (c.options.balancing) {
            .pick_first => {
                const own = try gpa.dupe(Address, list.items);
                if (c.subs.items.len == 0) {
                    errdefer gpa.free(own);
                    _ = try c.addSub(own);
                } else {
                    const sub = c.subs.items[0];
                    const renewed = for (own) |*a| {
                        if (!has(sub.addresses, a)) break true;
                    } else false;
                    gpa.free(sub.addresses);
                    sub.addresses = own;
                    // What the old ones came to says nothing of a new one.
                    if (renewed) c.renew(sub);
                    if (sub.conn) |conn| if (!has(own, &conn.address)) c.drop(conn, .unwanted);
                }
            },
            .round_robin => {
                // The new ones first: failing here leaves what there was.
                const old = c.subs.items.len;
                for (list.items) |*a| {
                    for (c.subs.items[0..old]) |sub| {
                        if (sub.addresses[0].eql(a)) break;
                    } else {
                        const own = try gpa.dupe(Address, a[0..1]);
                        errdefer gpa.free(own);
                        _ = try c.addSub(own);
                    }
                }
                const active = c.stateNow() != .idle or c.waiting != 0;
                var i: usize = 0;
                while (i < c.subs.items.len) {
                    const sub = c.subs.items[i];
                    if (has(list.items, &sub.addresses[0])) {
                        if (active) c.ensure(sub);
                        i += 1;
                        continue;
                    }
                    _ = c.subs.orderedRemove(i);
                    sub.removed = true;
                    if (sub.conn) |conn| c.drop(conn, .unwanted);
                    // Its task frees it, if it has one.
                    if (!sub.running) c.freeSub(sub);
                }
            },
        }
        c.changed.broadcast(c.io);
    }

    fn renew(c: *Client, sub: *Sub) void {
        sub.renewals +%= 1;
        sub.failures = 0;
        sub.not_before = 0;
        if (sub.state != .transient_failure) return;
        sub.state = if (sub.running) .connecting else .idle;
        if (c.wants(sub)) c.ensure(sub);
    }

    fn has(list: []const Address, a: *const Address) bool {
        for (list) |*b| if (b.eql(a)) return true;
        return false;
    }

    fn addSub(c: *Client, addresses: []Address) Allocator.Error!*Sub {
        try c.subs.ensureUnusedCapacity(c.gpa, 1);
        const sub = try c.gpa.create(Sub);
        sub.* = .{ .addresses = addresses };
        c.subs.appendAssumeCapacity(sub);
        return sub;
    }

    /// The connection takes no new call: its address gets another one, and it
    /// ends with its last call (`reap`, `release`).
    fn drop(c: *Client, conn: *Conn, why: Why) void {
        const sub = c.detach(conn, why) orelse return;
        sub.running = false; // `serve` goes on for the connection alone
        if (c.wants(sub)) c.ensure(sub);
    }

    const Why = enum {
        /// The server ended the connection, or the network did.
        lost,
        /// Its address left the list, which says nothing about the server.
        unwanted,
    };

    fn detach(c: *Client, conn: *Conn, why: Why) ?*Sub {
        const sub: *Sub = @ptrCast(@alignCast(conn.owner orelse return null));
        conn.owner = null;
        sub.conn = null;
        sub.state = .idle;
        sub.wanted = c.waiting != 0;
        if (why == .unwanted) {
            c.changed.broadcast(c.io);
            return sub;
        }
        const now = nowMs(c.io);
        if (!conn.answered.load(.acquire) and now < conn.proven_at) {
            // A server that takes connections and answers nothing would be
            // dialed in a loop. Once may be a restart: calls wait for that.
            sub.failures +|= 1;
            sub.not_before = conn.proven_at;
            c.giveReason("{f}: the server ended the connection before it answered a call", .{conn.address});
            if (sub.failures > 1) sub.state = .transient_failure;
        } else {
            sub.failures = 0;
            sub.not_before = 0;
        }
        c.requestResolve();
        c.changed.broadcast(c.io);
        return sub;
    }

    fn wants(c: *const Client, sub: *const Sub) bool {
        return !c.closing and !sub.removed and (sub.wanted or c.options.balancing == .round_robin);
    }

    /// Shut down the connections nobody will use again (`idle`), or all.
    /// Gives the lock up while it says goodbye.
    fn reap(c: *Client, which: enum { idle, all }) void {
        var i: usize = 0;
        while (i < c.conns.items.len) {
            const conn = c.conns.items[i];
            if (conn.killed.load(.acquire) or (which == .idle and (conn.owner != null or conn.active != 0))) {
                i += 1;
                continue;
            }
            conn.refs += 1;
            c.goodbye(conn);
            c.unrefConn(conn);
            i = 0; // the list may be another one
        }
    }

    /// Gives the lock up. Without `watch` nobody ends a write that stands still.
    fn goodbye(c: *Client, conn: *Conn) void {
        const watched = c.watching;
        c.unlock();
        if (watched) conn.sayGoodbye() else conn.kill();
        c.lock();
    }

    fn unrefConn(c: *Client, conn: *Conn) void {
        conn.refs -= 1;
        if (conn.refs != 0) return;
        c.unlock();
        conn.destroy();
        c.lock();
    }

    // ── tasks ───────────────────────────────────────────────────────────────

    fn runSub(c: *Client, sub: *Sub) Io.Cancelable!void {
        c.lock();
        defer c.unlock();
        while (c.wants(sub)) {
            const now = nowMs(c.io);
            if (now < sub.not_before) {
                c.waitMs(sub.not_before - now) catch break;
                continue;
            }
            if (sub.state != .transient_failure) sub.state = .connecting;
            c.changed.broadcast(c.io);
            const delay = c.options.backoff.delayMs(sub.failures, randomBits(c.io));
            const retry_at = now +| @as(i64, @intCast(delay));
            const list = c.gpa.dupe(Address, sub.addresses) catch {
                c.giveReason("out of memory", .{});
                c.fail(sub, retry_at);
                continue;
            };
            const renewals = sub.renewals;
            const dialed = c.dial(sub, list, @max(delay, c.options.backoff.min_connect_timeout_ms));
            c.gpa.free(list);
            const conn = dialed catch break orelse {
                if (sub.renewals != renewals) continue; // the new ones, at once
                c.fail(sub, retry_at);
                c.requestResolve();
                continue;
            };
            conn.proven_at = retry_at;
            const wanted = !c.closing and !sub.removed and has(sub.addresses, &conn.address);
            if (!wanted or c.conns.append(c.gpa, conn) == error.OutOfMemory) {
                // No call has seen it, so there is nothing to say goodbye to.
                c.unlock();
                conn.kill();
                conn.destroy();
                c.lock();
                if (!wanted) continue;
                c.giveReason("out of memory", .{});
                c.fail(sub, retry_at);
                continue;
            }
            if (!c.watching) {
                // Without one the calls' deadlines are the only limit.
                c.watching = if (c.group.concurrent(c.io, watch, .{c})) |_| true else |_| false;
            }
            conn.owner = sub;
            sub.conn = conn;
            sub.state = .ready;
            sub.wanted = false;
            c.changed.broadcast(c.io);
            c.unlock();
            if (builtin.is_test) if (late_reader_ms != 0) c.io.sleep(.fromMilliseconds(late_reader_ms), .awake) catch {};
            c.serve(conn);
            c.lock();
            const attached = c.detach(conn, .lost) != null;
            _ = c.conns.swapRemove(std.mem.findScalar(*Conn, c.conns.items, conn).?);
            c.unrefConn(conn);
            if (!attached) return; // `sub` has another task, or is gone
        }
        sub.running = false;
        if (sub.state == .connecting) sub.state = .idle;
        c.changed.broadcast(c.io);
        if (sub.removed) c.freeSub(sub);
    }

    /// A try to connect, on a task of its own, so that it can be broken off.
    const Dial = struct {
        c: *Client,
        address: Address,
        done: bool = false,

        fn run(d: *Dial) conn_mod.DialError!*Conn {
            defer {
                d.c.lock();
                d.done = true;
                d.c.changed.broadcast(d.c.io);
                d.c.unlock();
            }
            return Conn.open(&d.c.cfg, d.address);
        }
    };

    /// The first address that takes a connection; null: none did, or `sub` got
    /// others meanwhile. Locked; gives the lock up while it waits.
    fn dial(c: *Client, sub: *const Sub, list: []const Address, timeout_ms: u64) Io.Cancelable!?*Conn {
        const renewals = sub.renewals;
        for (list) |a| {
            const until: Io.Timeout = if (deadline.fromMillis(c.io, timeout_ms)) |at| .{ .deadline = at } else .none;
            var d: Dial = .{ .c = c, .address = a };
            var future = c.io.concurrent(Dial.run, .{&d}) catch |err| {
                c.giveReason("{f}: {t}", .{ a, err });
                continue;
            };
            var why: ?error{ Timeout, Canceled } = null;
            while (!d.done and why == null and sub.renewals == renewals) {
                c.waitChanged(until) catch |err| {
                    why = err;
                };
            }
            c.unlock();
            const result = future.cancel(c.io);
            const canceled = if (why) |w| w == error.Canceled else false;
            c.lock();
            // One that came through all the same is taken; the cancelation of
            // this task is found again at its next wait.
            if (result) |conn| {
                if (canceled) c.io.recancel();
                return conn;
            } else |err| {
                if (canceled) return error.Canceled;
                if (sub.renewals != renewals) return null;
                c.giveReason("{f}: {t}", .{ a, if (why) |w| w else err });
            }
        }
        return null;
    }

    /// Read the connection until it ends.
    fn serve(c: *Client, conn: *Conn) void {
        const s = &conn.session;
        conn.sync.lock();
        defer conn.sync.unlock();
        while (true) {
            // Fails for this task's cancelation as well: the client closes.
            s.poll() catch break;
            const limit = conn.limit.load(.monotonic);
            conn.note();
            if (s.goaway == null and conn.limit.load(.monotonic) <= limit) continue;
            c.lock();
            if (s.goaway) |g| {
                // A8; dropped once, so doubled once.
                const pings = g.code == .enhance_your_calm and std.mem.eql(u8, g.debug(), "too_many_pings");
                if (conn.owner != null and pings) c.keepalive_ms *|= 2;
                c.drop(conn, .lost);
            } else c.changed.broadcast(c.io);
            const idle = conn.owner == null and conn.active == 0;
            c.unlock();
            if (idle) { // no other call comes, and this task holds the session
                s.shutdown();
                break;
            }
        }
        conn.kill();
    }

    /// Look at every connection from time to time, while there is one: also
    /// while `close` says goodbye to them.
    fn watch(c: *Client) Io.Cancelable!void {
        c.lock();
        defer c.unlock();
        defer c.watching = false;
        const timeout_ms = if (c.options.keepalive) |k| k.timeout_ms else none_ms;
        const write_ms = c.options.write_timeout_ms;
        while (c.conns.items.len != 0) {
            const now = nowMs(c.io);
            for (c.conns.items) |conn| {
                if (conn.killed.load(.acquire)) continue;
                const since = conn.sync.sending_since.load(.acquire);
                if (since != 0 and passed(now, since, write_ms)) {
                    conn.why = "the server took nothing of what was sent to it";
                    conn.kill();
                    continue;
                }
                const k = c.options.keepalive orelse continue;
                const heard = conn.last_read.load(.acquire);
                const wanted = conn.active != 0 or k.permit_without_calls;
                if (conn.ping_at) |at| {
                    if (heard < at and wanted) {
                        if (!passed(now, at, timeout_ms)) continue;
                        conn.why = "the server did not answer a keepalive PING";
                        conn.kill();
                        continue;
                    }
                    conn.ping_at = null;
                }
                if (!wanted or !passed(now, heard, c.keepalive_ms)) continue;
                conn.refs += 1;
                c.group.concurrent(c.io, ping, .{ c, conn }) catch {
                    conn.refs -= 1; // the list has another one
                    continue;
                };
                conn.ping_at = now;
            }
            const shortest = @min(write_ms, timeout_ms, if (c.options.keepalive != null) c.keepalive_ms else none_ms);
            try c.waitMs(@intCast(std.math.clamp(shortest / 4, 1, 5_000)));
        }
    }

    const none_ms = std.math.maxInt(u64);

    fn passed(now: i64, since: i64, ms: u64) bool {
        return now - since >= std.math.lossyCast(i64, ms);
    }

    fn ping(c: *Client, conn: *Conn) Io.Cancelable!void {
        conn.ping();
        c.lock();
        defer c.unlock();
        c.unrefConn(conn);
    }

    fn requestResolve(c: *Client) void {
        if (c.resolving or c.closing or c.told or c.options.addresses != null or c.target.literals != 0) return;
        if (nowMs(c.io) < c.no_task_until) return;
        c.resolving = true;
        c.group.concurrent(c.io, runResolve, .{c}) catch {
            c.resolving = false;
            c.noTask();
            c.giveReason("the Io has no task to give to a name lookup", .{});
            if (c.subs.items.len != 0) return;
            c.resolve_failed = true;
            c.resolve_not_before = c.no_task_until;
            return;
        };
        c.no_task_until = 0;
        c.no_task_failures = 0;
    }

    fn runResolve(c: *Client) Io.Cancelable!void {
        c.lock();
        defer c.unlock();
        defer c.changed.broadcast(c.io);
        defer c.resolving = false;
        while (!c.closing and !c.told) {
            const now = nowMs(c.io);
            if (now < c.resolve_not_before) {
                try c.waitMs(c.resolve_not_before - now);
                continue;
            }
            c.unlock();
            var arena: std.heap.ArenaAllocator = .init(c.gpa);
            defer arena.deinit();
            const r = c.options.resolver;
            const answer = r.func(r.ctx, c.io, arena.allocator(), c.target.host, c.target.port);
            c.lock();
            if (c.closing or c.told) return;
            const list = answer catch |err| list: {
                if (err == error.Canceled) return error.Canceled;
                c.giveReason("{s}: {t}", .{ c.target.host, err });
                break :list &.{};
            };
            if (list.len != 0) if (c.setAddresses(list)) |_| {
                c.resolve_failed = false;
                c.resolve_failures = 0;
                c.resolve_not_before = nowMs(c.io) +| std.math.lossyCast(i64, c.options.min_resolve_interval_ms);
                c.reap(.idle);
                return;
            } else |_| {};
            const delay = c.options.backoff.delayMs(c.resolve_failures, randomBits(c.io));
            c.resolve_failures +|= 1;
            c.resolve_not_before = nowMs(c.io) +| @as(i64, @intCast(delay));
            // The addresses of before are better than none.
            if (c.subs.items.len != 0) return;
            if (answer) |_| c.giveReason("{s}: no address", .{c.target.host}) else |_| {}
            c.resolve_failed = true;
            c.changed.broadcast(c.io);
            if (c.waiting == 0) return;
        }
    }

    /// Every wait for `changed` that can end without it. Whoever leaves so may
    /// take a wake-up along that a broadcast meant for another waiter
    /// (`std.Io.Condition`, 0.17.1); so all of them look once more.
    fn waitChanged(c: *Client, until: Io.Timeout) Io.Condition.WaitTimeoutError!void {
        const at = until.toDeadline(c.io);
        errdefer c.changed.broadcast(c.io);
        try c.changed.waitTimeout(c.io, &c.mutex, at);
        // One that took another's along returns like any that was woken; but it
        // does so only when its time was over. Told as such: two that wait on
        // would wake each other for ever.
        if (at == .deadline and at.deadline.durationFromNow(c.io).raw.nanoseconds <= 0) return error.Timeout;
    }

    fn waitMs(c: *Client, ms: i64) Io.Cancelable!void {
        const for_ms: Io.Clock.Duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake };
        c.waitChanged(.{ .duration = for_ms }) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => return error.Canceled,
        };
    }

    // ── calls ───────────────────────────────────────────────────────────────

    const PickError = error{ Closed, NotConnected, TooManyWaiting, Timeout, Canceled };

    /// A connection for one attempt, with a place on it (`release`).
    fn pick(c: *Client, at: ?Timestamp, wait_for_ready: bool) PickError!*Conn {
        c.lock();
        defer c.unlock();
        var counted = false;
        defer if (counted) {
            c.waiting -= 1;
        };
        while (true) {
            if (c.closing) return error.Closed;
            if (c.choose()) |conn| {
                conn.refs += 1;
                conn.active += 1;
                return conn;
            }
            if (!counted) {
                if (c.waiting == c.options.max_waiting_calls) return error.TooManyWaiting;
                c.waiting += 1;
                counted = true;
            }
            c.kick();
            if (!wait_for_ready and c.stateNow() == .transient_failure) return error.NotConnected;
            if (at) |t| if (t.durationFromNow(c.io).raw.nanoseconds <= 0) return error.Timeout;
            var until: Io.Timeout = if (at) |t| .{ .deadline = t } else .none;
            if (c.no_task_until != 0) {
                // No task of the client runs that could wake this one for the
                // next try.
                const next_try: Timestamp = .fromNow(c.io, .{ .raw = .fromMilliseconds(@max(1, c.no_task_until - nowMs(c.io))), .clock = .awake });
                if (at == null or next_try.compare(.lt, at.?)) until = .{ .deadline = next_try };
            }
            c.waitChanged(until) catch |err| switch (err) {
                error.Timeout => {}, // looks once more
                error.Canceled => return error.Canceled,
            };
        }
    }

    fn choose(c: *Client) ?*Conn {
        const n = c.subs.items.len;
        for (0..n) |i| {
            const k = (c.next +% i) % n;
            const conn = c.subs.items[k].conn orelse continue;
            if (conn.active >= conn.limit.load(.acquire)) continue;
            c.next = k + 1;
            return conn;
        }
        return null;
    }

    /// The attempt on `conn` is over, and what it saw says how the connection
    /// is. One that takes no new calls ends with its last one.
    fn release(c: *Client, conn: *Conn, left: @FieldType(Exchange.Failed, "conn")) void {
        c.lock();
        defer c.unlock();
        conn.active -= 1;
        if (left != .usable) c.drop(conn, .lost);
        if (c.waiting != 0) c.changed.broadcast(c.io);
        if (left == .dead) conn.kill() else if (conn.owner == null and conn.active == 0) c.goodbye(conn);
        c.unrefConn(conn);
    }
};

/// Tests: how long a connection's task takes between handing it out and its
/// first read.
pub var late_reader_ms: u32 = 0;

fn randomBits(io: Io) u64 {
    var b: [8]u8 = undefined;
    io.random(&b);
    return std.mem.readInt(u64, &b, .little);
}

// ── one call ────────────────────────────────────────────────────────────────

/// One call of a `Client`, with the face of `Call`. One task may send while
/// another receives; `finish` and what reads the answer's metadata belong to
/// the receiving one. `deinit` always, when neither is in a call any more.
pub const ClientCall = struct {
    x: *Exchange,

    /// Release the call; one that has not ended is canceled.
    pub fn deinit(c: *ClientCall) void {
        c.x.destroy();
        c.* = undefined;
    }

    /// Send one message; `end` closes the request side with it. Waits while
    /// the server's flow control says so. `error.CallEnded`: the call is over,
    /// `finish` says how. Success does not mean that the server has it.
    ///
    /// A send that is canceled ends the call as CANCELLED, unless it was still
    /// waiting for another send to end: the server may have a part of the
    /// message, and would read the next one as its rest.
    pub fn sendMessage(c: *ClientCall, message: []const u8, end: bool) ClientError!void {
        return c.x.send(message, end);
    }

    /// Close the request side with no further message; again is no error.
    pub fn closeSend(c: *ClientCall) ClientError!void {
        return c.x.send(null, true);
    }

    /// Wait for the response's head. `receive` does it as well. While it
    /// waits, a failed attempt is repeated as the policy says.
    pub fn readHead(c: *ClientCall) ClientError!void {
        return c.x.readHead();
    }

    /// The next message, or null at the end of the response. The slice is the
    /// call's, valid until the next `receive`.
    pub fn receive(c: *ClientCall) ClientError!?[]const u8 {
        return c.x.receive();
    }

    /// Drain the response and return the status as an error when it is not OK.
    pub fn finish(c: *ClientCall) ClientError!void {
        while (try c.x.receive()) |_| {}
        if (c.x.status.? != .ok) return status_mod.toError(c.x.status.?);
    }

    /// The response's metadata; null before `readHead`, and when the call
    /// ended without a response, also if an attempt before had one. A copy, valid until `deinit` whatever becomes
    /// of the stream and the connection.
    pub fn initialMetadata(c: *const ClientCall) ?hpack.HeaderList {
        return c.x.head;
    }

    /// null before the end, and for a response that was only a head.
    pub fn trailingMetadata(c: *const ClientCall) ?hpack.HeaderList {
        return c.x.trailers;
    }

    /// First value of `name` as it was sent, the head's before the trailers'.
    pub fn metadataValue(c: *const ClientCall, name: []const u8) ?[]const u8 {
        for ([_]?hpack.HeaderList{ c.x.head, c.x.trailers }) |list| {
            if (call_mod.findField(list orelse continue, name)) |v| return v;
        }
        return null;
    }

    /// `metadataValue`, base64-decoded when `name` is a `-bin` key; the
    /// caller's when `Decoded.owned`.
    pub fn metadataValueDecoded(c: *const ClientCall, name: []const u8) ClientError!?metadata.Decoded {
        const raw = c.metadataValue(name) orelse return null;
        return try metadata.decodeValue(c.x.client.gpa, name, raw);
    }

    /// null before the end.
    pub fn status(c: *const ClientCall) ?Status {
        return c.x.status;
    }

    /// The server's message, or this client's words for what went wrong below.
    pub fn statusMessage(c: *const ClientCall) []const u8 {
        return c.x.message;
    }

    /// How often the call was repeated by policy (`grpc-previous-rpc-attempts`
    /// of the last attempt).
    pub fn retries(c: *const ClientCall) u32 {
        return c.x.attempts.retries;
    }
};

/// What a `ClientCall` stands for.
///
/// Until the head of a response arrives the call may move to another
/// connection. One task at a time has the `role` of waiting for the head and of
/// moving the call when the attempt fails: the receiving one, or the sending
/// one that found the attempt dead while nobody received. An attempt is taken
/// apart only when no send runs in it (`moving` keeps new ones out, and a
/// stream that is gone lets a waiting one go).
const Exchange = struct {
    client: *Client,
    arena: std.heap.ArenaAllocator,
    path: []const u8 = "",
    entries: []const metadata.Entry = &.{},
    failure: ?*call_mod.Failure,
    deadline: ?Timestamp,
    wait_for_ready: bool,
    policy: ?*const retry.RetryPolicy,
    max_send: u32,
    max_receive: u32,

    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    role: bool = false,
    sending: bool = false,
    moving: bool = false,
    /// Counts the attempts that came with everything sent before.
    generation: u32 = 0,
    /// The head is here: the call stays where it is.
    settled: bool = false,
    /// It stays also without: more was sent than is kept.
    committed: bool = false,
    send_closed: bool = false,
    /// A send ended in the middle, and the call with it: how.
    cut: ?Status = null,

    /// The attempt; `channel` and `call` only with a `conn`.
    conn: ?*Conn = null,
    channel: call_mod.Channel = undefined,
    call: call_mod.Call = undefined,
    attempts: retry.Attempts = .{},
    /// Sent messages, framed, for the next attempt.
    kept: std.ArrayList([]u8) = .empty,
    kept_bytes: usize = 0,

    /// The end. `local`: this client's verdict, not the server's.
    status: ?Status = null,
    local: bool = false,
    message: []const u8 = "",
    head: ?hpack.HeaderList = null,
    trailers: ?hpack.HeaderList = null,

    /// What an attempt came to.
    const Failed = struct {
        outcome: retry.Outcome,
        message: []const u8,
        local: bool = true,
        /// What is left of the connection for other calls.
        conn: enum { usable, draining, dead } = .usable,
        /// The attempt's response, the call's if there is no other attempt.
        head: ?hpack.HeaderList = null,
    };

    fn start(c: *Client, path: []const u8, opts: ClientCallOptions) ClientError!*Exchange {
        const mc: retry.MethodConfig = if (c.options.service_config.forPath(path)) |m| m.* else .{ .names = &.{} };
        const x = try c.gpa.create(Exchange);
        x.* = .{
            .client = c,
            .arena = .init(c.gpa),
            .failure = opts.failure,
            .deadline = null,
            .wait_for_ready = opts.wait_for_ready orelse mc.wait_for_ready orelse false,
            .policy = if (c.options.service_config.forPath(path)) |m| (if (m.retry) |*rp| rp else null) else null,
            .max_send = @min(c.options.call.max_send_message_size orelse none, mc.max_request_message_size orelse none),
            .max_receive = @min(c.options.call.max_recv_message_size, mc.max_response_message_size orelse none),
        };
        const own: u64 = if (opts.timeout) |t| t.toMillis() else none_ms;
        const ms = @min(own, mc.timeout_ms orelse none_ms);
        // A timeout of 0 has passed already; `fromMillis` reads 0 as none.
        if (ms != none_ms) x.deadline = .fromNow(c.io, .{ .raw = .fromMilliseconds(@intCast(@min(ms, deadline.max_millis))), .clock = .awake });
        c.lock();
        c.refs += 1;
        c.running += 1;
        c.unlock();
        errdefer x.destroy();
        try x.prepare(path, opts.metadata);
        try x.place(null);
        if (x.status) |s| return status_mod.toError(s);
        return x;
    }

    const none = std.math.maxInt(u32);
    const none_ms = std.math.maxInt(u64);

    fn prepare(x: *Exchange, path: []const u8, given: []const metadata.Entry) call_mod.Error!void {
        const a = x.arena.allocator();
        var entries: std.ArrayList(metadata.Entry) = .empty;
        var out: call_mod.Outgoing = .{ .arena = a, .entries = &entries };
        for (given) |e| try out.add(e);
        const own = try a.dupe(u8, path);
        for (x.client.options.call.interceptors) |ic| {
            if (ic.on_start) |f| try f(ic.ctx, own, &out);
        }
        x.entries = entries.items;
        x.path = own; // from here on the hooks hear of the end
    }

    /// No other task is in the call.
    fn destroy(x: *Exchange) void {
        const c = x.client;
        if (x.conn != null) x.leave(.usable);
        x.end(.cancelled, "the call was released before it ended", true);
        if (x.path.len != 0) {
            const hooks = c.options.call.interceptors;
            var k = hooks.len;
            while (k > 0) {
                k -= 1;
                if (hooks[k].on_finish) |f| f(hooks[k].ctx, x.path, x.status.?, x.message);
            }
        }
        x.kept.deinit(c.gpa);
        x.arena.deinit();
        c.gpa.destroy(x);
        c.unref();
    }

    fn lock(x: *Exchange) void {
        x.mutex.lockUncancelable(x.client.io);
    }

    fn unlock(x: *Exchange) void {
        x.mutex.unlock(x.client.io);
    }

    // ── the sending side ────────────────────────────────────────────────────

    /// null: no message, the end only.
    fn send(x: *Exchange, message: ?[]const u8, last: bool) ClientError!void {
        const c = x.client;
        var framed: []u8 = &.{};
        if (message) |m| {
            if (m.len > x.max_send) return error.SendMessageTooLarge;
            framed = try frameMessage(c.gpa, c.options.call.request_encoding, m);
        }
        var mine = true;
        defer if (mine) c.gpa.free(framed);

        x.lock();
        defer x.unlock();
        while (x.sending or x.moving) try x.changed.wait(c.io, &x.mutex);
        if (x.cut != null) return error.CallEnded;
        if (x.send_closed) return if (message == null) {} else error.SendClosed;
        if (x.status != null) return if (message == null) {} else error.CallEnded;
        if (message != null) mine = !x.keep(framed);
        x.send_closed = last;
        x.sending = true;
        const generation = x.generation;
        x.unlock();
        const sent = call_mod.sendFramed(&x.call, framed, last);
        x.lock();
        x.sending = false;
        if (x.settled or x.committed) x.forget();
        x.changed.broadcast(c.io);
        sent catch |err| switch (err) {
            // The server may have half of the message.
            error.Canceled, error.OutOfMemory => {
                x.cutShort(err);
                return err;
            },
            // The attempt is dead. Another one gets the message with the rest.
            else => while (x.generation == generation) {
                if (x.settled or x.status != null or x.cut != null) return error.CallEnded;
                if (x.role) x.changed.wait(c.io, &x.mutex) catch |e| {
                    // Whether the message goes out is no longer this task's to say.
                    x.cutShort(e);
                    return e;
                } else x.waitHead(true) catch |e| {
                    x.cutShort(e);
                    return e;
                };
            },
        };
    }

    /// A send that did not end: nothing can follow it, on this attempt or
    /// another one. Locked.
    fn cutShort(x: *Exchange, err: ClientError) void {
        if (x.status != null or x.cut != null) return;
        x.cut = if (err == error.Canceled) .cancelled else .internal;
        x.committed = true;
        // Another task is about to give it a new attempt, from what is kept: it
        // looks here when it has.
        if (x.moving or x.conn == null) return;
        x.forget();
        call_mod.abandon(&x.call);
    }

    /// Keep a message for the next attempt; false: it stays the caller's.
    fn keep(x: *Exchange, framed: []u8) bool {
        if (x.settled or x.committed) return false;
        const c = x.client;
        fits: {
            if (x.kept_bytes + framed.len > c.options.max_retry_buffer_per_call) break :fits;
            c.lock();
            defer c.unlock();
            if (c.retry_bytes + framed.len > c.options.max_retry_buffer) break :fits;
            x.kept.append(c.gpa, framed) catch break :fits;
            c.retry_bytes += framed.len;
            x.kept_bytes += framed.len;
            return true;
        }
        x.committed = true;
        x.forget();
        return false;
    }

    fn forget(x: *Exchange) void {
        if (x.kept_bytes == 0) return;
        const c = x.client;
        for (x.kept.items) |b| c.gpa.free(b);
        x.kept.clearRetainingCapacity();
        c.lock();
        defer c.unlock();
        c.retry_bytes -= x.kept_bytes;
        x.kept_bytes = 0;
    }

    // ── the receiving side ──────────────────────────────────────────────────

    fn readHead(x: *Exchange) ClientError!void {
        x.lock();
        defer x.unlock();
        while (!x.settled and x.status == null) {
            if (x.role) try x.changed.wait(x.client.io, &x.mutex) else try x.waitHead(false);
        }
        if (x.local) return status_mod.toError(x.status.?);
    }

    fn receive(x: *Exchange) ClientError!?[]const u8 {
        try x.readHead();
        if (x.status != null) return null;
        if (x.call.receive()) |m| {
            if (m) |message| return message;
            x.lock();
            defer x.unlock();
            x.trailers = try call_mod.copyMetadata(&x.call, x.arena.allocator(), .trailers);
            const message = try x.arena.allocator().dupe(u8, x.call.status_message);
            x.close();
            const status = x.call.status.?;
            x.leave(.usable);
            x.end(status, message, false);
            x.moving = false;
            x.changed.broadcast(x.client.io);
            return null;
        } else |err| {
            if (err == error.Canceled or err == error.OutOfMemory) return err;
            x.lock();
            defer x.unlock();
            x.close();
            const failed = x.failureOf(err);
            x.leave(failed.conn);
            x.end(failed.outcome.status, failed.message, true);
            x.moving = false;
            x.changed.broadcast(x.client.io);
            return status_mod.toError(failed.outcome.status);
        }
    }

    // ── the role ────────────────────────────────────────────────────────────

    /// Wait for the head, and move the call while attempts fail; with `once`
    /// only until it has moved. Locked, and the role is free.
    fn waitHead(x: *Exchange, once: bool) ClientError!void {
        x.role = true;
        defer {
            x.role = false;
            x.changed.broadcast(x.client.io);
        }
        while (true) {
            x.unlock();
            const r = x.call.readHead();
            x.lock();
            const answer: ?Failed = if (r) |_| answer: {
                x.conn.?.answered.store(true, .release);
                const list = try call_mod.copyMetadata(&x.call, x.arena.allocator(), .head) orelse break :answer .{
                    .outcome = .{ .reached = .server, .status = .unavailable },
                    .message = "the stream was reset right behind the response's head",
                };
                if (!x.call.trailers_only or x.call.status.? == .ok) {
                    x.head = list;
                    x.settled = true;
                    if (!x.sending) x.forget();
                    return;
                }
                break :answer .{
                    .outcome = .{ .reached = .server, .status = x.call.status.?, .pushback = pushbackOf(list) },
                    .message = try x.arena.allocator().dupe(u8, x.call.status_message),
                    .local = false,
                    .head = list,
                };
            } else |err| if (err == error.Canceled or err == error.OutOfMemory) return err else null;
            x.close();
            // A send writes down what it saw of the stream: `close` has seen it out.
            const failed = answer orelse x.failureOf(if (r) |_| unreachable else |err| err);
            defer x.moving = false;
            x.leave(failed.conn);
            x.unlock();
            const placed = x.place(failed);
            x.lock();
            try placed;
            if (x.status != null) return;
            if (x.cut != null) call_mod.abandon(&x.call); // the next turn ends it
            x.generation += 1;
            x.changed.broadcast(x.client.io);
            if (once) return;
        }
    }

    /// Keep sends out of the attempt, and see the one that runs there leave.
    fn close(x: *Exchange) void {
        x.moving = true;
        if (!x.sending) return;
        call_mod.abandon(&x.call);
        while (x.sending) x.changed.waitUncancelable(x.client.io, &x.mutex);
    }

    fn leave(x: *Exchange, left: @FieldType(Failed, "conn")) void {
        x.call.deinit();
        x.client.release(x.conn.?, left);
        x.conn = null;
    }

    /// Find the call a new attempt, or its end (`status`). `before`: what the
    /// last attempt came to; null for the first. Nobody else is in the call.
    /// Whatever it returns, one of the two is there.
    fn place(x: *Exchange, before: ?Failed) ClientError!void {
        defer std.debug.assert(x.conn != null or x.status != null);
        const c = x.client;
        var failed = before;
        while (true) {
            if (failed) |f| if (!try x.again(f)) {
                x.head = f.head;
                return x.end(f.outcome.status, f.message, f.local);
            };
            if (x.status != null) return;
            failed = null;
            if (x.deadline) |d| if (d.durationFromNow(c.io).raw.nanoseconds <= 0)
                return x.end(.deadline_exceeded, "the deadline passed before the call could be made", true);
            const conn = c.pick(x.deadline, x.wait_for_ready) catch |err| return switch (err) {
                error.Canceled => x.canceled(),
                error.Closed => x.end(.cancelled, "the client is closed", true),
                error.Timeout => x.end(.deadline_exceeded, "the deadline passed while the call waited for a connection", true),
                error.TooManyWaiting => x.end(.resource_exhausted, "too many calls wait for a connection", true),
                error.NotConnected => {
                    c.lock();
                    defer c.unlock();
                    const reason = x.arena.allocator().dupe(u8, c.reason_buf[0..c.reason_len]) catch "";
                    x.endLocked(.unavailable, reason, true);
                },
            };
            x.channel = conn.channel;
            x.channel.options.max_recv_message_size = x.max_receive;
            var attempt: call_mod.Attempt = .{ .previous = x.attempts.retries, .deadline = x.deadline };
            x.call = call_mod.startAttempt(&x.channel, x.path, .{
                .timeout = if (x.deadline) |d| .fromNanos(@intCast(@max(1, d.durationFromNow(c.io).raw.nanoseconds))) else null,
                .metadata = x.entries,
            }, &attempt) catch |err| {
                c.release(conn, connAfter(err));
                switch (err) {
                    error.OutOfMemory, error.InvalidHeader, error.ReservedMetadata => {
                        x.end(.internal, "the request could not be made", true);
                        return err;
                    },
                    error.Canceled => return x.canceled(),
                    error.Timeout => return x.end(.deadline_exceeded, "the deadline passed before the call could be sent", true),
                    else => {},
                }
                // Without an octet written nobody can have seen the call.
                if (attempt.wrote) failed = x.lost(.of(true, false), "the connection was lost while the call was sent");
                continue;
            };
            x.conn = conn;
            const n = x.kept.items.len;
            for (x.kept.items, 1..) |b, i| {
                call_mod.sendFramed(&x.call, b, x.send_closed and i == n) catch |err| {
                    if (err == error.Canceled) return x.canceled();
                    return; // dead already: who waits for the head sees it
                };
            }
            if (n == 0 and x.send_closed) call_mod.sendFramed(&x.call, "", true) catch |err| {
                if (err == error.Canceled) return x.canceled();
            };
            return;
        }
    }

    fn canceled(x: *Exchange) error{Canceled} {
        if (x.conn != null) x.leave(.usable);
        x.end(.cancelled, "the task was canceled between two attempts", true);
        return error.Canceled;
    }

    /// Whether the call is made again after `f`; sits out the pause.
    fn again(x: *Exchange, f: Failed) ClientError!bool {
        const c = x.client;
        c.lock();
        defer c.unlock();
        if (x.committed or c.closing) return false;
        if (x.deadline) |d| if (d.durationFromNow(c.io).raw.nanoseconds <= 0) return false;
        const throttle = if (c.throttle) |*t| t else null;
        switch (x.attempts.decide(x.policy, throttle, f.outcome, randomBits(c.io))) {
            .give_up => return false,
            .transparent => return true,
            .after_ms => |ms| {
                const until: Timestamp = .fromNow(c.io, .{ .raw = .fromMilliseconds(@intCast(ms)), .clock = .awake });
                const over = if (x.deadline) |d| if (d.compare(.lt, until)) d else until else until;
                while (over.durationFromNow(c.io).raw.nanoseconds > 0) {
                    if (c.closing) return true; // `pick` says so
                    c.waitChanged(.{ .deadline = over }) catch |err| switch (err) {
                        error.Timeout => {},
                        error.Canceled => {
                            x.endLocked(.cancelled, "the task was canceled between two attempts", true);
                            return error.Canceled;
                        },
                    };
                }
                return true;
            },
        }
    }

    // ── the end ─────────────────────────────────────────────────────────────

    fn end(x: *Exchange, status: Status, message: []const u8, local: bool) void {
        x.forget();
        x.client.lock();
        defer x.client.unlock();
        x.endLocked(status, message, local);
    }

    /// With the client's lock.
    fn endLocked(x: *Exchange, status: Status, message: []const u8, local: bool) void {
        if (x.status != null) return;
        x.status = status;
        x.message = message;
        x.local = local;
        const c = x.client;
        c.running -= 1;
        if (status == .ok) if (c.throttle) |*t| t.succeeded();
        if (c.closing and c.running == 0) c.changed.broadcast(c.io);
        const out = x.failure orelse return;
        if (status == .ok) return;
        out.status = status;
        if (message.len != 0) out.message = c.gpa.dupe(u8, message) catch "";
        if (local) return;
        const list = x.trailers orelse x.head orelse return;
        const wire = call_mod.findField(list, "grpc-status-details-bin") orelse return;
        const d = metadata.decodeValue(c.gpa, "grpc-status-details-bin", wire) catch return;
        if (d.owned) out.details = d.bytes;
    }

    /// What an error of the attempt says about the call and the connection.
    /// Neither `error.Canceled` nor `error.OutOfMemory`, which say nothing.
    /// Locked, and no send runs.
    fn failureOf(x: *Exchange, err: call_mod.Error) Failed {
        const c = x.client;
        if (x.cut) |status| return .{
            .outcome = .{ .reached = .server, .status = status },
            .message = if (status == .cancelled) "a send was canceled" else "out of memory in a send",
            .conn = connAfter(err),
        };
        const late = if (x.deadline) |d| d.durationFromNow(c.io).raw.nanoseconds <= 0 else false;
        var f: Failed = .{ .outcome = .{ .reached = .server, .status = .internal }, .message = "", .conn = connAfter(err) };
        const o = &f.outcome;
        switch (err) {
            error.Canceled, error.OutOfMemory => unreachable,
            error.Timeout => o.status = .deadline_exceeded,
            error.StreamRefused => {
                o.* = .{ .reached = .refused, .status = .unavailable };
                f.message = "the server is going away and did not process the call";
            },
            error.ConnectionClosed, error.WriteFailed, error.ProtocolError, error.GoawayReceived => {
                const kind = f.conn;
                f = x.lost(if (x.call.never_sent) .not_sent else .server, switch (err) {
                    error.ProtocolError => "the server broke the HTTP/2 protocol",
                    else => "the connection was lost during the call",
                });
                f.conn = kind;
            },
            error.StreamReset, error.UnknownStream => {
                const code = x.call.reset_code orelse .internal_error;
                o.status = fromReset(code);
                if (code == .refused_stream) o.reached = .refused;
                f.message = x.arena.allocator().print("the server reset the stream: {s}", .{std.enums.tagName(http.h2.ErrorCode, code) orelse "unknown code"}) catch "the server reset the stream";
            },
            error.MissingStatus => f.message = "the response ended without a grpc-status",
            error.MalformedStatus => f.message = "grpc-status is not a number",
            error.MalformedResponse => f.message = "the response's header section is malformed",
            else => if (x.call.status) |s| { // `failLocal`
                o.status = s;
                f.message = x.arena.allocator().dupe(u8, x.call.status_message) catch "";
            } else {
                f.message = @errorName(err);
            },
        }
        // A server may answer the GOAWAY of `close` by refusing the call.
        if (o.reached == .refused and c.isClosing()) {
            o.status = .cancelled;
            f.message = "the client was closed";
        }
        // The server watches the same deadline, and its RST_STREAM may be here
        // first.
        if (late) o.status = .deadline_exceeded;
        if (o.status == .deadline_exceeded and x.call.status == null) f.message = "the deadline passed";
        return f;
    }

    /// The connection went away under the call: the network's or the server's
    /// doing, or `close`.
    fn lost(x: *Exchange, reached: retry.Outcome.Reached, message: []const u8) Failed {
        const c = x.client;
        c.lock();
        defer c.unlock();
        return .{
            .outcome = .{ .reached = reached, .status = if (c.closing) .cancelled else .unavailable },
            .message = if (c.closing) "the client was closed" else if (x.conn) |conn| conn.why orelse message else message,
        };
    }

    fn connAfter(err: call_mod.Error) @FieldType(Failed, "conn") {
        return switch (err) {
            error.ConnectionClosed, error.WriteFailed, error.ProtocolError => .dead,
            error.GoawayReceived, error.StreamRefused => .draining,
            else => .usable,
        };
    }

    /// The table of PROTOCOL-HTTP2.md, "Errors".
    fn fromReset(code: http.h2.ErrorCode) Status {
        return switch (code) {
            .refused_stream => .unavailable,
            .cancel => .cancelled,
            .enhance_your_calm => .resource_exhausted,
            .inadequate_security => .permission_denied,
            else => .internal,
        };
    }

    fn pushbackOf(list: hpack.HeaderList) retry.Pushback {
        var values: [2][]const u8 = undefined; // two are as bad as more
        var n: usize = 0;
        for (list.fields) |f| {
            if (n == values.len or !std.ascii.eqlIgnoreCase(f.name, "grpc-retry-pushback-ms")) continue;
            values[n] = f.value;
            n += 1;
        }
        return .parse(values[0..n]);
    }
};

fn frameMessage(gpa: Allocator, encoding: compress.Encoding, message: []const u8) call_mod.Error![]u8 {
    const plain = encoding == .identity or message.len == 0;
    const wire = if (plain) message else try compress.compress(gpa, encoding, message);
    defer if (!plain) gpa.free(wire);
    if (wire.len > std.math.maxInt(u32)) return error.SendMessageTooLarge;
    const out = try gpa.alloc(u8, frame.header_len + wire.len);
    frame.writeHeader(out[0..frame.header_len], !plain, @intCast(wire.len));
    @memcpy(out[frame.header_len..], wire);
    return out;
}

/// `Stream` over a `Client`: the typed call, for every shape but the unary one
/// (`Client.unary`).
pub fn ClientStream(comptime Req: type, comptime Rep: type) type {
    return struct {
        const Self = @This();

        call: ClientCall,
        /// As in `Stream`.
        decode_options: protobuf.DecodeOptions = .{ .max_arena_bytes = frame.default_decode_arena_bytes },

        pub fn start(c: *Client, path: []const u8, opts: ClientCallOptions) ClientError!Self {
            return .{ .call = try c.start(path, opts) };
        }

        pub fn deinit(s: *Self) void {
            s.call.deinit();
        }

        pub fn send(s: *Self, value: Req) (ClientError || protobuf.EncodeError)!void {
            return s.sendValue(value, false);
        }

        /// Send the last message and close the request side with it.
        pub fn sendEnd(s: *Self, value: Req) (ClientError || protobuf.EncodeError)!void {
            return s.sendValue(value, true);
        }

        pub fn closeSend(s: *Self) ClientError!void {
            return s.call.closeSend();
        }

        pub fn readHead(s: *Self) ClientError!void {
            return s.call.readHead();
        }

        /// The next reply, or null at the end; `deinit` it.
        pub fn receive(s: *Self) (ClientError || protobuf.DecodeError)!?protobuf.Decoded(Rep) {
            const bytes = try s.call.receive() orelse return null;
            return try protobuf.decode(Rep, s.call.x.client.gpa, bytes, s.decode_options);
        }

        pub fn finish(s: *Self) ClientError!void {
            return s.call.finish();
        }

        fn sendValue(s: *Self, value: Req, end: bool) (ClientError || protobuf.EncodeError)!void {
            const gpa = s.call.x.client.gpa;
            const bytes = try protobuf.encodeAlloc(gpa, value, .{});
            defer gpa.free(bytes);
            return s.call.sendMessage(bytes, end);
        }
    };
}

test "a wait whose time is over gives a wake-up on that was meant for another" {
    const testing = std.testing;
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Waits = struct {
        client: Client,
        changed: bool = false,
        done: std.atomic.Value(bool) = .init(false),

        fn long(w: *@This()) void {
            w.client.mutex.lockUncancelable(w.client.io);
            defer w.client.mutex.unlock(w.client.io);
            while (!w.changed) w.client.waitChanged(.none) catch return;
            w.done.store(true, .release);
        }
    };
    var w: Waits = .{ .client = undefined };
    w.client.io = io;
    w.client.mutex = .init;
    w.client.changed = .init;
    var long = try io.concurrent(Waits.long, .{&w});
    defer long.cancel(io);
    while (w.client.changed.state.load(.acquire).waiters != 1) try io.sleep(.fromMilliseconds(1), .awake);

    w.client.mutex.lockUncancelable(io);
    // Told, and this task takes the wake-up: one that its time is over for finds
    // the signal of a broadcast and is not told from the one it was for.
    w.changed = true;
    _ = w.client.changed.state.fetchAdd(.{ .waiters = 1, .signals = 1 }, .acq_rel);
    const took = w.client.waitChanged(.{ .duration = .{ .raw = .fromMilliseconds(5), .clock = .awake } });
    w.client.mutex.unlock(io);
    try testing.expectError(error.Timeout, took);
    for (0..5_000) |_| {
        if (w.done.load(.acquire)) return;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}
