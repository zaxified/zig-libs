// SPDX-License-Identifier: MIT

//! mcp-http — the MCP **Streamable HTTP** transport as a `router` middleware,
//! so a `mcp.Server` (JSON-RPC 2.0 tools / resources / prompts) is reachable
//! remotely over HTTP instead of only over stdio. Two revisions, decided per
//! POST like the server itself decides: the session-era transport
//! (2025-06-18 / 2025-11-25, described below) and the stateless one of
//! 2026-07-28 (`modern.zig`: no session, the request-metadata headers checked
//! against the body, `HeaderMismatch` -32020 as 400, the spec's 400/404
//! statuses, multi round-trip requests instead of server→client requests,
//! `subscriptions/listen`).
//!
//! A single endpoint (`/mcp` by default) where the client **POST**s one
//! JSON-RPC message. The response is delivered one of two ways:
//!
//! - **`application/json`** — a single response object (the default; also the
//!   only mode a client that doesn't `Accept: text/event-stream` gets).
//! - **SSE** (`text/event-stream`) — when the client accepts it, the response
//!   is an event stream so a tool call's `notifications/progress` reach the
//!   client **live**; each JSON-RPC message the server emits becomes one SSE
//!   `data:` event, and the stream closes after the response.
//!
//! A notification (or anything with no reply) answers **202 Accepted**, no
//! body, in either mode. It wraps the transport-agnostic
//! `mcp.Server.handleMessage`, which does all protocol work (version
//! negotiation, dispatch, error objects) and, per the MCP spec, rejects
//! JSON-RPC batches.
//!
//! ## Server→client requests (sampling / elicitation)
//!
//! `mcp.Server` can issue `sampling/createMessage` and `elicitation/create`.
//! Over HTTP those are **not** request/response within one connection: the
//! client's answer arrives as a *later, separate POST*, so nothing can park
//! waiting for it (same constraint as the `GET` stream — see `Sessions`).
//! What this transport wires up:
//!
//! - **Peer scoping — requires `sessions`.** Each session gets a numeric handle
//!   (`Sessions.tagOf`) passed to `mcp.Server.handleMessageFrom` as the *peer*.
//!   A response POSTed on session B can never resolve a request issued to
//!   session A, so one user's sampling completion or elicitation answer cannot
//!   be delivered into another user's tool call. **A stateless endpoint has no
//!   such handle** — every POST is peer 0, which the peer check cannot
//!   distinguish — so it refuses correlatable responses outright (400) unless
//!   you assert it serves a single client with
//!   `stateless_responses = .single_client`. See `Transport.StatelessResponses`.
//! - **Delivery.** A request issued from inside a `tools/call` rides that
//!   POST's own response — an SSE `data:` event in stream mode; in
//!   `application/json` mode the body must stay a single object, so it is
//!   queued for the session's `GET` stream instead. To issue one *outside* a
//!   call, write it to a `std.Io.Writer.Allocating` and `Sessions.push` the
//!   bytes:
//!
//!   ```zig
//!   var line: std.Io.Writer.Allocating = .init(gpa);
//!   defer line.deinit();
//!   _ = try server.sendSamplingRequest(&line.writer, req, .{
//!       .peer = sessions.tagOf(sid).?, .on_response = &onAnswer, .ctx = app,
//!   });
//!   _ = try sessions.push(sid, std.mem.trimEnd(u8, line.written(), "\n"));
//!   ```
//!
//! - **The answer.** The client POSTs its JSON-RPC response to `/mcp`; the
//!   server produces no reply for it, so the endpoint answers **202 Accepted**
//!   and the registered `mcp.ResponseHandler` runs during that POST.
//!
//! **Sessions** (optional — set `Transport.sessions` to a `*Sessions`): the
//! transport assigns an `Mcp-Session-Id` at `initialize`, validates it on later
//! requests (unknown ⇒ 404 so the client re-initializes), tears one down on
//! `DELETE /mcp`, and serves server→client messages on `GET /mcp` — a
//! drain-and-close SSE stream with resumable replay (`Last-Event-ID`); enqueue
//! with `Sessions.push`. Leave `sessions` null for a **stateless** server (no
//! session id; `GET`/`DELETE` → 405; a client's *response* to a server→client
//! request → 400, because a stateless endpoint cannot tell which client sent
//! it). See `Sessions` for the delivery model.
//!
//! ## Security
//!
//! **Origin validation** (the MCP-mandated DNS-rebinding defense) is built in:
//! set `Transport.allowed_origins` and a browser request forging another site's
//! `Origin` gets 403 (empty ⇒ accept all — the dev default). **Authentication**
//! is not: register an `aaa-gate`/`jwt` middleware **before** this one to gate
//! the endpoint (MCP has no read/write method split, so gate every POST). Bind
//! to loopback for a local integration, or terminate auth at a reverse proxy.
//!
//! ## Usage
//!
//! ```zig
//! var server = mcp.Server.init(gpa, .{ .name = "netops", .version = "1.0" });
//! defer server.deinit();
//! try server.addTool(.{ ... });
//! var mutex: mcphttp.IoLock = .{ .io = io };
//! var transport = mcphttp.Transport{ .gpa = gpa, .server = &server, .lock = mutex.lock() };
//! try router.use(transport.middleware()); // after any auth/origin middleware
//! ```
//!
//! ## Concurrency
//!
//! `mcp.Server` holds mutable state (e.g. `client_initialized`) and is not
//! internally synchronized; `http.Server` serves from several connection
//! threads. `Transport.lock` serializes `handleMessage`, and it has no default:
//! `IoLock` is the one for a server; `.none` says that one task serves
//! everything. Nothing is read
//! from or written to a peer under the lock: what `mcp` says goes into memory
//! (`SseAdapter`, `Listens`), and a client that does not read keeps only its
//! own request waiting.

const std = @import("std");
const clock_lib = @import("clock");
const sidhex = @import("sidhex.zig");
const router = @import("router");
const http = @import("http");
const mcp = @import("mcp");
const modern = @import("modern.zig");
const netaddr = @import("netaddr");
/// MCP authorization, resource-server side: the bearer gate and the RFC 9728
/// document (`Transport.auth`); see `auth.zig`.
pub const auth = @import("auth.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "MCP Streamable HTTP transport (2026-07-28 stateless + 2025-06-18 sessions) — `POST /mcp` with JSON or live SSE, header/body validation, Origin (DNS-rebind) guard.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .server,
    // Reentrant except the shared mcp.Server, which the required
    // `Transport.lock` serializes.
    .concurrency = .reentrant,
    .model_after = "MCP Streamable HTTP transport (2026-07-28 and 2025-06-18); python-sdk captured session as oracle",
    .deps = .{ "router", "http", "mcp", "clock", "aaa-gate", "netaddr" },
};

/// Serialization seam for the shared `mcp.Server` under a multi-threaded
/// `http.Server` (same shape as `jwt.Lock`). `IoLock` is one, for every
/// server; `.none` is a no-op, correct only where one thread, and one task at
/// a time, serves every request. Never a spinlock: the lock is held while a
/// tool runs.
pub const Lock = struct {
    ctx: ?*anyopaque = null,
    lockFn: *const fn (?*anyopaque) void = noop,
    unlockFn: *const fn (?*anyopaque) void = noop,

    pub const none: Lock = .{};

    fn noop(_: ?*anyopaque) void {}
    fn acquire(l: Lock) void {
        l.lockFn(l.ctx);
    }
    fn release(l: Lock) void {
        l.unlockFn(l.ctx);
    }
};

/// The `Lock` of a server with threads: a `std.Io.Mutex`. `io` is the one the
/// server runs on. Keep it where it does not move; `lock()` points into it.
///
/// ```zig
/// var mutex: mcp_http.IoLock = .{ .io = io };
/// var transport: mcp_http.Transport = .{ .gpa = gpa, .server = &server, .lock = mutex.lock() };
/// ```
pub const IoLock = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,

    pub fn lock(l: *IoLock) Lock {
        return .{ .ctx = l, .lockFn = acquire, .unlockFn = release };
    }

    fn acquire(ctx: ?*anyopaque) void {
        const l: *IoLock = @ptrCast(@alignCast(ctx.?));
        l.mutex.lockUncancelable(l.io);
    }

    fn release(ctx: ?*anyopaque) void {
        const l: *IoLock = @ptrCast(@alignCast(ctx.?));
        l.mutex.unlock(l.io);
    }
};

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

/// 128 bits from the kernel CSPRNG. Same shape as `ssh`/`bulletproofs` use —
/// `getrandom(2)` directly, retrying on `EINTR`, panicking rather than
/// returning weak bytes, because a session id that is merely *probably*
/// random is exactly the defect this replaced.
fn fillRandom(buf: []u8) void {
    if (@import("builtin").os.tag != .linux)
        @compileError("fillRandom: only the Linux getrandom(2) entropy path is wired up");
    var off: usize = 0;
    while (off < buf.len) {
        const rc = std.os.linux.getrandom(buf.ptr + off, buf.len - off, 0);
        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            if (signed == -@as(isize, @backingInt(std.os.linux.E.INTR))) continue;
            @panic("getrandom failed");
        }
        off += @intCast(signed);
    }
}

fn monoNs() u64 {
    return clock_lib.monotonicNs();
}

/// One client address as the shares of `Sessions` and `Listens` count it: an
/// IPv4 address, or the /64 of an IPv6 one (what one subscriber line is given
/// to number itself in), at any port; an IPv4-mapped IPv6 address is the IPv4
/// address. A host is named by a keyed hash of that, under a key each table
/// draws for itself, so a client cannot choose addresses that meet in it.
const Host = u64;

const HostNames = struct {
    const Sip = std.crypto.auth.siphash.SipHash64(1, 3);

    key: [Sip.key_length]u8 = undefined,
    drawn: bool = false,

    /// The name of the host of `address`. Caller holds the table's lock.
    fn of(n: *HostNames, address: std.Io.net.IpAddress) Host {
        if (!n.drawn) {
            fillRandom(&n.key);
            n.drawn = true;
        }
        var octets: [9]u8 = @splat(0);
        switch (netaddr.Ip.fromStd(address).unmap()) {
            .v4 => |q| {
                octets[0] = 4;
                octets[1..5].* = q;
            },
            .v6 => |b| {
                octets[0] = 6;
                octets[1..9].* = b[0..8].*;
            },
        }
        return Sip.toInt(&octets, &n.key);
    }
};

/// Server-side session registry for the Streamable HTTP transport. Optional —
/// leave `Transport.sessions` null for a **stateless** server (no session id;
/// `GET`/`DELETE` → 405). When set, the transport assigns an `Mcp-Session-Id`
/// at `initialize`, validates it on later requests (unknown ⇒ 404, so the
/// client re-initializes), tears a session down on `DELETE`, and serves
/// server→client messages on `GET /mcp`.
///
/// **Delivery model — the `GET` stream is held open** (as the reference
/// SDKs' Streamable HTTP servers do): over a real connection a `GET` replays
/// every event queued after its `Last-Event-ID` and then stays open
/// (`http.Server.Hold`, see `Transport.hold_get`); each later `push` /
/// `pushTag` / `mcp` notification reaches it at once, with an `id:` for
/// resumption. One stream per session: a second `GET` while one is open is
/// 409. It ends when the client leaves, the session ends (`DELETE`,
/// `close`, eviction), the server shuts down or its queue overflows
/// (`Transport.listen_queue_bytes`); the client's `EventSource` reconnects
/// with `Last-Event-ID` and replays what it missed. Where no connection can
/// be held (socket-free `serveStream`, `hold_get = false`, a refused hold)
/// the stream is a drain-and-close long-poll: replay, then close, the client
/// reconnects for more. Events are buffered either way; nothing is lost
/// within the bounded replay buffer (`replay_depth`); a client gone longer
/// than that many events loses the overflow, so size it for your burst.
///
/// Thread-safe: all state sits behind one spinlock (short critical sections —
/// a map touch / an event copy, never socket I/O). `push` may be called from
/// any thread; `GET` handlers snapshot under the lock and write outside it, so
/// a concurrent `DELETE` can free a session without a use-after-free.
pub const Sessions = struct {
    gpa: std.mem.Allocator,
    lock: std.atomic.Mutex = .unlocked,
    /// Array hash maps (this and `by_tag`): clients open and end sessions for
    /// as long as the server runs, and `swapRemove` leaves no tombstone
    /// (`std.HashMap`'s fill the table until every miss walks all of it).
    map: std.StringArrayHashMapUnmanaged(*Session) = .empty,
    /// Peer handle -> session, so `pushTag`/`hasTag` (once per notified peer)
    /// are O(1) instead of a scan of the whole table (sweep HS-5).
    by_tag: std.AutoArrayHashMapUnmanaged(u64, *Session) = .empty,
    seq: u64 = 0,
    /// Ends of the touch-order list threaded through `Session.older`/`newer`.
    lru_oldest: ?*Session = null,
    lru_newest: ?*Session = null,
    /// Buffered events retained per session for resumable replay. Older events
    /// are evicted; a client reconnecting past this depth loses them.
    replay_depth: usize = 256,
    /// Cap on the payload bytes buffered per session (on top of
    /// `replay_depth`): the oldest events go first, and an event larger than
    /// the cap is delivered live but never stored. 0 = no byte cap.
    replay_max_bytes: usize = 8 * 1024 * 1024,
    /// Hard cap on live sessions. `create` refuses a new session past this,
    /// so an unauthenticated peer spamming `initialize` cannot grow the
    /// registry (and its per-session replay buffers) without bound.
    max_sessions: usize = 10_000,
    /// How long a session may go untouched before a full table may reclaim it.
    /// Only consulted when `create` would otherwise refuse, so an idle session
    /// on a quiet server is never taken away from a client that comes back.
    max_idle_ns: u64 = 30 * std.time.ns_per_min,
    /// The most sessions one client address may have (an IPv4 address or an
    /// IPv6 /64; the address of the request that made the session). null, the
    /// default: a quarter of `max_sessions`, at least 1. 0: no bound. Past it
    /// a new session takes the place of the address's own least recently used
    /// one if that has been idle for `max_idle_ns`, and is refused otherwise
    /// (429), so one client cannot hold the whole table by keeping its
    /// sessions alive. Not counted where the request has no address
    /// (socket-free serving).
    /// ⚠ Behind a proxy that does not pass the client's address on (`http`'s
    /// `proxy_protocol` does), all clients are one address: set it to what
    /// that address is to have, or to 0.
    max_sessions_per_address: ?usize = null,
    /// The sessions of each address that has one.
    hosts: std.AutoArrayHashMapUnmanaged(Host, HostSessions) = .empty,
    host_names: HostNames = .{},
    /// `create` calls refused because the address had its share.
    refused_address: u64 = 0,

    /// One address's sessions: how many, and their touch-order list
    /// (`Session.host_older`/`host_newer`).
    const HostSessions = struct {
        count: usize = 0,
        oldest: ?*Session = null,
        newest: ?*Session = null,
    };

    const Session = struct {
        id: []const u8, // gpa-owned, stable for the session's life
        /// Stable numeric handle for this session, handed to
        /// `mcp.Server.handleMessageFrom` as the *peer*. It scopes the
        /// correlation of server→client requests: a sampling/elicitation answer
        /// POSTed on session B can never resolve a request issued to session A.
        tag: u64,
        events: std.ArrayList(StoredEvent) = .empty,
        /// Sum of `events[i].data.len`.
        event_bytes: usize = 0,
        next_event_id: u64 = 1,
        closing: bool = false,
        /// Monotonic nanoseconds at the last request that named this session.
        /// Without it a full table was a permanent lockout: nothing but an
        /// explicit `DELETE` ever freed a session
        /// (W2 re-audit 2026-09-02, `mcp-http` F2).
        last_seen_ns: u64,
        /// The `GET` stream held open on this session (`heldGet`), or null.
        /// Set and cleared under the registry lock; `enqueue` feeds it.
        held: ?*http.Server.Hold = null,
        /// Touch-order list (`Sessions.lru_oldest` .. `lru_newest`), so the
        /// least-recently-touched session is found in O(1) (`evictIdle`).
        older: ?*Session = null,
        newer: ?*Session = null,
        /// The address that made it, when it is counted
        /// (`max_sessions_per_address`), and its place in that address's
        /// touch-order list.
        host: ?Host = null,
        host_older: ?*Session = null,
        host_newer: ?*Session = null,
    };
    const StoredEvent = struct { id: u64, data: []const u8 }; // data gpa-owned

    // secret-api-ok: `host_names.key` is not drawn yet, and once drawn it keys the names of client addresses against chosen collisions; it guards no data and is no credential
    pub fn init(gpa: std.mem.Allocator) Sessions {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Sessions) void {
        lockSpin(&self.lock);
        for (self.map.values()) |s| self.freeSession(s);
        self.map.deinit(self.gpa);
        self.by_tag.deinit(self.gpa);
        self.hosts.deinit(self.gpa);
        self.lock.unlock();
        self.* = undefined;
    }

    /// What `max_sessions_per_address` comes to; 0 = no bound.
    pub fn perAddress(self: *const Sessions) usize {
        return self.max_sessions_per_address orelse @max(1, self.max_sessions / 4);
    }

    /// How many sessions `address` has now, as `max_sessions_per_address`
    /// counts them.
    // secret-api-ok: `host_names.key` keys the names of client addresses against chosen collisions; it guards no data and is no credential
    pub fn sessionsOf(self: *Sessions, address: std.Io.net.IpAddress) usize {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const hs = self.hosts.get(self.host_names.of(address)) orelse return 0;
        return hs.count;
    }

    /// How many `initialize` requests were refused because their address had
    /// its share of sessions, all of them in use.
    pub fn refusedForAddress(self: *Sessions) u64 {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        return self.refused_address;
    }

    fn freeSession(self: *Sessions, s: *Session) void {
        // A held `GET` ends (its owner finds the session gone and writes no more).
        if (s.held) |h| h.finish();
        _ = self.by_tag.swapRemove(s.tag);
        self.lruUnlink(s);
        if (s.host) |host| {
            const hs = self.hosts.getPtr(host).?;
            hostUnlink(hs, s);
            hs.count -= 1;
            // As large as the addresses that have a session, not as those that ever had.
            if (hs.count == 0) _ = self.hosts.swapRemove(host);
        }
        for (s.events.items) |e| self.gpa.free(e.data);
        s.events.deinit(self.gpa);
        self.gpa.free(s.id);
        self.gpa.destroy(s);
    }

    fn lruUnlink(self: *Sessions, s: *Session) void {
        if (s.older) |o| o.newer = s.newer else if (self.lru_oldest == s) self.lru_oldest = s.newer;
        if (s.newer) |n| n.older = s.older else if (self.lru_newest == s) self.lru_newest = s.older;
        s.older = null;
        s.newer = null;
    }

    fn hostUnlink(hs: *HostSessions, s: *Session) void {
        if (s.host_older) |o| o.host_newer = s.host_newer else if (hs.oldest == s) hs.oldest = s.host_newer;
        if (s.host_newer) |n| n.host_older = s.host_older else if (hs.newest == s) hs.newest = s.host_older;
        s.host_older = null;
        s.host_newer = null;
    }

    /// Mark `s` as the most recently touched. Caller holds the lock.
    fn touch(self: *Sessions, s: *Session) void {
        s.last_seen_ns = monoNs();
        // The newest of all is the newest of its address too.
        if (self.lru_newest == s) return;
        self.lruUnlink(s);
        s.older = self.lru_newest;
        if (self.lru_newest) |n| n.newer = s else self.lru_oldest = s;
        self.lru_newest = s;
        if (s.host) |host| {
            const hs = self.hosts.getPtr(host).?;
            if (hs.newest == s) return;
            hostUnlink(hs, s);
            s.host_older = hs.newest;
            if (hs.newest) |n| n.host_newer = s else hs.oldest = s;
            hs.newest = s;
        }
    }

    /// A freshly created session: its id (store-owned, stable — the caller
    /// echoes it in the `Mcp-Session-Id` header) together with its peer handle.
    /// Both are returned from `create` so the caller never has to look the tag
    /// back up by id: that second lookup was a failure mode with no honest
    /// answer (the session exists — it was just made), and it used to be
    /// swallowed with `orelse 0`, i.e. dropped into the shared peer-0 bucket.
    pub const Created = struct {
        id: []const u8,
        tag: u64,
        /// The peer handle of a session evicted to make room, if any. The
        /// caller must `mcp.Server.forgetPeer` it.
        evicted: ?u64 = null,
    };

    /// Create a session; returns its id and peer handle (see `Created`).
    fn create(self: *Sessions) error{ OutOfMemory, TooManySessions }!Created {
        return self.createFor(false, null);
    }

    /// `create`, with `make_room` set when the `mcp.Server` has no place for
    /// another peer (`mcp.Server.peersFull`): the new session then needs an
    /// idle one to go, as it does when this table is full. Without it a
    /// server whose `max_peers` (4096) is below `max_sessions` (10,000)
    /// refused every `initialize` for good once that many sessions had been
    /// abandoned: this table never filled, so nothing was ever evicted.
    ///
    /// `address` is the client's, for `max_sessions_per_address`; null where
    /// there is none, and the session is then counted for nobody.
    fn createFor(self: *Sessions, make_room: bool, address: ?std.Io.net.IpAddress) error{ OutOfMemory, TooManySessions }!Created {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const share = self.perAddress();
        const host: ?Host = if (share == 0) null else if (address) |a| self.host_names.of(a) else null;
        // An address that has its share makes room among its own: another
        // client's idle session is not its to take, and its own busy ones
        // are not given up for one more.
        const own_full = if (host) |h| if (self.hosts.get(h)) |hs| hs.count >= share else false else false;
        const full = make_room or self.map.count() >= self.max_sessions;
        // A full table refuses before any work (no id, no allocation); the
        // eviction itself happens only after every allocation below succeeded.
        if (own_full) {
            if (!self.canEvictIdleOf(host.?)) {
                self.refused_address += 1;
                return error.TooManySessions;
            }
        } else if (full and !self.canEvictIdle())
            return error.TooManySessions;
        self.seq += 1;
        // ⚠ 128 bits from the CSPRNG, and it has to be: possession of this id
        // is the ENTIRE gate on GET/POST/DELETE for a session, so the module's
        // advertised peer-scoping property ("a response POSTed on session B
        // can never resolve a request issued to session A") holds only if a
        // peer cannot guess another peer's id.
        //
        // It used to be `monoNs() ^ (@intFromPtr(self) *% K)` in the high half
        // and a plain incrementing `seq` in the low half, with a comment
        // calling that "hard to guess". It was not. The low half is exact —
        // bracket the victim's `initialize` with two of your own and its seq
        // is yours+1. The high half's `K` is constant for the process, so
        // XORing two of your own ids cancels it completely and leaves only the
        // clock delta between two closely-spaced calls: measured, **2^20
        // candidates**, each testable over the wire as one `GET`. Reproduced
        // end to end — read another session's pending `sampling/createMessage`
        // and answer it with forged content
        // (W2 re-audit 2026-09-02, `mcp-http` F1).
        var raw: [16]u8 = undefined;
        fillRandom(&raw);
        var idbuf: [32]u8 = undefined;
        // Not `std.fmt` `{x}`: it indexes a digit table by each secret nibble
        // (ctgrind `mcp-http/sid`, 2026-10-10). Same lowercase text.
        sidhex.encode(&idbuf, &raw);
        const id_txt: []const u8 = &idbuf;
        // A collision would silently merge two peers, which is the very thing
        // the id exists to prevent. At 128 bits it never happens; refusing is
        // still the only honest answer if it does.
        if (self.map.contains(id_txt)) return error.TooManySessions;
        const id = try self.gpa.dupe(u8, id_txt);
        errdefer self.gpa.free(id);
        const s = try self.gpa.create(Session);
        errdefer self.gpa.destroy(s);
        // seq is allocated under the lock and never reused, so it is a unique
        // peer handle for this session's lifetime.
        s.* = .{ .id = id, .tag = self.seq, .last_seen_ns = monoNs() };
        try self.by_tag.ensureUnusedCapacity(self.gpa, 1);
        try self.map.ensureUnusedCapacity(self.gpa, 1);
        if (host != null) try self.hosts.ensureUnusedCapacity(self.gpa, 1);
        // Nothing below can fail. Evicting only now keeps an OOM above from
        // freeing a session whose peer handle nobody would then see, so
        // `forgetPeer` would never run for it (2026-11-25 no-panic sweep).
        var evicted: ?u64 = null;
        if (own_full) {
            // One of its own goes, which is room in the whole table and in
            // the server's peer table as well.
            evicted = self.evictIdleOf(host.?) orelse return error.TooManySessions;
        } else if (full) {
            // A full table used to be permanent: nothing but an explicit
            // DELETE ever freed a session, so `max_sessions` abandoned
            // `initialize`s locked every later client out forever. The cap
            // bounded memory and the quantity it bounded never fell on its own
            // (W2 re-audit 2026-09-02, `mcp-http` F2).
            // canEvictIdle held above under the same lock and the clock is
            // monotonic, so this finds the session; the errdefers stay honest
            // if it ever does not.
            evicted = self.evictIdle() orelse return error.TooManySessions;
        }
        self.by_tag.putAssumeCapacityNoClobber(s.tag, s);
        self.map.putAssumeCapacityNoClobber(id, s);
        if (host) |h| {
            const at = self.hosts.getOrPutAssumeCapacity(h);
            if (!at.found_existing) at.value_ptr.* = .{};
            at.value_ptr.count += 1;
            s.host = h;
        }
        // Links it into both touch-order lists.
        self.touch(s);
        return .{ .id = id, .tag = s.tag, .evicted = evicted };
    }

    /// Whether `evictIdle` would free a session now. Caller holds the lock.
    fn canEvictIdle(self: *const Sessions) bool {
        const oldest = self.lru_oldest orelse return false;
        return monoNs() -| oldest.last_seen_ns >= self.max_idle_ns;
    }

    /// Whether `evictIdleOf` would free a session of `host` now. Caller holds
    /// the lock.
    fn canEvictIdleOf(self: *const Sessions, host: Host) bool {
        const hs = self.hosts.get(host) orelse return false;
        const oldest = hs.oldest orelse return false;
        return monoNs() -| oldest.last_seen_ns >= self.max_idle_ns;
    }

    /// `evictIdle` among the sessions of `host`: its least recently touched
    /// one, if that has been idle for `max_idle_ns`. Caller holds the lock.
    fn evictIdleOf(self: *Sessions, host: Host) ?u64 {
        if (!self.canEvictIdleOf(host)) return null;
        const oldest = self.hosts.get(host).?.oldest.?;
        const kv = self.map.fetchSwapRemove(oldest.id) orelse return null;
        const tag = kv.value.tag;
        self.freeSession(kv.value);
        return tag;
    }

    /// Drop the least-recently-touched session **if** it has been idle longer
    /// than `max_idle_ns`. Caller holds the lock. Returns the freed session's
    /// peer handle, so the caller can hand it to `mcp.Server.forgetPeer` — the
    /// server keeps per-peer handshake state and has no other way to learn
    /// that a session is gone.
    ///
    /// Deliberately not a plain LRU eviction: taking a live session away from
    /// a client to make room for a new one would turn a flood into a
    /// cross-client denial instead of an outage, which is worse. An abandoned
    /// flood self-heals; a busy server still refuses.
    fn evictIdle(self: *Sessions) ?u64 {
        // The list head is the least recently touched session: O(1) instead of
        // a scan of the table. The idle test (`canEvictIdle`) is what keeps
        // this from being a plain LRU.
        if (!self.canEvictIdle()) return null;
        const oldest = self.lru_oldest.?;
        const key = oldest.id;
        const kv = self.map.fetchSwapRemove(key) orelse return null;
        const tag = kv.value.tag;
        self.freeSession(kv.value);
        return tag;
    }

    fn exists(self: *Sessions, id: []const u8) bool {
        return self.tagOf(id) != null;
    }

    /// The session's peer handle (see `Session.tag`), or null when unknown.
    /// Pass it as `mcp.RequestOptions.peer` when issuing a server→client
    /// request for this session, so only that session's answer resolves it.
    pub fn tagOf(self: *Sessions, id: []const u8) ?u64 {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const s = self.map.get(id) orelse return null;
        self.touch(s);
        return s.tag;
    }

    /// Tear a session down (on `DELETE`). Returns its peer handle when it
    /// existed, so the caller can `mcp.Server.forgetPeer` it (see `evictIdle`).
    fn destroy(self: *Sessions, id: []const u8) ?u64 {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const kv = self.map.fetchSwapRemove(id) orelse return null;
        const tag = kv.value.tag;
        self.freeSession(kv.value);
        return tag;
    }

    /// Enqueue a server→client message for a session's `GET` stream (deliver on
    /// the client's next connect/reconnect). Callable from any thread. Returns
    /// false if the session is unknown. `data` is copied.
    pub fn push(self: *Sessions, id: []const u8, data: []const u8) error{OutOfMemory}!bool {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const s = self.map.get(id) orelse return false;
        try self.enqueue(s, data);
        return true;
    }

    /// `push` by peer handle (`Session.tag`): how `Transport.pushSink` delivers
    /// `mcp`'s change notifications to a session's `GET` stream.
    pub fn pushTag(self: *Sessions, tag: u64, data: []const u8) error{OutOfMemory}!bool {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const s = self.by_tag.get(tag) orelse return false;
        try self.enqueue(s, data);
        return true;
    }

    /// Whether `tag` names a live session.
    fn hasTag(self: *Sessions, tag: u64) bool {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        return self.by_tag.contains(tag);
    }

    /// Caller holds the lock.
    fn enqueue(self: *Sessions, s: *Session, data: []const u8) error{OutOfMemory}!void {
        const copy = try self.gpa.dupe(u8, data);
        var stored = false;
        defer if (!stored) self.gpa.free(copy); // not buffered (or an error)
        // `replay_depth == 0` keeps no replay buffer at all (a held `GET` still
        // gets the event live); it used to index `items[0]` of an empty list.
        const oversized = self.replay_max_bytes != 0 and copy.len > self.replay_max_bytes;
        while (s.events.items.len > 0 and (s.events.items.len >= self.replay_depth or
            (!oversized and self.replay_max_bytes != 0 and s.event_bytes + copy.len > self.replay_max_bytes)))
        {
            s.event_bytes -= s.events.items[0].data.len;
            self.gpa.free(s.events.items[0].data);
            _ = s.events.orderedRemove(0);
        }
        const id = s.next_event_id;
        s.next_event_id += 1;
        if (self.replay_depth > 0 and !oversized) {
            // The id is consumed only once the event is stored (or deliberately not).
            s.events.append(self.gpa, .{ .id = id, .data = copy }) catch |e| {
                s.next_event_id -= 1;
                return e;
            };
            s.event_bytes += copy.len;
            stored = true;
        }
        // A held `GET` gets it at once; the buffer keeps it for a reconnect
        // (`Last-Event-ID`). A queue overflow ends that stream: the client
        // reconnects and replays.
        if (s.held) |h| {
            var aw: std.Io.Writer.Allocating = .init(self.gpa);
            defer aw.deinit();
            var idbuf: [24]u8 = undefined;
            const idstr = std.mem.print(&idbuf, "{d}", .{id}) catch unreachable;
            http.sse.writeEvent(&aw.writer, .{ .id = idstr, .data = copy }) catch return;
            h.send(aw.written()) catch {};
        }
    }

    /// Mark a session closing — its next `GET` drains what is queued and ends.
    pub fn close(self: *Sessions, id: []const u8) void {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        if (self.map.get(id)) |s| {
            s.closing = true;
            if (s.held) |h| h.finish();
        }
    }

    const Attach = union(enum) { unknown, conflict, ok: struct { closing: bool } };

    /// Start holding `hold` as the session's `GET` stream: under one lock,
    /// snapshot every event after `after` into `out` and make `hold` the
    /// stream later events go to, so none falls between the replay and the
    /// live feed. `.conflict` when another stream is held and its peer is
    /// still there (one stream per session, as the reference SDKs).
    fn attachHold(
        self: *Sessions,
        id: []const u8,
        hold: *http.Server.Hold,
        after: u64,
        arena: std.mem.Allocator,
        out: *std.ArrayList(StoredEvent),
    ) error{OutOfMemory}!Attach {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const s = self.map.get(id) orelse return .unknown;
        if (s.held) |h| if (!h.gone()) return .conflict;
        for (s.events.items) |e| {
            if (e.id > after)
                try out.append(arena, .{ .id = e.id, .data = try arena.dupe(u8, e.data) });
        }
        s.held = hold;
        return .{ .ok = .{ .closing = s.closing } };
    }

    /// Stop feeding `hold`; whether the session is closing (or gone: false).
    /// After this returns no feeder touches `hold`.
    fn detachHold(self: *Sessions, id: []const u8, hold: *http.Server.Hold) bool {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const s = self.map.get(id) orelse return false;
        if (s.held == hold) s.held = null;
        return s.closing;
    }

    /// Whether a `GET` stream is held on the session now (null: unknown session).
    fn heldNow(self: *Sessions, id: []const u8) ?bool {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const s = self.map.get(id) orelse return null;
        return if (s.held) |h| !h.gone() else false;
    }

    /// Snapshot (into `arena`) every event with id > `after`, returning them via
    /// `out`; the bool is the session's `closing` flag. Null ⇒ unknown session.
    /// Copies under the lock so the caller can write to the socket lock-free.
    fn drainAfter(
        self: *Sessions,
        id: []const u8,
        after: u64,
        arena: std.mem.Allocator,
        out: *std.ArrayList(StoredEvent),
    ) error{OutOfMemory}!?bool {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const s = self.map.get(id) orelse return null;
        for (s.events.items) |e| {
            if (e.id > after)
                try out.append(arena, .{ .id = e.id, .data = try arena.dupe(u8, e.data) });
        }
        return s.closing;
    }
};

/// A peer handle no session and no other request uses: from 2^62 up (session
/// tags count from 1). A 2026-07-28 request is otherwise served as peer 0, which
/// every client shares; a held listen and a cancellable `tools/call` need one of
/// their own, so that a notification or a cancellation reaches only them.
var private_peer_seq: std.atomic.Value(u64) = .init(1 << 62);

fn privatePeer() u64 {
    return private_peer_seq.fetchAdd(1, .monotonic);
}

/// The open 2026-07-28 `subscriptions/listen` streams — the only push channel
/// of that revision — held open on their POST (`http.Server.Hold`). Optional:
/// set `Transport.listens` to hold them; without it a listen is acknowledged
/// and closed at once (the graceful closure), as before. `mcp.Server.push`
/// must be on too, or `mcp` itself closes every listen.
///
/// Each held listen gets a peer handle of its own (`privatePeer`, never a
/// session tag), so `mcp` routes a listen's notifications to exactly that
/// stream. `Transport.pushSink` maps a peer to its stream (or, for a session
/// peer, to the session's `GET` queue). Thread-safe; must outlive the Router.
pub const Listens = struct {
    gpa: std.mem.Allocator,
    lock: std.atomic.Mutex = .unlocked,
    /// An array hash map: streams open and close for as long as the server
    /// runs, and `swapRemove` leaves no tombstone.
    map: std.AutoArrayHashMapUnmanaged(u64, *Held) = .empty,
    /// The sink's writer and its routing state: used only inside
    /// `mcp.Server.notify*`, which run under `Transport.lock`.
    feed: std.Io.Writer = .{ .vtable = &.{ .drain = feedDrain }, .buffer = &.{} },
    line: std.ArrayList(u8) = .empty,
    cur_peer: u64 = 0,
    cur_sessions: ?*Sessions = null,
    /// The most listen streams one client address may have open at once (an
    /// IPv4 address or an IPv6 /64). null, the default: a quarter of
    /// `mcp.max_listens` (1024). 0: no bound. Each held listen is a peer of
    /// its own to `mcp`, so its bound for one peer never met them, and one
    /// client could open all `mcp.max_listens` of the server. A request past
    /// it is answered 429 before `mcp` sees it. Not counted where the request
    /// has no address (socket-free serving).
    /// ⚠ Behind a proxy that does not pass the client's address on, all
    /// clients are one address: set it to what that address is to have, or
    /// to 0.
    max_per_address: ?usize = null,
    /// The listens of each address that has one.
    hosts: std.AutoArrayHashMapUnmanaged(Host, usize) = .empty,
    host_names: HostNames = .{},
    /// Requests refused because the address had its share.
    refused_address: u64 = 0,

    // secret-api-ok: `host_names.key` is not drawn yet, and once drawn it keys the names of client addresses against chosen collisions; it guards no data and is no credential
    pub fn init(gpa: std.mem.Allocator) Listens {
        return .{ .gpa = gpa };
    }

    /// Call only once no listen is held any more (after the server stopped).
    pub fn deinit(self: *Listens) void {
        self.map.deinit(self.gpa);
        self.hosts.deinit(self.gpa);
        self.line.deinit(self.gpa);
        self.* = undefined;
    }

    /// What `max_per_address` comes to; 0 = no bound.
    pub fn perAddress(self: *const Listens) usize {
        return self.max_per_address orelse mcp.max_listens / 4;
    }

    /// How many listen requests of `address` are being served now, as
    /// `max_per_address` counts them.
    // secret-api-ok: `host_names.key` keys the names of client addresses against chosen collisions; it guards no data and is no credential
    pub fn listensOf(self: *Listens, address: std.Io.net.IpAddress) usize {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        return self.hosts.get(self.host_names.of(address)) orelse 0;
    }

    /// How many listen requests were refused because their address had its
    /// share.
    pub fn refusedForAddress(self: *Listens) u64 {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        return self.refused_address;
    }

    const Entered = union(enum) {
        /// Given back with `leave`; null where nothing is counted.
        in: ?Host,
        full,
        no_memory,
    };

    /// One more listen of `address`, if it has fewer than its share.
    fn enter(self: *Listens, address: ?std.Io.net.IpAddress) Entered {
        const share = self.perAddress();
        const a = address orelse return .{ .in = null };
        if (share == 0) return .{ .in = null };
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const host = self.host_names.of(a);
        const at = self.hosts.getOrPut(self.gpa, host) catch return .no_memory;
        if (!at.found_existing) at.value_ptr.* = 0;
        if (at.value_ptr.* >= share) {
            self.refused_address += 1;
            return .full;
        }
        at.value_ptr.* += 1;
        return .{ .in = host };
    }

    fn leave(self: *Listens, place: ?Host) void {
        const host = place orelse return;
        lockSpin(&self.lock);
        defer self.lock.unlock();
        const n = self.hosts.getPtr(host).?;
        n.* -= 1;
        // As large as the addresses that have a listen, not as those that ever had.
        if (n.* == 0) _ = self.hosts.swapRemove(host);
    }

    /// Listen streams held open now.
    pub fn count(self: *Listens) usize {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        return self.map.count();
    }

    /// End every held listen gracefully: each answers its request with the
    /// subscription's graceful-close result (subscriptions.mdx "Graceful
    /// Closure") and its response ends. `http.Server.shutdownGraceful` does
    /// the same for the listens on that server.
    pub fn finishAll(self: *Listens) void {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        for (self.map.values()) |h| h.finish();
    }

    fn add(self: *Listens, peer: u64, held: *Held) error{OutOfMemory}!void {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        try self.map.put(self.gpa, peer, held);
    }

    fn remove(self: *Listens, peer: u64) void {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        _ = self.map.swapRemove(peer);
    }

    fn heldOf(self: *Listens, peer: u64) ?*Held {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        return self.map.get(peer);
    }

    /// `mcp` writes whole newline-terminated lines; each goes to `cur_peer`.
    fn feedDrain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Listens = @alignCast(@fieldParentPtr("feed", w));
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            self.line.appendSlice(self.gpa, d) catch return error.WriteFailed;
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| self.line.appendSlice(self.gpa, last) catch return error.WriteFailed;
        consumed += last.len * splat;
        while (std.mem.findScalar(u8, self.line.items, '\n')) |nl| {
            const ok = self.route(std.mem.trimEnd(u8, self.line.items[0..nl], "\r"));
            const rest = self.line.items.len - (nl + 1);
            std.mem.copyForwards(u8, self.line.items[0..rest], self.line.items[nl + 1 ..]);
            self.line.shrinkRetainingCapacity(rest);
            if (!ok) {
                self.line.clearRetainingCapacity();
                return error.WriteFailed;
            }
        }
        return consumed;
    }

    fn route(self: *Listens, line: []const u8) bool {
        if (line.len == 0) return true;
        if (self.heldOf(self.cur_peer)) |h| {
            var aw: std.Io.Writer.Allocating = .init(self.gpa);
            defer aw.deinit();
            http.sse.writeEvent(&aw.writer, .{ .data = line }) catch return false;
            h.send(aw.written()) catch return false;
            return true;
        }
        const sessions = self.cur_sessions orelse return false;
        return sessions.pushTag(self.cur_peer, line) catch false;
    }
};

/// One held listen, from the moment `mcp` has registered it: its request thread
/// first writes the acknowledgment and commits the response, which may take as
/// long as the client likes, and what is sent meanwhile waits here (`early`,
/// as large as the hold's queue).
const Held = struct {
    gpa: std.mem.Allocator,
    lock: std.atomic.Mutex = .unlocked,
    hold: http.Server.Hold = .{},
    open: bool = false,
    limit: usize,
    on_full: http.Server.Hold.OnFull,
    early: std.ArrayList(u8) = .empty,
    /// `finish` was called, or `early` ran over under `.end_stream`.
    finished: bool = false,
    /// What `mcp` ended the stream with (`mcp.PushSink.end`), for after the
    /// queue. Under `Transport.lock`.
    last: []u8 = &.{},

    fn deinit(h: *Held) void {
        h.early.deinit(h.gpa);
        h.gpa.free(h.last);
    }

    fn send(h: *Held, bytes: []const u8) error{ Closed, Full }!void {
        lockSpin(&h.lock);
        defer h.lock.unlock();
        if (h.open) return h.hold.send(bytes);
        if (h.finished) return error.Closed;
        const fits = bytes.len <= h.limit - h.early.items.len;
        if (fits) if (h.early.appendSlice(h.gpa, bytes)) |_| return else |_| {};
        if (h.on_full == .end_stream) h.finished = true;
        return error.Full;
    }

    fn finish(h: *Held) void {
        lockSpin(&h.lock);
        defer h.lock.unlock();
        h.finished = true;
        if (h.open) h.hold.finish();
    }

    /// `hold` has begun: hand over what came before.
    fn begun(h: *Held) void {
        lockSpin(&h.lock);
        defer h.lock.unlock();
        h.open = true;
        h.hold.send(h.early.items) catch {}; // it fits: the queue is empty and as large
        if (h.finished) h.hold.finish();
    }
};

/// The Streamable HTTP transport over one `mcp.Server`. Immutable config; the
/// `server` and this `Transport` must outlive the Router.
pub const Transport = struct {
    /// Allocator for the per-request body read + response capture (short-lived;
    /// freed before the handler returns). Must be safe for threads, on a server
    /// that serves one connection at a time as well: while a tool runs, the task
    /// that writes its progress allocates from it too (`stream_io`).
    gpa: std.mem.Allocator,
    /// The MCP server this endpoint fronts. Must outlive the Router.
    server: *mcp.Server,
    /// Endpoint path (exact match). Default `/mcp`.
    path: []const u8 = "/mcp",
    /// Largest POST body accepted before answering 413. Default 4 MiB.
    max_body: usize = 4 << 20,
    /// Serializes `handleMessage`. No default, on purpose: `http.Server`
    /// serves from several threads and `mcp.Server` is for one at a time, so
    /// a transport without a lock is right only where the caller knows that
    /// one task serves everything. `IoLock` for a server, `.none` to say so.
    lock: Lock,
    /// Allowed `Origin` header values (ASCII case ignored) — the MCP-mandated
    /// DNS-rebinding defense for a locally-bound server (browser JS on another
    /// site cannot forge `Origin`). **Empty ⇒ every origin is accepted** (the
    /// dev default; safe only when the port is not reachable by a browser, e.g.
    /// loopback with no local web content, or auth in front). When non-empty, a
    /// request whose `Origin` header is present but not listed, or repeated,
    /// gets **403**; a
    /// request with **no** `Origin` (a non-browser client) is allowed — the
    /// attack this blocks is browser-driven. List full origins,
    /// e.g. `"http://localhost:7717"`.
    allowed_origins: []const []const u8 = &.{},
    /// The `Host` half of the DNS-rebinding defense (the TypeScript SDK's
    /// `hostHeaderValidation`, the Python SDK's `allowed_hosts`): a page that
    /// rebinds a name of its own to the server's address reaches it with the
    /// attacker's `Host`. With a guard every request's `Host` must pass it
    /// (`http.HostGuard`: names without the port, `.example.org` for
    /// subdomains, IP literals and `localhost` allowed unless turned off),
    /// else **403**.
    host_guard: ?http.HostGuard = null,
    /// Without `host_guard`: a request that arrives from a loopback address
    /// must carry a loopback `Host` (`localhost`, `127.0.0.1`, `[::1]`, any
    /// port), else **403** — the Go SDK's default DNS-rebinding protection (its
    /// `DisableLocalhostProtection` turns it off; so does `false` here). A
    /// reverse proxy on the same machine that forwards a public `Host` needs a
    /// `host_guard` naming it, or this off. Requests from other addresses, and
    /// socket-free ones, are not checked.
    localhost_protection: bool = true,
    /// Authorization (`auth.Auth`): with it every request to `path` needs a
    /// valid bearer token, the RFC 9728 document is served, and handlers see
    /// the token's `mcp.AuthInfo` as `call.auth`. Null (the default): no
    /// authorization, though an `mcp.AuthInfo` a middleware of the caller's
    /// own stored with `ctx.setTyped` is still passed on. Must outlive the
    /// Router.
    auth: ?*const auth.Auth = null,
    /// Response delivery policy. `.auto` (default): when the client's `Accept`
    /// header includes `text/event-stream`, the POST response is delivered as
    /// an **SSE stream** so a tool call's `notifications/progress` reach the
    /// client live (each JSON-RPC message becomes one SSE `data:` event; the
    /// stream closes after the response). Clients that don't accept SSE still
    /// get a single `application/json` response. `.off`: always
    /// `application/json` (no streaming).
    stream: StreamMode = .auto,
    /// Optional session registry. Null ⇒ **stateless** (no `Mcp-Session-Id`;
    /// `GET`/`DELETE` → 405). Set a `*Sessions` to enable session assignment /
    /// validation and the server→client `GET /mcp` stream. Must outlive the
    /// Router.
    sessions: ?*Sessions = null,
    /// What a **stateless** endpoint does with a client's JSON-RPC *response*
    /// to a server→client request. Only consulted when `sessions` is null;
    /// with a registry every POST carries its session's peer handle and the
    /// question does not arise. See `StatelessResponses`.
    stateless_responses: StatelessResponses = .reject,
    /// Held-open `subscriptions/listen` and `events/stream` streams (see
    /// `Listens`). Null (the default): each is acknowledged and closed at once.
    listens: ?*Listens = null,
    /// Bytes of notifications one held listen may have queued and not yet
    /// written; a burst past it ends that stream with the graceful close
    /// (the client re-subscribes) rather than dropping notifications unseen.
    /// Of the stream of a POSTed request it bounds the progress: of the
    /// `notifications/progress` past it, because the client reads slower than
    /// the tool reports, only the newest is kept. The response and everything
    /// else the server writes for that request is kept, whatever its size.
    listen_queue_bytes: usize = 64 * 1024,
    /// Runs the task that writes a running tool's progress to its client while
    /// the tool holds `lock` (started with the first such message, ended with
    /// the request). Null: the server's own `io`, over HTTP/1.1 and HTTP/2.
    /// Where that is not to be had (HTTP/3, `serveStream` without a socket, an
    /// `h2_dispatcher` of fibers, an `Io` that starts no more tasks) and this
    /// is null too, progress goes out together with the response, and
    /// `listen_queue_bytes` bounds that of the whole call.
    /// `post_keepalive.io` serves as well.
    stream_io: ?std.Io = null,
    /// Idle timeout and heartbeat of a held listen (`http.Server.Hold.Options`;
    /// `on_full` is the transport's own). Default: neither, as the
    /// reference SDKs.
    listen_hold: http.Server.Hold.Options = .{},
    /// Keep an idle SSE response of a POSTed request open with comment lines
    /// (`: keep-alive`), so an intermediary does not cut a long tool call that
    /// reports no progress (the Go SDK's `StreamKeepAlive`). Null (the
    /// default): off. The first comment commits the response: from then on the
    /// status is 200 and the stream is SSE, so a 2026-07-28 error that would
    /// have had its own status arrives as an event. Requests only, never a
    /// notification or a client's response; a held `subscriptions/listen` has
    /// `listen_hold` instead, and the `application/json` mode sends nothing.
    post_keepalive: ?PostKeepAlive = null,
    /// With `sessions`: hold the session's `GET` stream open over a real
    /// connection (`http.Server.Hold`), as the reference SDKs do, so
    /// server-initiated messages reach the client at once; `listen_queue_bytes`
    /// and `listen_hold` apply to it too. A second `GET` while one is held
    /// is 409. False: each `GET` replays what is queued and closes (the
    /// client's `EventSource` reconnects), the behaviour before 2026-11-24.
    /// Socket-free (`serveStream` without a socket) and refused holds
    /// (`max_held_responses`, h2 without a dispatcher) fall back to it.
    hold_get: bool = true,

    pub const StreamMode = enum { auto, off };

    /// See `post_keepalive`.
    pub const PostKeepAlive = struct {
        /// Runs the task that writes the comments (`io.concurrent`; where that is
        /// unavailable the request is served without comments). Must be able
        /// to use the server's socket, so normally the server's own `io`.
        io: std.Io,
        /// Silence on the stream after which a comment is written.
        interval_ms: u32 = 30_000,
    };

    /// The `mcp.PushSink` for `mcp.Server.notifyListChanged` /
    /// `notifyResourceUpdated`: a held listen's peer writes SSE events on its
    /// stream, a session peer queues on the session's `GET` stream. Call the
    /// `notify*` functions under `lock`, like every other `mcp.Server` call.
    /// Needs `listens`; without it every peer is skipped.
    pub fn pushSink(t: *const Transport) mcp.PushSink {
        return .{ .ctx = @constCast(t), .writerFor = sinkWriterFor, .end = sinkEnd };
    }

    /// The clock of the Events extension over this transport: calls
    /// `mcp.events.Events.tick` under `lock` whenever it is due, until
    /// canceled. Start it with `io.concurrent` once `Events.attach` ran, and
    /// cancel it before the server's `Events` goes away. Needs `listens`, or
    /// there is no stream to serve, and a real `lock`: this is a second thread
    /// on `mcp.Server`, and the default `Lock.none` lets it race the requests
    /// even of a server that has one thread.
    pub fn runEvents(t: *const Transport, io: std.Io) std.Io.Cancelable!void {
        const events = t.server.events orelse return;
        while (true) {
            t.lock.acquire();
            const wait_ms = events.tick(t.pushSink());
            t.lock.release();
            // At least a moment, so that others get the lock.
            const wait: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(@max(wait_ms, 1)), .clock = .awake };
            try wait.sleep(io);
        }
    }

    /// `mcp` has ended an `events/stream`: its own thread writes `last` once
    /// the queue is delivered (`heldListen`). Out of memory it ends without.
    fn sinkEnd(ctx: ?*anyopaque, peer: u64, last: []const u8) void {
        const t: *const Transport = @ptrCast(@alignCast(ctx.?));
        const l = t.listens orelse return;
        const h = l.heldOf(peer) orelse return;
        if (h.last.len == 0) h.last = h.gpa.dupe(u8, last) catch &.{};
        h.finish();
    }

    fn sinkWriterFor(ctx: ?*anyopaque, peer: u64) ?*std.Io.Writer {
        const t: *const Transport = @ptrCast(@alignCast(ctx.?));
        const l = t.listens orelse return null;
        if (l.heldOf(peer) == null) {
            const sessions = t.sessions orelse return null;
            if (!sessions.hasTag(peer)) return null;
        }
        l.cur_peer = peer;
        l.cur_sessions = t.sessions;
        l.line.clearRetainingCapacity();
        return &l.feed;
    }

    /// Whether a stateless endpoint may correlate a client's response to a
    /// server→client request (`sampling/createMessage`, `elicitation/create`).
    ///
    /// Without a `Sessions` registry the transport has **no** way to tell two
    /// clients apart: every POST is peer 0, so `mcp`'s peer check (which only
    /// ever compares the issuing peer against the answering one) admits any
    /// client's answer to any client's request. Request ids are small
    /// consecutive integers, so guessing one is not work.
    pub const StatelessResponses = enum {
        /// Fail closed (the default). A POST that could correlate — no
        /// `method`, an integer `id`, and a `result` or `error` — is refused
        /// with **400** and never reaches `mcp.Server`, so no client's answer
        /// can land in another client's flow. A stateless endpoint therefore
        /// cannot complete a sampling/elicitation round trip at all; configure
        /// `sessions` for that, which is what the transport spec's session
        /// model is for.
        reject,
        /// Trust every client to be the same client: correlate responses as
        /// peer 0. Only for an endpoint that genuinely serves **one** client
        /// (a loopback bridge, a test harness, a single-tenant sidecar). On a
        /// multi-client endpoint this is a data leak between clients, and the
        /// transport cannot detect the difference — that is the whole reason
        /// this is an explicit opt-in and not the default.
        single_client,
    };

    pub fn middleware(t: *const Transport) router.Middleware {
        return .{ .state = @constCast(t), .run = middlewareRun };
    }
};

fn middlewareRun(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const t: *const Transport = @ptrCast(@alignCast(state.?));

    if (t.auth) |a| if (a.metadata) |*md| {
        var pbuf: [1024]u8 = undefined;
        if (auth.metadataPath(&pbuf, t.path)) |mp| if (std.mem.eql(u8, ctx.req.path, mp)) return serveMetadata(ctx, md);
    };

    if (!std.mem.eql(u8, ctx.req.path, t.path)) return next.run(ctx);

    if (!hostAllowed(t, ctx.req) or !originAllowed(t, ctx.req)) {
        ctx.res.setStatus(403);
        try ctx.res.setHeader("Content-Type", "text/plain");
        try ctx.res.writeAll("Forbidden\n");
        return;
    }

    if (t.auth) |a| {
        var arena_state = std.heap.ArenaAllocator.init(t.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        var fields = ctx.req.headerAll("authorization");
        const first = fields.next();
        const repeated = fields.next() != null;
        const outcome = auth.check(a, arena, first, repeated) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.VerifierFailed => return authServerError(ctx),
        };
        var info: mcp.AuthInfo = switch (outcome) {
            .refused => |r| return refuseAuth(ctx, arena, a, r),
            .ok => |i| i,
        };
        const prev = ctx.setTyped(mcp.AuthInfo, &info) catch return authServerError(ctx);
        defer _ = ctx.setTyped(mcp.AuthInfo, prev) catch {};
        return dispatch(t, ctx);
    }
    return dispatch(t, ctx);
}

fn dispatch(t: *const Transport, ctx: *router.Ctx) anyerror!void {
    switch (ctx.req.method) {
        .post => return handlePost(t, ctx),
        .get => if (t.sessions != null) return handleGet(t, ctx) else return methodNotAllowed(t, ctx),
        .delete => if (t.sessions != null) return handleDelete(t, ctx) else return methodNotAllowed(t, ctx),
        else => return methodNotAllowed(t, ctx),
    }
}

/// The RFC 9728 document: unauthenticated, readable cross-origin (a
/// browser-based client fetches it from the challenge's URL).
fn serveMetadata(ctx: *router.Ctx, md: *const auth.ProtectedResourceMetadata) anyerror!void {
    if (ctx.req.method != .get) {
        ctx.res.setStatus(405);
        try ctx.res.setHeader("Allow", "GET");
        try ctx.res.setHeader("Content-Type", "text/plain");
        try ctx.res.writeAll("Method Not Allowed\n");
        return;
    }
    var buf: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    md.write(&w) catch return authServerError(ctx); // a document over 8 KiB: misconfigured
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.setHeader("Access-Control-Allow-Origin", "*");
    try ctx.res.setHeader("Cache-Control", "max-age=3600");
    try ctx.res.writeAll(w.buffered());
}

/// 401/403 with the RFC 6750 challenge and the TypeScript SDK's JSON body.
fn refuseAuth(ctx: *router.Ctx, arena: std.mem.Allocator, a: *const auth.Auth, r: auth.Refusal) anyerror!void {
    var hv: std.Io.Writer.Allocating = .init(arena);
    try auth.challenge(&hv.writer, a, r);
    var body: std.Io.Writer.Allocating = .init(arena);
    try auth.refusalBody(&body.writer, r);
    ctx.res.setStatus(r.status);
    try ctx.res.setHeader("WWW-Authenticate", hv.written());
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.writeAll(body.written());
}

fn authServerError(ctx: *router.Ctx) anyerror!void {
    ctx.res.setStatus(500);
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.writeAll("{\"error\":\"server_error\",\"error_description\":\"Token verification failed\"}");
}

/// DNS-rebinding guard, `Host` half (see `Transport.host_guard` and
/// `localhost_protection`).
fn hostAllowed(t: *const Transport, req: *const http.Server.Request) bool {
    if (t.host_guard) |*g| return g.check(req);
    if (!t.localhost_protection) return true;
    const peer = req.peer orelse return true;
    if (!netaddr.Ip.fromStd(peer).isLoopback()) return true;
    const loopback_only: http.HostGuard = .{};
    return loopback_only.check(req);
}

fn methodNotAllowed(t: *const Transport, ctx: *router.Ctx) anyerror!void {
    ctx.res.setStatus(405);
    try ctx.res.setHeader("Allow", if (t.sessions != null) "POST, GET, DELETE" else "POST");
    try ctx.res.setHeader("Content-Type", "text/plain");
    try ctx.res.writeAll("Method Not Allowed\n");
}

fn notFound(ctx: *router.Ctx) anyerror!void {
    ctx.res.setStatus(404);
    try ctx.res.setHeader("Content-Type", "text/plain");
    try ctx.res.writeAll("Session Not Found\n");
}

/// DNS-rebinding guard (MCP transport security): with a non-empty allowlist, a
/// present `Origin` must match (ASCII case ignored: scheme and host are
/// case-insensitive, and an origin holds nothing else but a port) and be the
/// only one; an absent `Origin` (non-browser client) is allowed. An empty allowlist accepts everything.
fn originAllowed(t: *const Transport, req: *const http.Server.Request) bool {
    if (t.allowed_origins.len == 0) return true;
    var values = req.headerAll("origin");
    const origin = values.next() orelse return true;
    if (values.next() != null) return false;
    for (t.allowed_origins) |allowed| {
        if (std.ascii.eqlIgnoreCase(allowed, origin)) return true;
    }
    return false;
}

/// Whether the client's `Accept` header admits an SSE response.
fn acceptsSse(req: *const http.Server.Request) bool {
    const accept = req.header("accept") orelse return false;
    return std.ascii.findIgnoreCase(accept, "text/event-stream") != null;
}

/// Best-effort check whether a POST body is an `initialize` request (so the
/// transport assigns a session). A single-pass token scan — not a full
/// `std.json.Value` tree parse — since this only needs to answer one
/// question (does the top-level `method` say `"initialize"`?) and
/// `handleMessage`/`handleMessageFrom` does the real, authoritative parse
/// right after this returns; paying for a second full recursive-descent
/// parse (with a nested-map allocation per object/array level) just to ask
/// that one question was the redundant work. A malformed body here is not
/// an initialize either way — the real parse right after surfaces the
/// actual error.
fn isInitialize(gpa: std.mem.Allocator, body: []const u8) bool {
    var scanner: std.json.Scanner = .initCompleteInput(gpa, body);
    defer scanner.deinit();
    // Far longer than any real "method" key or "initialize" value; bounds
    // the scan against a pathological single giant token.
    const max_field_len = 64;

    if ((scanner.next() catch return false) != .object_begin) return false;
    var result = false;
    while (true) {
        const key_tok = scanner.nextAllocMax(gpa, .alloc_if_needed, max_field_len) catch return false;
        const key: []const u8 = switch (key_tok) {
            .object_end => return result,
            .string, .allocated_string => |k| k,
            else => return false, // malformed; the real parse will report it
        };
        defer if (key_tok == .allocated_string) gpa.free(key);

        if (std.mem.eql(u8, key, "method")) {
            const val_tok = scanner.nextAllocMax(gpa, .alloc_if_needed, max_field_len) catch return false;
            const val: []const u8 = switch (val_tok) {
                .string, .allocated_string => |s| s,
                else => "",
            };
            defer if (val_tok == .allocated_string) gpa.free(val);
            result = std.mem.eql(u8, val, "initialize");
        } else {
            if (!skipOneValue(&scanner)) return false;
        }
    }
}

/// Whether this POST body is a JSON-RPC message that could resolve one of our
/// pending server→client requests: a top-level object with **no** `method`, a
/// `result` or `error`, and an `id` that is a non-negative integer.
///
/// That is exactly `mcp.Server`'s own correlation predicate (`deliverResponse`
/// drops any id that is not a non-negative integer, and `handleMessageFrom`
/// only routes a `method`-less object carrying `result`/`error` there), so a
/// stateless endpoint refusing this set refuses precisely what it cannot
/// attribute — and nothing else keeps its previous behaviour. Same single-pass
/// scan as `isInitialize`, for the same reason: the authoritative parse happens
/// in `handleMessageFrom` right after.
fn correlatableResponse(gpa: std.mem.Allocator, body: []const u8) bool {
    var scanner: std.json.Scanner = .initCompleteInput(gpa, body);
    defer scanner.deinit();
    const max_field_len = 64; // longer than any key here or than a u64 in decimal

    if ((scanner.next() catch return false) != .object_begin) return false;
    var has_method = false;
    var has_payload = false;
    var has_int_id = false;
    while (true) {
        const key_tok = scanner.nextAllocMax(gpa, .alloc_if_needed, max_field_len) catch return false;
        const key: []const u8 = switch (key_tok) {
            .object_end => return !has_method and has_payload and has_int_id,
            .string, .allocated_string => |k| k,
            else => return false, // malformed; the real parse will report it
        };
        defer if (key_tok == .allocated_string) gpa.free(key);

        if (std.mem.eql(u8, key, "id")) {
            // Peek first so a non-numeric id is skipped as one whole value —
            // consuming only an `object_begin` here would desync the scan and
            // let a nested key masquerade as a top-level one.
            if ((scanner.peekNextTokenType() catch return false) != .number) {
                if (!skipOneValue(&scanner)) return false;
                continue;
            }
            const val_tok = scanner.nextAllocMax(gpa, .alloc_if_needed, max_field_len) catch return false;
            const txt: []const u8 = switch (val_tok) {
                .number, .allocated_number => |n| n,
                else => "",
            };
            defer if (val_tok == .allocated_number) gpa.free(txt);
            has_int_id = if (std.fmt.parseInt(u64, txt, 10)) |_| true else |_| false;
            continue;
        }
        if (std.mem.eql(u8, key, "method")) has_method = true;
        if (std.mem.eql(u8, key, "result") or std.mem.eql(u8, key, "error")) has_payload = true;
        if (!skipOneValue(&scanner)) return false;
    }
}

/// `Scanner.skipValue` after the checks it leaves to the caller. Its
/// `peekNextTokenType` reads the next octet without consulting the grammar, so
/// the value of `{"a":}` is "an object end", and `skipValue` meets that with
/// `unreachable` ("attempt to skip a non-value token") -- a panic in Debug and
/// ReleaseSafe, undefined behaviour in ReleaseFast, from a POST body nobody has
/// authenticated. Found by the 2026-10-10 fuzz driver (`{"a":}`, `[1,]`-shaped
/// members). A false return means "not a well-formed value here": neither
/// scanner's caller wants anything from such a body.
fn skipOneValue(scanner: *std.json.Scanner) bool {
    switch (scanner.peekNextTokenType() catch return false) {
        .object_end, .array_end, .end_of_document => return false,
        else => {},
    }
    scanner.skipValue() catch return false;
    return true;
}

/// The `Last-Event-ID` request header as a u64 (0 when absent/invalid ⇒ replay
/// the whole buffer).
fn parseLastEventId(req: *const http.Server.Request) u64 {
    const h = req.header("last-event-id") orelse return 0;
    return std.fmt.parseInt(u64, std.mem.trim(u8, h, " \t"), 10) catch 0;
}

/// `GET /mcp`: the server→client stream. Drain-and-close — replay every event
/// queued since `Last-Event-ID`, then close (the client reconnects for more).
fn handleGet(t: *const Transport, ctx: *router.Ctx) anyerror!void {
    const sessions = t.sessions.?;
    const sid = ctx.req.header("mcp-session-id") orelse return notFound(ctx);
    const after = parseLastEventId(ctx.req);
    if (t.hold_get and try heldGet(t, ctx, sessions, sid, after)) return;

    var arena_state = std.heap.ArenaAllocator.init(t.gpa);
    defer arena_state.deinit();

    var batch: std.ArrayList(Sessions.StoredEvent) = .empty;
    // Snapshot under the store lock (copies into the arena) so writing to the
    // socket below holds no lock and races no concurrent DELETE.
    // `drainAfter`'s bool is the session's `closing` flag. It used to be
    // discarded, and nothing else read the flag either — so the public
    // `Sessions.close` was inert: after it the session still accepted `push`,
    // still `exists`, and was never torn down. Honour it here, which is what
    // its doc always said ("its next GET drains what is queued and ends")
    // (W2 re-audit 2026-09-02, `mcp-http` F3).
    const closing = (try sessions.drainAfter(sid, after, arena_state.allocator(), &batch)) orelse
        return notFound(ctx);

    var es = try http.sse.EventStream.start(ctx.res);
    try writeDrained(t, sessions, sid, &es, batch.items, closing);
}

/// The drain-and-close body: every event of `batch` on `es`, or a heartbeat when
/// it is empty, then the session goes if it was closing.
fn writeDrained(t: *const Transport, sessions: *Sessions, sid: []const u8, es: *http.sse.EventStream, batch: []const Sessions.StoredEvent, closing: bool) anyerror!void {
    if (batch.len == 0) {
        // Nothing queued: a heartbeat keeps the response well-formed; the
        // client's EventSource reconnects (with Last-Event-ID) for later events.
        try es.comment("keep-alive");
        if (closing) forgetSession(t, sessions, sid);
        return;
    }
    for (batch) |e| {
        var idbuf: [24]u8 = undefined;
        const idstr = std.mem.print(&idbuf, "{d}", .{e.id}) catch unreachable;
        try es.send(.{ .id = idstr, .data = e.data });
    }
    // Everything queued has now been written, so the session has nothing left
    // to deliver and can go.
    if (closing) forgetSession(t, sessions, sid);
}

/// `GET /mcp` held open: replay what is queued after `Last-Event-ID`, then
/// keep the stream and write every message the session is sent
/// (`Sessions.enqueue`) until the client leaves, the session ends (`DELETE`,
/// `Sessions.close`, eviction), the server shuts down or the queue overflows.
/// Without a real connection it drains and closes on the stream it opened.
/// False: the server refuses a hold (nothing committed): the caller drains and
/// closes instead.
fn heldGet(t: *const Transport, ctx: *router.Ctx, sessions: *Sessions, sid: []const u8, after: u64) anyerror!bool {
    switch (sessions.heldNow(sid) orelse {
        try notFound(ctx);
        return true;
    }) {
        true => {
            ctx.res.setStatus(409);
            try ctx.res.setHeader("Content-Type", "application/json");
            try ctx.res.writeAll("{\"jsonrpc\":\"2.0\",\"id\":\"server-error\",\"error\":{\"code\":-32600,\"message\":\"Conflict: Only one SSE stream is allowed per session\"}}");
            return true;
        },
        false => {},
    }
    const queue = try t.gpa.alloc(u8, @max(t.listen_queue_bytes, 1));
    defer t.gpa.free(queue);
    var es = try http.sse.EventStream.start(ctx.res);
    var hold: http.Server.Hold = .{};
    var opts = t.listen_hold;
    opts.on_full = .end_stream;
    hold.begin(ctx.req, ctx.res, queue, opts) catch return false;
    var arena_state = std.heap.ArenaAllocator.init(t.gpa);
    defer arena_state.deinit();
    var batch: std.ArrayList(Sessions.StoredEvent) = .empty;
    if (hold.source == null) {
        // Socket-free (a test, `router`'s in-memory runs): no peer detection, so
        // drain and close as `handleGet` does -- on this stream, whose head
        // `begin` has already committed (`http` `Hold.begin` since 2026-11-28),
        // so `handleGet` could not start another.
        hold.end();
        const closing = (try sessions.drainAfter(sid, after, arena_state.allocator(), &batch)) orelse
            return true; // gone in the meantime: the head is out, the stream ends empty
        try writeDrained(t, sessions, sid, &es, batch.items, closing);
        return true;
    }
    defer hold.end();

    const attached = try sessions.attachHold(sid, &hold, after, arena_state.allocator(), &batch);
    var closing = false;
    switch (attached) {
        .ok => |a| closing = a.closing,
        // Gone or taken in the meantime: the head is out, the stream ends empty.
        .unknown, .conflict => return true,
    }
    var send_failed = false;
    for (batch.items) |e| {
        var idbuf: [24]u8 = undefined;
        const idstr = std.mem.print(&idbuf, "{d}", .{e.id}) catch unreachable;
        es.send(.{ .id = idstr, .data = e.data }) catch {
            send_failed = true;
            break;
        };
    }
    if (!send_failed and !closing) _ = hold.run();
    if (sessions.detachHold(sid, &hold) or closing) forgetSession(t, sessions, sid);
    return true;
}

/// Destroy a session AND drop the server-side handshake state that belongs to
/// it. `mcp.Server` scopes capabilities, the negotiated revision and the
/// pending budget per peer (`mcp.PeerState`); nothing else tells it a peer has
/// gone, so a transport that tore sessions down without this would walk into
/// `Server.max_peers` and start refusing new handshakes outright.
fn forgetSession(t: *const Transport, sessions: *Sessions, sid: []const u8) void {
    const tag = sessions.destroy(sid) orelse return;
    t.lock.acquire();
    defer t.lock.release();
    t.server.forgetPeer(tag);
}

/// `DELETE /mcp`: tear down the session named by `Mcp-Session-Id`.
fn handleDelete(t: *const Transport, ctx: *router.Ctx) anyerror!void {
    const sid = ctx.req.header("mcp-session-id") orelse return notFound(ctx);
    const sessions = t.sessions.?;
    if (sessions.tagOf(sid) == null) return notFound(ctx);
    forgetSession(t, sessions, sid);
    ctx.res.setStatus(204);
}

fn handlePost(t: *const Transport, ctx: *router.Ctx) anyerror!void {
    const body = ctx.req.reader().allocRemaining(t.gpa, .limited(t.max_body)) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => {
            ctx.res.setStatus(413);
            try ctx.res.setHeader("Content-Type", "text/plain");
            try ctx.res.writeAll("Payload Too Large\n");
            return;
        },
        error.ReadFailed => {
            ctx.res.setStatus(400);
            try ctx.res.setHeader("Content-Type", "text/plain");
            try ctx.res.writeAll("Bad Request\n");
            return;
        },
    };
    defer t.gpa.free(body);
    // What `mcp` would refuse as too wide is answered as too large, before
    // anything reads it as a request (or as the response to one of ours).
    if (!mcp.jsonMembersOk(body, t.server.max_object_members)) {
        ctx.res.setStatus(413);
        try ctx.res.setHeader("Content-Type", "application/json");
        try ctx.res.writeAll("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Request too large: an object has too many members\"}}\n");
        return;
    }

    // Per-operation scopes (`auth.Auth.scope_for`): the token was accepted
    // in `middlewareRun`; this operation may need more.
    if (t.auth) |a| if (a.scope_for != null) if (ctx.getTyped(mcp.AuthInfo)) |info| {
        var arena_state = std.heap.ArenaAllocator.init(t.gpa);
        defer arena_state.deinit();
        const op = auth.operationOf(t.gpa, arena_state.allocator(), body) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            // Fail closed: `scope_for` is never asked about an operation that
            // could not be read. `mcp` answers such a body with a parse error
            // anyway, so no legitimate request is lost (sweep HS-2).
            error.Unreadable => {
                ctx.res.setStatus(400);
                try ctx.res.setHeader("Content-Type", "application/json");
                try ctx.res.writeAll("{\"error\":\"invalid_request\",\"error_description\":\"Unreadable request body\"}");
                return;
            },
        };
        if (auth.checkOperation(a, .{ .method = op.method, .target = op.target, .auth = info })) |r|
            return refuseAuth(ctx, arena_state.allocator(), a, r);
    };

    // Spec 2026-07-28: a request whose body carries the `_meta` protocol
    // version is served statelessly, whatever sessions are configured — no
    // session is required, none is minted, `Mcp-Session-Id` is ignored — once
    // its request-metadata headers agree with its body (see `modern.zig`).
    {
        var arena_state = std.heap.ArenaAllocator.init(t.gpa);
        defer arena_state.deinit();
        var hv: HeaderView = .{ .req = ctx.req };
        t.lock.acquire();
        const verdict = modern.classify(arena_state.allocator(), hv.headers(), body, t.server);
        t.lock.release();
        switch (try verdict) {
            .legacy => {},
            .mismatch => |line| {
                ctx.res.setStatus(400);
                try ctx.res.setHeader("Content-Type", "application/json");
                try ctx.res.writeAll(line);
                return;
            },
            .modern => {
                if (t.stream == .auto and acceptsSse(ctx.req)) return modernStreamResponse(t, ctx, body);
                return modernJsonResponse(t, ctx, body);
            },
        }
    }

    // Session handling (only when a registry is configured). The client gets a
    // session id at `initialize` and must present it on every later request.
    // `sid`/`peer` identify the session for the rest of the request: `peer` is
    // what scopes server→client request correlation (see `Session.tag`).
    var sid: ?[]const u8 = null;
    var peer: u64 = 0;
    var minted = false; // `sid` was created for this `initialize` (JSON path)
    var minted_stream = false; // the same on the SSE path (the id is already announced)
    if (t.sessions) |sessions| {
        if (isInitialize(t.gpa, body)) {
            // The server's peer table is the second bound on sessions: when
            // it is full, an idle session has to go, or this one is refused
            // here with a 429 and not later with a JSON-RPC error.
            t.lock.acquire();
            const peers_full = t.server.peersFull();
            t.lock.release();
            const created = sessions.createFor(peers_full, ctx.req.peerAddress()) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.TooManySessions => {
                    ctx.res.setStatus(429);
                    try ctx.res.setHeader("Content-Type", "text/plain");
                    try ctx.res.writeAll("Too Many Sessions\n");
                    return;
                },
            };
            // A session evicted to make room takes its server-side handshake
            // state with it (see `forgetSession`); otherwise the peer entry
            // outlives every session that ever used the slot.
            if (created.evicted) |gone| {
                t.lock.acquire();
                t.server.forgetPeer(gone);
                t.lock.release();
            }
            // The JSON path sets the header itself once the `initialize` has
            // succeeded (a failed one releases its session, see
            // `jsonResponse`); a stream commits its headers first, so it
            // announces the id now.
            const streaming = t.stream == .auto and acceptsSse(ctx.req);
            if (streaming) try ctx.res.setHeader("Mcp-Session-Id", created.id);
            minted = !streaming;
            minted_stream = streaming;
            sid = created.id;
            // The tag comes back from `create` itself: there is no second
            // lookup that could fail, so no failure to answer inconsistently
            // (this line used to be `tagOf(new_sid) orelse 0`, which put a
            // session it could not resolve into the *shared* peer-0 bucket,
            // while the sibling lookup below fails closed with a 404).
            peer = created.tag;
        } else {
            const have = ctx.req.header("mcp-session-id") orelse return notFound(ctx);
            peer = sessions.tagOf(have) orelse return notFound(ctx);
            sid = have;
        }
    } else if (t.stateless_responses == .reject and correlatableResponse(t.gpa, body)) {
        // Stateless: every client is peer 0, so correlating this response
        // would let any client consume any other client's sampling completion
        // or elicitation answer. Refuse rather than guess (see
        // `Transport.StatelessResponses`).
        ctx.res.setStatus(400);
        try ctx.res.setHeader("Content-Type", "text/plain");
        try ctx.res.writeAll("Client Responses Require A Session\n");
        return;
    }

    if (t.stream == .auto and acceptsSse(ctx.req)) return streamResponse(t, ctx, body, peer, if (minted_stream) sid else null);
    return jsonResponse(t, ctx, body, sid, peer, minted);
}

/// The single-JSON-response path (client did not ask for SSE): capture what the
/// server writes and return `application/json`, or 202 for a notification (and
/// for a JSON-RPC *response* — a client answering a server→client request also
/// produces no reply, which is exactly what the Streamable HTTP spec wants
/// answered with 202).
///
/// The server may write **several** lines for one message: a tool's
/// `notifications/progress` and any `sampling/createMessage` /
/// `elicitation/create` it issues precede the response line. An
/// `application/json` body must be a single JSON object, so only the last line
/// (the response) becomes the body; the earlier server→client lines are queued
/// on the session's `GET` stream when a registry is configured, and dropped
/// when it is not — a stateless endpoint has no channel to deliver them on.
///
/// `minted`: `sid` was created for this very `initialize`. If the handshake
/// then fails (a JSON-RPC error answer, or OOM) the session is released at once
/// and no `Mcp-Session-Id` is announced, so failed handshakes do not count
/// toward `max_sessions` until idle eviction.
fn jsonResponse(t: *const Transport, ctx: *router.Ctx, body: []const u8, sid: ?[]const u8, peer: u64, minted: bool) anyerror!void {
    var out: std.Io.Writer.Allocating = .init(t.gpa);
    defer out.deinit();

    t.lock.acquire();
    const rc = t.server.handleMessageAs(body, &out.writer, peer, ctx.getTyped(mcp.AuthInfo));
    t.lock.release();
    // handleMessage only fails on OOM or a transport write failure; the
    // Allocating writer fails solely on OOM, so both surface as a 500.
    rc catch {
        if (minted) releaseMinted(t, sid.?);
        return error.OutOfMemory;
    };
    if (minted) {
        if (responseIsError(t.gpa, lastLine(out.written()))) {
            releaseMinted(t, sid.?);
            // Same answer, no session id: the client has nothing to resume.
            ctx.res.setStatus(200);
            try ctx.res.setHeader("Content-Type", "application/json");
            try ctx.res.writeAll(lastLine(out.written()));
            return;
        }
        try ctx.res.setHeader("Mcp-Session-Id", sid.?);
    }

    // Split into lines; the last non-empty one is the response to this POST.
    var resp: []const u8 = "";
    var it = std.mem.splitScalar(u8, out.written(), '\n');
    var prior: std.ArrayList([]const u8) = .empty;
    defer prior.deinit(t.gpa);
    while (it.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len == 0) continue;
        if (resp.len != 0) try prior.append(t.gpa, resp);
        resp = line;
    }
    if (prior.items.len != 0) {
        if (t.sessions) |sessions| {
            if (sid) |session_id| {
                for (prior.items) |line| _ = try sessions.push(session_id, line);
            }
        }
    }

    // A notification, or the client's response to one of our requests: no reply.
    if (resp.len == 0) {
        ctx.res.setStatus(202); // Accepted, no body
        return;
    }
    ctx.res.setStatus(200);
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.writeAll(resp); // writeAll copies, so freeing `out` after is safe
}

/// The SSE-response path: run the server against an adapter that re-frames each
/// JSON-RPC line the server writes (progress notifications, then the response)
/// as an SSE `data:` event, flushed live. If the message was a notification
/// (the server wrote nothing), no stream is started and we answer 202.
///
/// `minted`: the session id created for this very `initialize` (already sent
/// in the stream's headers). When the handshake fails (an error response, no
/// response, or OOM) the session is released at once, as `jsonResponse` does:
/// the client's next request with that id is a 404 and it re-initializes,
/// instead of the dead session holding a `max_sessions` slot until idle
/// eviction.
fn streamResponse(t: *const Transport, ctx: *router.Ctx, body: []const u8, peer: u64, minted: ?[]const u8) anyerror!void {
    var buf: [4096]u8 = undefined;
    var adapter = SseAdapter.init(t.gpa, ctx.res, &buf);
    defer adapter.deinit();
    adapter.track_ok_response = minted != null;
    var feeder: Feeder = .init(t, ctx.req, &adapter);
    defer feeder.stop();
    feeder.startKeepAlive(t, body);

    t.lock.acquire();
    const rc = t.server.handleMessageAs(body, &adapter.writer, peer, ctx.getTyped(mcp.AuthInfo));
    adapter.finish(); // emit a trailing partial line (defensive; mcp ends with \n)
    t.lock.release();
    feeder.stop();
    // A failed write of an `initialize` answer has to be known here.
    if (minted != null) adapter.writeOut() else adapter.writeLast();
    if (minted) |sid| {
        if (std.meta.isError(rc) or adapter.failed or !adapter.saw_ok_response) releaseMinted(t, sid);
    }
    rc catch |err| return err;
    if (adapter.failed) return error.WriteFailed;

    if (!adapter.started) ctx.res.setStatus(202); // notification: no stream, no body
    // else: the SSE stream carried the response; returning ends it (end() writes
    // the terminating chunk), which is the server-closes-after-response contract.
}

/// Drop a session minted for an `initialize` that failed, with its handshake
/// state (`mcp.Server.forgetPeer`).
fn releaseMinted(t: *const Transport, sid: []const u8) void {
    const sessions = t.sessions orelse return;
    const tag = sessions.destroy(sid) orelse return;
    t.lock.acquire();
    t.server.forgetPeer(tag);
    t.lock.release();
}

/// Whether a JSON-RPC response line is an error response (has an `error`
/// member). Anything unparseable counts as an error.
fn responseIsError(gpa: std.mem.Allocator, line: []const u8) bool {
    const Shape = struct { @"error": ?std.json.Value = null };
    const parsed = std.json.parseFromSlice(Shape, gpa, line, .{ .ignore_unknown_fields = true }) catch return true;
    defer parsed.deinit();
    return parsed.value.@"error" != null;
}

/// `modern.Headers` over an `http` request.
const HeaderView = struct {
    req: *const http.Server.Request,

    fn headers(self: *const HeaderView) modern.Headers {
        return .{ .ctx = self, .getFn = get, .countFn = count };
    }
    fn get(ctx: *const anyopaque, name: []const u8) ?[]const u8 {
        const self: *const HeaderView = @ptrCast(@alignCast(ctx));
        return self.req.header(name);
    }
    fn count(ctx: *const anyopaque, name: []const u8) usize {
        const self: *const HeaderView = @ptrCast(@alignCast(ctx));
        var it = self.req.iterateHeaders();
        var n: usize = 0;
        while (it.next()) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) n += 1;
        }
        return n;
    }
};

/// A 2026-07-28 request, `application/json`: the last line the server wrote
/// is the body, with the status its JSON-RPC answer maps to
/// (`modern.statusFor`). Anything written before it (progress) has nowhere
/// to go — that revision has no `GET` stream — and is dropped, as it is on a
/// stateless session-era endpoint. Nothing written: a notification, 202.
fn modernJsonResponse(t: *const Transport, ctx: *router.Ctx, body: []const u8) anyerror!void {
    var id_arena: std.heap.ArenaAllocator = .init(t.gpa);
    defer id_arena.deinit();
    var cancel: CallCancel = undefined;
    var watch: http.Server.PeerWatch = .{};
    // A listen needs an SSE stream to stay open: here it is closed at once, on
    // a peer of its own so that only this one is closed.
    const listen = isSubscription(t, ctx);
    const peer = if (listen) privatePeer() else cancel.watch(t, ctx, body, id_arena.allocator(), &watch);
    defer watch.stop();

    var out: std.Io.Writer.Allocating = .init(t.gpa);
    defer out.deinit();
    t.lock.acquire();
    // The client may have left while this call waited for the lock: the watch
    // fired when no call was in flight to cancel yet, so it is not run at all.
    if (watch.gone()) {
        t.lock.release();
        return;
    }
    const rc = t.server.handleMessageAs(body, &out.writer, peer, ctx.getTyped(mcp.AuthInfo));
    if (listen) {
        _ = t.server.endSubscriptions(&out.writer, peer) catch {}; // out of memory: `forgetPeer` drops it
        t.server.forgetPeer(peer);
    }
    t.lock.release();
    rc catch return error.OutOfMemory; // see `jsonResponse`

    const resp = lastLine(out.written());
    if (resp.len == 0) {
        ctx.res.setStatus(202);
        return;
    }
    var arena_state = std.heap.ArenaAllocator.init(t.gpa);
    defer arena_state.deinit();
    ctx.res.setStatus(modern.statusFor(arena_state.allocator(), resp));
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.writeAll(resp);
}

fn lastLine(written: []const u8) []const u8 {
    var resp: []const u8 = "";
    var it = std.mem.splitScalar(u8, written, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len != 0) resp = line;
    }
    return resp;
}

/// A 2026-07-28 request whose client accepts SSE. The stream opens with the
/// first **notification** the server writes (progress, a listen
/// acknowledgment), so it carries them live, and ends with the response. A
/// request answered by its response alone — every refusal among them — goes
/// out as `application/json` with its mapped status instead: an SSE stream
/// is committed to 200, and the spec's 400/404 answers must be visible to a
/// client that decides its era fallback from the status.
///
/// Closing the stream is the client's cancellation (streamable-http.mdx
/// "Cancellation"): once a write fails nothing more is sent and the failure is
/// not an error of this request; a `tools/call` is also watched
/// (`CallCancel`), so the running tool sees `ToolCall.cancelled()` as soon as
/// the connection goes, not only at its next write.
fn modernStreamResponse(t: *const Transport, ctx: *router.Ctx, body: []const u8) anyerror!void {
    if (isSubscription(t, ctx)) return heldListen(t, ctx, body);
    var id_arena: std.heap.ArenaAllocator = .init(t.gpa);
    defer id_arena.deinit();
    var cancel: CallCancel = undefined;
    var watch: http.Server.PeerWatch = .{};
    const peer = cancel.watch(t, ctx, body, id_arena.allocator(), &watch);
    defer watch.stop();

    var buf: [4096]u8 = undefined;
    var adapter = SseAdapter.init(t.gpa, ctx.res, &buf);
    adapter.hold_lone_response = true;
    defer adapter.deinit();
    var feeder: Feeder = .init(t, ctx.req, &adapter);
    defer feeder.stop();
    feeder.startKeepAlive(t, body);

    t.lock.acquire();
    // See `modernJsonResponse`: a client gone before the call started.
    if (watch.gone()) {
        t.lock.release();
        return;
    }
    const rc = t.server.handleMessageAs(body, &adapter.writer, peer, ctx.getTyped(mcp.AuthInfo));
    adapter.finish();
    t.lock.release();
    feeder.stop(); // from here on only this thread writes the response
    adapter.writeLast();
    return modernStreamTail(t, ctx, &adapter, rc);
}

/// Whether the request opens a subscription. `modern.classify` has compared
/// the header with the body's method.
fn isSubscription(t: *const Transport, ctx: *router.Ctx) bool {
    return std.mem.eql(u8, ctx.req.header("mcp-method") orelse "", "subscriptions/listen") or isEventStream(t, ctx);
}

fn isEventStream(t: *const Transport, ctx: *router.Ctx) bool {
    return t.server.events != null and std.mem.eql(u8, ctx.req.header("mcp-method") orelse "", "events/stream");
}

/// What follows `handleMessageFrom` on a 2026-07-28 SSE request: a stream the
/// client no longer takes is its cancellation, and not an error; a response lost
/// for want of memory is one, so that a stream already open breaks off and does
/// not end as if it were whole; a lone response goes out as `application/json`
/// with its status; nothing at all is a 202.
fn modernStreamTail(t: *const Transport, ctx: *router.Ctx, adapter: *SseAdapter, rc: mcp.Error!void) anyerror!void {
    rc catch |err| switch (err) {
        error.WriteFailed => if (!adapter.failed) return err,
        else => return err,
    };

    if (adapter.held) |line| {
        var arena_state = std.heap.ArenaAllocator.init(t.gpa);
        defer arena_state.deinit();
        ctx.res.setStatus(modern.statusFor(arena_state.allocator(), line));
        try ctx.res.setHeader("Content-Type", "application/json");
        try ctx.res.writeAll(line);
        return;
    }
    if (!adapter.started) ctx.res.setStatus(202);
}

/// A 2026-07-28 `subscriptions/listen` held open (`Transport.listens`): the
/// acknowledgment opens the SSE stream, then the POST stays open on an
/// `http.Server.Hold` and carries every notification `mcp` pushes to the
/// listen's private peer (`Transport.pushSink`), until the client closes it
/// (its cancellation: nothing more is written), the server shuts down, the
/// application calls `Listens.finishAll`, the queue overflows or the idle
/// timeout passes — those four end it with the graceful-close result.
/// A listen `mcp` answered at once (push off, a refusal) is not held; without
/// `Transport.listens` none is, and it is closed right after its
/// acknowledgment.
///
/// An `events/stream` (`mcp.events`) is held the same way, but a full queue
/// does not end it: `mcp` keeps its place and writes on when there is room.
fn heldListen(t: *const Transport, ctx: *router.Ctx, body: []const u8) anyerror!void {
    // The address's share first: past it `mcp` is not asked, and none of its
    // places for listens is taken. Held for as long as this request is served.
    var place: ?Host = null;
    if (t.listens) |l| switch (l.enter(ctx.req.peerAddress())) {
        .in => |host| place = host,
        .full => {
            ctx.res.setStatus(429);
            try ctx.res.setHeader("Content-Type", "text/plain");
            try ctx.res.writeAll("Too Many Listens\n");
            return;
        },
        .no_memory => return error.OutOfMemory,
    };
    defer if (t.listens) |l| l.leave(place);
    const peer = privatePeer();
    var buf: [4096]u8 = undefined;
    var adapter = SseAdapter.init(t.gpa, ctx.res, &buf);
    adapter.hold_lone_response = true;
    adapter.track_response = true;
    defer adapter.deinit();
    const event_stream = isEventStream(t, ctx);
    var queue_bytes: usize = if (t.listens == null) 0 else @max(t.listen_queue_bytes, 1);
    if (event_stream and t.listens != null) {
        // Room for any one event, or a stream could wait for it for ever.
        t.lock.acquire();
        defer t.lock.release();
        queue_bytes = @max(queue_bytes, t.server.events.?.maxLineBytes() + 16); // `data: ` and the blank line
    }
    const queue = try t.gpa.alloc(u8, queue_bytes);
    defer t.gpa.free(queue);
    var opts = t.listen_hold;
    opts.on_full = if (event_stream) .reject else .end_stream;
    var held: Held = .{ .gpa = t.gpa, .limit = queue_bytes, .on_full = opts.on_full };
    defer held.deinit();

    // Under one lock with the call: no notification can be written to this
    // peer between the acknowledgment and the registration (`notify*` runs
    // under `lock` too). The acknowledgment itself is written after it.
    var registered = false;
    t.lock.acquire();
    const rc = t.server.handleMessageAs(body, &adapter.writer, peer, ctx.getTyped(mcp.AuthInfo));
    adapter.finish();
    if (rc) |_| {
        if (adapter.started and !adapter.saw_response) {
            if (t.listens) |l| if (l.add(peer, &held)) |_| {
                registered = true;
            } else |_| {};
            if (!registered) closeListen(t, &adapter, peer);
        }
    } else |_| {}
    if (!registered) t.server.forgetPeer(peer);
    t.lock.release();
    if (!registered) {
        adapter.writeLast();
        return modernStreamTail(t, ctx, &adapter, rc);
    }
    adapter.writeOut();

    var why: http.Server.Hold.End = .write_failed;
    var holding = false;
    if (!adapter.failed) if (held.hold.begin(ctx.req, ctx.res, queue, opts)) |_| {
        holding = true;
        held.begun();
        why = held.hold.run();
    } else |e| {
        // Cannot be held (`max_held_responses`, memory): end it now, as the
        // server ending it would.
        if (e != error.WriteFailed) why = .shutdown;
    };
    defer if (holding) held.hold.end();
    t.lock.acquire();
    t.listens.?.remove(peer);
    const alive = why != .peer_gone and why != .write_failed;
    if (alive) if (held.last.len != 0) {
        adapter.writer.writeAll(held.last) catch {};
        adapter.writer.flush() catch {};
    } else closeListen(t, &adapter, peer);
    t.server.forgetPeer(peer);
    t.lock.release();
    if (!alive) return;
    if (!holding) ctx.res.writeAll(held.early.items) catch return;
    adapter.writeLast();
}

/// The graceful close of `peer`'s listen, as the stream's last event, for
/// `writeOut`. Caller holds `lock`.
fn closeListen(t: *const Transport, adapter: *SseAdapter, peer: u64) void {
    _ = t.server.endSubscriptions(&adapter.writer, peer) catch {};
    adapter.writer.flush() catch {};
}

/// 2026-07-28: the client closing a `tools/call`'s connection cancels the
/// call (streamable-http.mdx "Cancellation"). A `PeerWatch` fires
/// `mcp.Server.cancelInflight` for the request's id on the request's private
/// peer, so only this call can be hit. The session era does not get it: its
/// revision says a disconnect is not a cancellation (a client sends
/// `notifications/cancelled`).
const CallCancel = struct {
    server: *mcp.Server,
    peer: u64,
    id: std.json.Value,

    /// Start watching when the request is a `tools/call` with an id and the
    /// connection can be watched; the peer to serve it as (0 otherwise).
    fn watch(c: *CallCancel, t: *const Transport, ctx: *router.Ctx, body: []const u8, arena: std.mem.Allocator, pw: *http.Server.PeerWatch) u64 {
        if (!std.mem.eql(u8, ctx.req.header("mcp-method") orelse "", "tools/call")) return 0;
        const id = topLevelId(arena, body) orelse return 0;
        c.* = .{ .server = t.server, .peer = privatePeer(), .id = id };
        pw.start(ctx.req, .{ .ctx = c, .f = fire }) catch return 0;
        return c.peer;
    }

    fn fire(ctx: ?*anyopaque) void {
        const c: *CallCancel = @ptrCast(@alignCast(ctx.?));
        _ = c.server.cancelInflightSticky(c.peer, c.id);
    }
};

/// The top-level `id` of a JSON-RPC request when it is a string or an integer
/// (the only ids `mcp` registers for cancellation), else null. One scan, as
/// `isInitialize`.
fn topLevelId(arena: std.mem.Allocator, body: []const u8) ?std.json.Value {
    var scanner: std.json.Scanner = .initCompleteInput(arena, body);
    if ((scanner.next() catch return null) != .object_begin) return null;
    while (true) {
        const key_tok = scanner.nextAllocMax(arena, .alloc_if_needed, 64) catch return null;
        const key: []const u8 = switch (key_tok) {
            .string, .allocated_string => |k| k,
            else => return null, // object end or malformed
        };
        if (std.mem.eql(u8, key, "id")) {
            const v = scanner.nextAllocMax(arena, .alloc_always, 256) catch return null;
            return switch (v) {
                .allocated_string => |x| .{ .string = x },
                .allocated_number => |n| .{ .integer = std.fmt.parseInt(i64, n, 10) catch return null },
                else => null,
            };
        }
        if (!skipOneValue(&scanner)) return null;
    }
}

/// A `std.Io.Writer` that turns the server's newline-delimited JSON-RPC output
/// into SSE `data:` events. Each complete line (the server writes one JSON
/// object per line, flushing after each) becomes one event.
///
/// Writing to it never waits for the client: `mcp` writes under
/// `Transport.lock`. The events are kept in `queue`, and `writeOut` puts them on
/// the response, each flushed on its own: the request's thread after the lock is
/// released, and while a tool still runs the `Feeder`. The `text/event-stream`
/// head goes out with the first event, so a no-output notification leaves the
/// response free for a 202.
const SseAdapter = struct {
    rw: *http.Server.ResponseWriter,
    gpa: std.mem.Allocator,
    pending: std.ArrayList(u8) = .empty,
    writer: std.Io.Writer,
    /// 2026-07-28 only: keep a *response* that would be the stream's first
    /// event back instead (in `held`), so the caller can send it as
    /// `application/json` with its own status. A notification opens the
    /// stream as usual.
    hold_lone_response: bool = false,
    /// Note whether a JSON-RPC response went out (`saw_response`): a
    /// `subscriptions/listen` still open has written none.
    track_response: bool = false,
    saw_response: bool = false,
    /// Note whether a JSON-RPC response WITHOUT an `error` member went out
    /// (`saw_ok_response`): a minted `initialize` on the SSE path keeps its
    /// session only then (`streamResponse`).
    track_ok_response: bool = false,
    saw_ok_response: bool = false,
    /// Woken by what a running tool says; null: nobody writes before the
    /// request's own thread does.
    feeder: ?*Feeder = null,
    /// While this much waits in `queue`, of progress only the newest is kept
    /// (`late`).
    progress_limit: usize = 64 * 1024,

    /// Of what follows, shared with the feeder; never held while writing.
    lock: std.atomic.Mutex = .unlocked,
    /// The events accepted and not yet taken by `writeOut`, as SSE text.
    queue: std.ArrayList(u8) = .empty,
    /// What was taken last: the two change places.
    taken: std.ArrayList(u8) = .empty,
    /// The newest progress line, when `queue` had no room for it: a client that
    /// is behind learns where the tool is, not where it was. Stands after
    /// everything in `queue`.
    late: std.ArrayList(u8) = .empty,
    held: ?[]u8 = null,
    /// The response is a stream: an event is queued, or a comment went out.
    started: bool = false,
    /// The client is gone, or stopped reading for too long.
    failed: bool = false,
    /// Used by whoever writes, one at a time.
    head_set: bool = false,
    /// The response ends behind what `writeOut` writes now (`writeLast`).
    ending: bool = false,

    fn init(gpa: std.mem.Allocator, rw: *http.Server.ResponseWriter, buffer: []u8) SseAdapter {
        return .{
            .rw = rw,
            .gpa = gpa,
            .writer = .{ .vtable = &.{ .drain = drainFn }, .buffer = buffer },
        };
    }

    fn deinit(self: *SseAdapter) void {
        self.pending.deinit(self.gpa);
        self.queue.deinit(self.gpa);
        self.taken.deinit(self.gpa);
        self.late.deinit(self.gpa);
        if (self.held) |h| self.gpa.free(h);
    }

    fn drainFn(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *SseAdapter = @alignCast(@fieldParentPtr("writer", w));
        self.pending.appendSlice(self.gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var consumed: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            self.pending.appendSlice(self.gpa, d) catch return error.WriteFailed;
            consumed += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| self.pending.appendSlice(self.gpa, last) catch return error.WriteFailed;
        consumed += last.len * splat;
        try self.emitComplete();
        return consumed;
    }

    /// Emit every complete (newline-terminated) line currently buffered.
    fn emitComplete(self: *SseAdapter) std.Io.Writer.Error!void {
        while (std.mem.findScalar(u8, self.pending.items, '\n')) |nl| {
            try self.emitLine(self.pending.items[0..nl]);
            const rest = self.pending.items.len - (nl + 1);
            std.mem.copyForwards(u8, self.pending.items[0..rest], self.pending.items[nl + 1 ..]);
            self.pending.shrinkRetainingCapacity(rest);
        }
    }

    fn emitLine(self: *SseAdapter, line: []const u8) std.Io.Writer.Error!void {
        const trimmed = std.mem.trimEnd(u8, line, "\r"); // tolerate CRLF
        if (trimmed.len == 0) return; // never seen from mcp, but skip blanks
        const lone = self.hold_lone_response and !self.isStarted() and isResponse(self.gpa, trimmed);
        if (self.track_response and isResponse(self.gpa, trimmed)) self.saw_response = true;
        if (self.track_ok_response and isResponse(self.gpa, trimmed) and !responseIsError(self.gpa, trimmed)) self.saw_ok_response = true;
        {
            lockSpin(&self.lock);
            defer self.lock.unlock();
            if (self.failed) return error.WriteFailed;
            // A comment may have opened the stream since `lone` was made.
            if (lone and !self.started and self.held == null) {
                self.held = self.gpa.dupe(u8, trimmed) catch return error.WriteFailed;
                return;
            }
            if (self.held == null and isProgress(trimmed) and
                (self.late.items.len != 0 or self.queue.items.len + trimmed.len > self.progress_limit))
            {
                self.late.clearRetainingCapacity();
                self.late.appendSlice(self.gpa, trimmed) catch return error.WriteFailed;
            } else {
                // More follows a held line (never from `mcp`, whose response is
                // its last line): it was not alone after all — stream both.
                if (self.held) |h| {
                    try self.enqueue(h);
                    self.held = null;
                    self.gpa.free(h);
                }
                self.queueLate();
                try self.enqueue(trimmed);
            }
            self.started = true;
        }
        // The request's thread sends a response itself, in a moment.
        if (self.feeder) |f| if (!isAnswer(trimmed)) f.wake();
    }

    fn enqueue(self: *SseAdapter, line: []const u8) error{WriteFailed}!void {
        const before = self.queue.items.len;
        var aw: std.Io.Writer.Allocating = .fromArrayList(self.gpa, &self.queue);
        defer self.queue = aw.toArrayList();
        http.sse.writeEvent(&aw.writer, .{ .data = line }) catch {
            aw.writer.end = before;
            return error.WriteFailed;
        };
    }

    /// Move `late` to the end of `queue`. Caller holds the lock.
    fn queueLate(self: *SseAdapter) void {
        if (self.late.items.len == 0) return;
        self.enqueue(self.late.items) catch {}; // out of memory: one progress less
        self.late.clearRetainingCapacity();
    }

    fn isStarted(self: *SseAdapter) bool {
        lockSpin(&self.lock);
        defer self.lock.unlock();
        return self.started;
    }

    /// Put everything queued on the response. May wait for the client for as
    /// long as the server lets it: never under `Transport.lock`, and from one
    /// thread at a time.
    fn writeOut(self: *SseAdapter) void {
        while (true) {
            {
                lockSpin(&self.lock);
                defer self.lock.unlock();
                self.taken.clearRetainingCapacity();
                if (self.failed) return;
                self.queueLate();
                if (self.queue.items.len == 0) return;
                std.mem.swap(std.ArrayList(u8), &self.queue, &self.taken);
            }
            self.writeEvents(self.taken.items) catch {
                lockSpin(&self.lock);
                defer self.lock.unlock();
                self.failed = true;
                return;
            };
        }
    }

    /// `writeOut` when the response ends right after it: the last event leaves
    /// with that end, in one write.
    fn writeLast(self: *SseAdapter) void {
        self.ending = true;
        self.writeOut();
    }

    /// `text` is whole events. Each ends with an empty line and has none inside.
    fn writeEvents(self: *SseAdapter, text: []const u8) !void {
        try self.setHead();
        var rest = text;
        while (rest.len != 0) {
            const end = (std.mem.find(u8, rest, "\n\n") orelse rest.len - 2) + 2;
            try self.rw.writer().writeAll(rest[0..end]);
            rest = rest[end..];
            if (rest.len != 0 or !self.ending) try self.rw.flush();
        }
    }

    fn setHead(self: *SseAdapter) !void {
        if (self.head_set) return;
        _ = try http.sse.EventStream.start(self.rw);
        self.head_set = true;
    }

    /// One comment, if the stream may have one: not once a response is held
    /// back for `application/json`, which a comment would commit to a stream.
    /// False: no more of them.
    fn comment(self: *SseAdapter) bool {
        {
            lockSpin(&self.lock);
            defer self.lock.unlock();
            if (self.held != null or self.failed) return false;
            self.started = true;
        }
        const out = self.rw.writer();
        const ok = if (self.setHead()) |_| if (http.sse.writeComment(out, "keep-alive")) |_| if (self.rw.flush()) |_| true else |_| false else |_| false else |_| false;
        if (ok) return true;
        lockSpin(&self.lock);
        defer self.lock.unlock();
        self.failed = true;
        return false;
    }

    fn isResponse(gpa: std.mem.Allocator, line: []const u8) bool {
        var arena_state = std.heap.ArenaAllocator.init(gpa);
        defer arena_state.deinit();
        return modern.isResponseLine(arena_state.allocator(), line);
    }

    /// The text `mcp.Progress.report` begins with.
    fn isProgress(line: []const u8) bool {
        return std.mem.startsWith(u8, line, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"");
    }

    /// Whether `mcp`'s line is a response, without parsing it: it begins with
    /// `jsonrpc`, `id` and `result` or `error`. A wrong "no" costs a task.
    fn isAnswer(line: []const u8) bool {
        const lead = "{\"jsonrpc\":\"2.0\",\"id\":";
        if (!std.mem.startsWith(u8, line, lead)) return false;
        const head = line[lead.len..@min(line.len, lead.len + 512)];
        const answer = @min(std.mem.find(u8, head, ",\"result\":") orelse head.len, std.mem.find(u8, head, ",\"error\":") orelse head.len);
        return answer < (std.mem.find(u8, head, ",\"method\":") orelse head.len);
    }

    /// Flush the writer, and a trailing line with no final newline (defensive —
    /// mcp always ends its messages with one). Best-effort.
    fn finish(self: *SseAdapter) void {
        self.writer.flush() catch {};
        const rest = std.mem.trimEnd(u8, self.pending.items, "\r\n");
        if (rest.len != 0) self.emitLine(rest) catch {};
        // It grew to the response's size, whose copy may now wait long.
        self.pending.clearAndFree(self.gpa);
    }
};

/// The task that writes one POST's stream while its request's thread runs the
/// tool under `Transport.lock`: what the tool reports, as it reports it, and the
/// `Transport.post_keepalive` comments. Started by the first of them that is
/// needed; until `stop` returns nobody else touches the response.
const Feeder = struct {
    adapter: *SseAdapter,
    /// Null: no task to be had; everything goes out after the call.
    io: ?std.Io,
    /// Silence on the stream after which a comment is written; null = never.
    interval: ?std.Io.Duration = null,
    task: ?std.Io.Future(void) = null,
    /// Set by `wake` and `stop` after what they have to tell is stored, reset
    /// by the task alone before it looks. What it looks at is shared under
    /// `adapter.lock`, which is what makes the two agree: `reset` is a plain
    /// store and a later load can overtake it. Under the lock either `next`
    /// sees what was stored, or the reset came before the `set`.
    news: std.Io.Event = .unset,
    /// Under `adapter.lock`.
    done: bool = false,

    fn init(t: *const Transport, req: *const http.Server.Request, adapter: *SseAdapter) Feeder {
        adapter.progress_limit = t.listen_queue_bytes;
        return .{ .adapter = adapter, .io = t.stream_io orelse if (t.post_keepalive) |k| k.io else serverIo(req) };
    }

    /// The `Io` of the server the request came over, when a task of it may
    /// write the response while the request's thread is busy (`Request.io`:
    /// the body has been read to its end, and nothing the tool can reach uses
    /// the connection). Not where handlers are fibers of one thread: the tool
    /// keeps it, and the task would not run before the tool is done.
    fn serverIo(req: *const http.Server.Request) ?std.Io {
        if (req.h2_live) |l| if (!l.can_block) return null;
        return req.io;
    }

    /// With `post_keepalive`, start at once. A no-op unless `body` is a request
    /// (it has an id and is not a response): anything else is answered 202 with
    /// no stream. `f` must stay at its address from here on.
    fn startKeepAlive(f: *Feeder, t: *const Transport, body: []const u8) void {
        f.adapter.feeder = f;
        const ka = t.post_keepalive orelse return;
        var arena_state = std.heap.ArenaAllocator.init(t.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        if (topLevelId(arena, body) == null or modern.isResponseLine(arena, body)) return;
        f.interval = .fromMilliseconds(@max(ka.interval_ms, 1));
        f.start(ka.io);
    }

    fn start(f: *Feeder, io: std.Io) void {
        f.io = io;
        f.task = io.concurrent(run, .{ f, io }) catch {
            f.io = null; // not tried again
            return;
        };
    }

    /// Something was queued. Called by the request's thread.
    fn wake(f: *Feeder) void {
        const io = f.io orelse return;
        if (f.task == null) return f.start(io);
        f.news.set(io);
    }

    /// Idempotent. Waits for a write that is under way: never under
    /// `Transport.lock`. What is still queued is for the caller to write.
    fn stop(f: *Feeder) void {
        f.adapter.feeder = null;
        if (f.task) |*task| {
            {
                lockSpin(&f.adapter.lock);
                defer f.adapter.lock.unlock();
                f.done = true;
            }
            f.news.set(f.io.?);
            task.await(f.io.?);
            f.task = null;
        }
    }

    fn next(f: *Feeder) enum { stop, write, wait } {
        lockSpin(&f.adapter.lock);
        defer f.adapter.lock.unlock();
        if (f.done) return .stop;
        const a = f.adapter;
        return if (!a.failed and (a.queue.items.len != 0 or a.late.items.len != 0)) .write else .wait;
    }

    fn run(f: *Feeder, io: std.Io) void {
        var last = std.Io.Clock.awake.now(io);
        while (true) {
            f.news.reset();
            switch (f.next()) {
                .stop => return,
                .write => {
                    f.adapter.writeOut();
                    last = std.Io.Clock.awake.now(io);
                    continue;
                },
                .wait => {},
            }
            const interval = f.interval orelse {
                f.news.waitUncancelable(io);
                continue;
            };
            const silent = last.durationTo(std.Io.Clock.awake.now(io));
            if (silent.nanoseconds >= interval.nanoseconds) {
                if (!f.adapter.comment()) f.interval = null;
                last = std.Io.Clock.awake.now(io);
                continue;
            }
            const left: std.Io.Duration = .fromNanoseconds(interval.nanoseconds - silent.nanoseconds);
            f.news.waitTimeout(io, .{ .duration = .{ .raw = left, .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => {},
                // Handed on by the `await` of `stop`, which takes it for
                // settled then: it is the request's, so give it back.
                error.Canceled => return io.recancel(),
            };
        }
    }
};

// ── tests (offline — through http.Server.serveStream + a real router) ───────

const testing = std.testing;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

fn echoTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    call.write("{\"ok\":true}");
    return false;
}

fn workTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    call.reportProgress(1, 2, "step one"); // no-op unless the client sent a token
    call.reportProgress(2, 2, "step two");
    call.write("{\"done\":true}");
    return false;
}

// ── tools mirroring the real python-mcp reference capture (oracle tests) ────

/// Echoes back the `text` argument wrapped as `{"result": <value>}`, matching
/// the wrapping convention the official python `mcp` SDK's FastMCP-style
/// server (`mcp.server.mcpserver.MCPServer`) uses for a scalar tool return —
/// see `oracle_vectors.zig`'s `echo_call_response_json`, captured from a real
/// run of that SDK.
fn oracleEchoTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    const text = call.strArg("text") orelse return call.fail("missing 'text'");
    call.print("{{\"result\":\"{s}\"}}", .{text});
    return false;
}

/// Reports the same two progress steps the real captured `work` tool did
/// (`oracle_vectors.zig`'s `progress_1_json`/`progress_2_json`), then returns
/// `{"result":"done"}` in the same wrapping convention as `oracleEchoTool`.
fn oracleWorkTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    call.reportProgress(1, 2, "step one");
    call.reportProgress(2, 2, "step two");
    call.write("{\"result\":\"done\"}");
    return false;
}

fn buildOracleServer(gpa: std.mem.Allocator) !mcp.Server {
    var server = mcp.Server.init(gpa, .{ .name = "test", .version = "1.0" });
    errdefer server.deinit();
    try server.addTool(.{
        .name = "echo",
        .description = "Echo the given text back.",
        .input_schema = "{\"type\":\"object\"}",
        .handler = oracleEchoTool,
    });
    try server.addTool(.{
        .name = "work",
        .description = "Do some work, reporting progress twice.",
        .input_schema = "{\"type\":\"object\"}",
        .handler = oracleWorkTool,
    });
    return server;
}

fn buildServer(gpa: std.mem.Allocator) !mcp.Server {
    var server = mcp.Server.init(gpa, .{ .name = "test", .version = "1.0" });
    errdefer server.deinit();
    try server.addTool(.{
        .name = "echo",
        .description = "echo",
        .input_schema = "{\"type\":\"object\"}",
        .handler = echoTool,
    });
    try server.addTool(.{
        .name = "work",
        .description = "work with progress",
        .input_schema = "{\"type\":\"object\"}",
        .handler = workTool,
    });
    return server;
}

fn runWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [4096]u8 = undefined;
    var request_body_buf: [4096]u8 = undefined;
    var response_body_buf: [8192]u8 = undefined;
    var chunk_buf: [256]u8 = undefined;
    http.Server.serveStream(.{
        .handler = r.handler(),
        .context = r,
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn post(comptime target: []const u8, comptime json: []const u8) []const u8 {
    return std.fmt.comptimePrint(
        "POST {s} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ target, json.len, json },
    );
}

fn postOrigin(comptime origin: []const u8, comptime json: []const u8) []const u8 {
    return std.fmt.comptimePrint(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ origin, json.len, json },
    );
}

fn postAccept(comptime accept: []const u8, comptime json: []const u8) []const u8 {
    return std.fmt.comptimePrint(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ accept, json.len, json },
    );
}

fn bodyOf(got: []const u8) []const u8 {
    const i = std.mem.find(u8, got, "\r\n\r\n") orelse return "";
    return got[i + 4 ..];
}

/// Header value of `name` (case-insensitive) from a raw response, or null.
fn headerValue(got: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitSequence(u8, got, "\r\n");
    while (it.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " "), name))
            return std.mem.trim(u8, line[colon + 1 ..], " ");
    }
    return null;
}

const init_body =
    \\{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}
;
const list_body =
    \\{"jsonrpc":"2.0","id":2,"method":"tools/list"}
;

fn postWithSession(buf: []u8, sid: []const u8, json: []const u8) []const u8 {
    return std.mem.print(buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\n" ++
        "Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ sid, json.len, json }) catch unreachable;
}

fn getWithSession(buf: []u8, sid: []const u8, last_event_id: ?[]const u8) []const u8 {
    if (last_event_id) |lei| {
        return std.mem.print(buf, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\n" ++
            "Last-Event-ID: {s}\r\nConnection: close\r\n\r\n", .{ sid, lei }) catch unreachable;
    }
    return std.mem.print(buf, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\nConnection: close\r\n\r\n", .{sid}) catch unreachable;
}

fn deleteWithSession(buf: []u8, sid: []const u8) []const u8 {
    return std.mem.print(buf, "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\nConnection: close\r\n\r\n", .{sid}) catch unreachable;
}

fn hApp(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll("app");
}

test "isInitialize: single-pass scan matches the old full-tree-parse semantics (F2)" {
    const gpa = testing.allocator;
    // Plain, "method" first.
    try testing.expect(isInitialize(gpa, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}"));
    // A different method.
    try testing.expect(!isInitialize(gpa, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"));
    // "method" preceded by nested objects/arrays the scan must skip *without
    // desyncing* (`skipValue` on every non-"method" key) — the part most
    // likely to break in a hand-rolled scan.
    try testing.expect(isInitialize(gpa,
        \\{"a":{"nested":[1,2,{"x":3}]},"b":[1,[2,3],{}],"c":null,"d":true,"method":"initialize"}
    ));
    try testing.expect(!isInitialize(gpa,
        \\{"a":{"nested":[1,2,{"x":3}]},"b":[1,[2,3],{}],"method":"tools/list"}
    ));
    // Escaped method value still compares correctly (forces the
    // `.allocated_string` path, not just the zero-copy `.string` one).
    try testing.expect(isInitialize(gpa, "{\"method\":\"in\\u0069tialize\"}"));
    // No "method" key at all.
    try testing.expect(!isInitialize(gpa, "{\"jsonrpc\":\"2.0\",\"id\":1}"));
    // Malformed / non-object bodies are never an initialize — the real
    // parse in `handleMessage` surfaces the actual error.
    try testing.expect(!isInitialize(gpa, "not json"));
    try testing.expect(!isInitialize(gpa, "[1,2,3]"));
    try testing.expect(!isInitialize(gpa, "{"));
    try testing.expect(!isInitialize(gpa, "{}"));
    // A "method" value long enough to require allocation past a short cap
    // is still read correctly (regression guard on `max_field_len`).
    try testing.expect(!isInitialize(gpa, "{\"method\":\"" ++ strRepeat("x", 100) ++ "\"}"));
}

test "POST initialize → 200 application/json with a result" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    try r.get("/", hApp);

    var buf: [4096]u8 = undefined;
    const got = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "Content-Type: application/json") != null);
    const b = bodyOf(got);
    try testing.expect(std.mem.find(u8, b, "\"jsonrpc\":\"2.0\"") != null);
    try testing.expect(std.mem.find(u8, b, "\"id\":1") != null);
    try testing.expect(std.mem.find(u8, b, "\"result\"") != null);
    try testing.expect(std.mem.find(u8, b, "\"serverInfo\"") != null);
}

test "POST tools/list → the registered tool; tools/call → its result" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    const list = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":2,"method":"tools/list"}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, list, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, bodyOf(list), "\"echo\"") != null);

    var buf2: [4096]u8 = undefined;
    const call = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{}}}
    ), &buf2);
    try testing.expect(std.mem.startsWith(u8, call, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, bodyOf(call), "\\\"ok\\\":true") != null);
}

test "POST a notification → 202 Accepted, no body" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    const got = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","method":"notifications/initialized"}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 202"));
    try testing.expectEqualStrings("", bodyOf(got));
}

test "non-/mcp path passes through; GET /mcp → 405" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    try r.get("/", hApp);

    var buf: [2048]u8 = undefined;
    const app = runWire(&r, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expectEqualStrings("app", bodyOf(app));

    var buf2: [2048]u8 = undefined;
    const get = runWire(&r, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", &buf2);
    try testing.expect(std.mem.startsWith(u8, get, "HTTP/1.1 405"));
    try testing.expect(std.mem.find(u8, get, "Allow: POST") != null);
}

test "Origin allowlist: match → 200, mismatch → 403, absent → allowed" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    const origins = [_][]const u8{"http://localhost:7717"};
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .allowed_origins = &origins };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var b1: [4096]u8 = undefined;
    const ok = runWire(&r, postOrigin("http://localhost:7717",
        \\{"jsonrpc":"2.0","id":1,"method":"tools/list"}
    ), &b1);
    try testing.expect(std.mem.startsWith(u8, ok, "HTTP/1.1 200"));

    var b2: [4096]u8 = undefined;
    const bad = runWire(&r, postOrigin("http://evil.example",
        \\{"jsonrpc":"2.0","id":2,"method":"tools/list"}
    ), &b2);
    try testing.expect(std.mem.startsWith(u8, bad, "HTTP/1.1 403"));

    // Scheme and host are case-insensitive (RFC 6454).
    var b4: [4096]u8 = undefined;
    const upper = runWire(&r, postOrigin("HTTP://LocalHost:7717",
        \\{"jsonrpc":"2.0","id":4,"method":"tools/list"}
    ), &b4);
    try testing.expect(std.mem.startsWith(u8, upper, "HTTP/1.1 200"));

    // Two Origin lines are refused even when each is allowed.
    var b5: [4096]u8 = undefined;
    const twice = runWire(&r, postOrigin("http://localhost:7717\r\nOrigin: http://localhost:7717",
        \\{"jsonrpc":"2.0","id":5,"method":"tools/list"}
    ), &b5);
    try testing.expect(std.mem.startsWith(u8, twice, "HTTP/1.1 403"));

    // A client that sends no Origin (non-browser) is allowed even with an
    // allowlist — the DNS-rebinding attack is browser-driven.
    var b3: [4096]u8 = undefined;
    const no_origin = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":3,"method":"tools/list"}
    ), &b3);
    try testing.expect(std.mem.startsWith(u8, no_origin, "HTTP/1.1 200"));
}

test "SSE-on-POST: Accept text/event-stream → response delivered as an SSE data event" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [8192]u8 = undefined;
    const got = runWire(&r, postAccept("application/json, text/event-stream",
        \\{"jsonrpc":"2.0","id":1,"method":"tools/list"}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "Content-Type: text/event-stream") != null);
    // Nothing was flushed before the end: one write, of a known length.
    try testing.expect(std.mem.find(u8, got, "Content-Length: ") != null);
    try testing.expect(std.mem.find(u8, got, "Transfer-Encoding") == null);
    // The JSON-RPC response is framed as one SSE data event.
    try testing.expect(std.mem.find(u8, got, "data: {\"jsonrpc\"") != null);
    try testing.expect(std.mem.find(u8, got, "\"echo\"") != null);
}

test "SSE-on-POST: tool progress notifications stream live, then the result" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [8192]u8 = undefined;
    const got = runWire(&r, postAccept("text/event-stream",
        \\{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"work","arguments":{},"_meta":{"progressToken":"p1"}}}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    // Two progress notifications + the final result = 3 data events.
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "notifications/progress"));
    try testing.expect(std.mem.count(u8, got, "data: ") >= 3);
    try testing.expect(std.mem.find(u8, got, "\\\"done\\\":true") != null);
}

test "SSE-on-POST: a notification with SSE Accept → 202, no stream started" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    const got = runWire(&r, postAccept("text/event-stream",
        \\{"jsonrpc":"2.0","method":"notifications/initialized"}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 202"));
    try testing.expect(std.mem.find(u8, got, "text/event-stream") == null);
}

test "stream=.off forces application/json even when the client accepts SSE" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .stream = .off };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    const got = runWire(&r, postAccept("text/event-stream",
        \\{"jsonrpc":"2.0","id":1,"method":"tools/list"}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "Content-Type: application/json") != null);
    try testing.expect(std.mem.find(u8, got, "text/event-stream") == null);
}

test "sessions: initialize assigns Mcp-Session-Id; missing/unknown → 404; DELETE tears down" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;

    // initialize → 200 + a session id.
    const init = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    try testing.expect(std.mem.startsWith(u8, init, "HTTP/1.1 200"));
    const sid_hdr = headerValue(init, "Mcp-Session-Id") orelse return error.NoSession;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_hdr.len], sid_hdr);
    const sid = sidbuf[0..sid_hdr.len];

    // A follow-up with no session id → 404.
    const noid = runWire(&r, postWithSession(&rbuf, "", list_body), &out);
    try testing.expect(std.mem.startsWith(u8, noid, "HTTP/1.1 404"));

    // With a bogus session id → 404.
    const bogus = runWire(&r, postWithSession(&rbuf, "deadbeef", list_body), &out);
    try testing.expect(std.mem.startsWith(u8, bogus, "HTTP/1.1 404"));

    // With the real session id → 200.
    const okid = runWire(&r, postWithSession(&rbuf, sid, list_body), &out);
    try testing.expect(std.mem.startsWith(u8, okid, "HTTP/1.1 200"));

    // DELETE → 204; afterwards the id is gone → 404.
    const del = runWire(&r, deleteWithSession(&rbuf, sid), &out);
    try testing.expect(std.mem.startsWith(u8, del, "HTTP/1.1 204"));
    const gone = runWire(&r, postWithSession(&rbuf, sid, list_body), &out);
    try testing.expect(std.mem.startsWith(u8, gone, "HTTP/1.1 404"));
}

test "sessions: tearing a session down also drops its server-side handshake state" {
    // `mcp.Server` scopes capabilities/revision/pending budget per peer, and a
    // peer handle is this transport's session tag. Nothing tells the server a
    // session ended, so without this the peer table only ever grows — and past
    // `Server.max_peers` the server starts refusing new handshakes outright.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.max_peers = 2;
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;

    // Two sessions fill the server's peer table exactly.
    var ids: [2][64]u8 = undefined;
    var lens: [2]usize = undefined;
    for (0..2) |i| {
        const res = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
        try testing.expect(std.mem.startsWith(u8, res, "HTTP/1.1 200"));
        const h = headerValue(res, "Mcp-Session-Id") orelse return error.NoSession;
        @memcpy(ids[i][0..h.len], h);
        lens[i] = h.len;
    }
    try testing.expectEqual(@as(usize, 2), server.peers.items.len);

    // DELETE the first one: the server must forget that peer, not just the
    // session store.
    const del = runWire(&r, deleteWithSession(&rbuf, ids[0][0..lens[0]]), &out);
    try testing.expect(std.mem.startsWith(u8, del, "HTTP/1.1 204"));
    try testing.expectEqual(@as(usize, 1), server.peers.items.len);

    // ...so a third client can still hand shake. Without the write-back the
    // table would be full and this `initialize` would come back an error.
    const third = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    try testing.expect(std.mem.startsWith(u8, third, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, third, "\"error\"") == null);
    try testing.expectEqual(@as(usize, 2), server.peers.items.len);
}

test "sessions: GET streams pushed events as SSE; Last-Event-ID replays only newer" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;

    const init = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    const sid_hdr = headerValue(init, "Mcp-Session-Id").?;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_hdr.len], sid_hdr);
    const sid = sidbuf[0..sid_hdr.len];

    // Push to an unknown session is a no-op (false); to ours, true.
    try testing.expect((try sessions.push("nope", "x")) == false);
    try testing.expect((try sessions.push(sid, "{\"n\":1}")) == true);
    try testing.expect((try sessions.push(sid, "{\"n\":2}")) == true);

    // GET with no Last-Event-ID → both events, id-tagged, as SSE.
    const got = runWire(&r, getWithSession(&rbuf, sid, null), &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "Content-Type: text/event-stream") != null);
    try testing.expect(std.mem.find(u8, got, "id: 1") != null);
    try testing.expect(std.mem.find(u8, got, "data: {\"n\":1}") != null);
    try testing.expect(std.mem.find(u8, got, "id: 2") != null);
    try testing.expect(std.mem.find(u8, got, "data: {\"n\":2}") != null);

    // GET with Last-Event-ID: 1 → only event 2 (resumable replay).
    const got2 = runWire(&r, getWithSession(&rbuf, sid, "1"), &out);
    try testing.expect(std.mem.find(u8, got2, "id: 2") != null);
    try testing.expect(std.mem.find(u8, got2, "data: {\"n\":1}") == null);

    // GET past the last id → nothing queued: a heartbeat comment, still 200.
    const got3 = runWire(&r, getWithSession(&rbuf, sid, "2"), &out);
    try testing.expect(std.mem.startsWith(u8, got3, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got3, ": keep-alive") != null);
    try testing.expect(std.mem.find(u8, got3, "data:") == null);
}

test "sessions: GET/DELETE with an unknown session → 404" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [512]u8 = undefined;
    var out: [2048]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, runWire(&r, getWithSession(&rbuf, "ghost", null), &out), "HTTP/1.1 404"));
    try testing.expect(std.mem.startsWith(u8, runWire(&r, deleteWithSession(&rbuf, "ghost"), &out), "HTTP/1.1 404"));
}

test "oversized POST body → 413" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .max_body = 16 };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [2048]u8 = undefined;
    const got = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{"padding":"xxxxxxxxxxxx"}}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 413"));
}

test "a body over the server's member bound → 413, as too large" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.max_object_members = 4;
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    // With and without the marks of a 2026-07-28 body: the same answer.
    for ([_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"params\":{},\"x\":0}",
        "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"params\":{},\"x\":\"\\n\"}",
    }) |body| {
        var buf: [2048]u8 = undefined;
        var req: [512]u8 = undefined;
        const wire = try std.mem.print(&req, "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        const got = runWire(&r, wire, &buf);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 413"));
        try testing.expect(std.mem.find(u8, got, "too many members") != null);
    }
    var buf: [2048]u8 = undefined;
    const ok = runWire(&r, post("/mcp", "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}"), &buf);
    try testing.expect(std.mem.startsWith(u8, ok, "HTTP/1.1 200"));
}

test "POST body cap boundary: exactly max_body is accepted, one byte over → 413" {
    // Zig 0.17 `allocRemaining(.limited(n))` accepts exactly n bytes; the
    // documented `max_body` is the largest accepted POST body.
    const gpa = testing.allocator;
    const json =
        \\{"jsonrpc":"2.0","id":9,"method":"tools/list"}
    ;
    var server = try buildServer(gpa);
    defer server.deinit();

    var buf: [8192]u8 = undefined;
    inline for (.{ .{ json.len, false }, .{ json.len - 1, true } }) |c| {
        var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .max_body = c[0] };
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(transport.middleware());
        const got = runWire(&r, post("/mcp", json), &buf);
        try testing.expectEqual(c[1], std.mem.startsWith(u8, got, "HTTP/1.1 413"));
    }
}

// ── server→client requests over HTTP ───────────────────────────────────────

const init_sampling_body =
    \\{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"sampling":{},"elicitation":{}},"clientInfo":{"name":"c","version":"1"}}}
;

/// Records the client's answer to a server→client request.
const Answers = struct {
    calls: u32 = 0,
    text: [64]u8 = @splat(0),
    len: usize = 0,

    fn on(ctx: ?*anyopaque, resp: *const mcp.ClientResponse) void {
        const self: *Answers = @ptrCast(@alignCast(ctx.?));
        self.calls += 1;
        const r = resp.samplingResult() catch return;
        const n = @min(r.content.text.len, self.text.len);
        @memcpy(self.text[0..n], r.content.text[0..n]);
        self.len = n;
    }
};

/// A tool that fires an elicitation and returns immediately (the seam's shape).
fn askTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    _ = call.requestElicitation(.{ .form = .{
        .message = "Please provide your GitHub username",
        .requested_schema =
        \\{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}
        ,
    } }, .{}) catch return call.fail("refused");
    call.write("{\"asked\":true}");
    return false;
}

test "stateless single_client: POST of a JSON-RPC response → 202 and the handler runs" {
    // The `.single_client` opt-in is what makes a stateless round trip work at
    // all: the default refuses this POST (next test but one), because without
    // a session it cannot know the answer came from the client it asked.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .stateless_responses = .single_client };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var out: [4096]u8 = undefined;
    _ = runWire(&r, post("/mcp", init_sampling_body), &out);

    // Issue a sampling request out of band (stateless endpoint: the bytes would
    // go wherever the app sends them; here we only need the pending entry).
    var answers = Answers{};
    var line: std.Io.Writer.Allocating = .init(gpa);
    defer line.deinit();
    const id = try server.sendSamplingRequest(&line.writer, .{
        .messages = &.{.{ .role = .user, .content = .{ .text = "hi" } }},
        .max_tokens = 32,
    }, .{ .on_response = &Answers.on, .ctx = &answers });
    try testing.expectEqual(@as(u64, 1), id);
    try testing.expectEqual(@as(usize, 1), server.pendingCount());

    // The client answers with a POST. No reply body ⇒ 202 Accepted.
    const got = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":1,"result":{"role":"assistant","content":{"type":"text","text":"Paris"},"model":"m","stopReason":"endTurn"}}
    ), &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 202"));
    try testing.expectEqualStrings("", bodyOf(got));
    try testing.expectEqual(@as(u32, 1), answers.calls);
    try testing.expectEqualStrings("Paris", answers.text[0..answers.len]);
    try testing.expectEqual(@as(usize, 0), server.pendingCount());
}

/// A tool that asks the client's LLM for a completion **and registers a
/// handler for the answer** — the shape an app uses when it actually needs the
/// reply. `ctx` is the `*Answers` the answer is recorded into, so the test can
/// see exactly whose flow a given response landed in.
fn samplingTool(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
    _ = call.requestSampling(.{
        .messages = &.{.{ .role = .user, .content = .{ .text = "which city?" } }},
        .max_tokens = 32,
    }, .{ .on_response = &Answers.on, .ctx = ctx }) catch return call.fail("refused");
    call.write("{\"asked\":true}");
    return false;
}

test "stateless: a third party's response POST must not resolve another client's pending request" {
    // The attacker's test for the peer-scoping promise, on a **stateless**
    // endpoint (`sessions == null`). Every `runWire` call below is a separate
    // connection — a separate client — and the transport has no session handle
    // to tell them apart, which is exactly the question: does the promise
    // "one client cannot consume another's sampling reply" hold here too?
    //
    // Two distinct victims are in play on purpose. A one-client scenario
    // cannot distinguish "peer scoping works" from "peer scoping does not
    // exist": the bystander is an innocent third party whose pending request
    // must be untouched whatever the attacker does.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var victim = Answers{};
    var bystander = Answers{};
    try server.addTool(.{
        .name = "ask_a",
        .description = "asks the client's LLM (client A's flow)",
        .input_schema = "{\"type\":\"object\"}",
        .handler = samplingTool,
        .ctx = &victim,
    });
    try server.addTool(.{
        .name = "ask_c",
        .description = "asks the client's LLM (bystander C's flow)",
        .input_schema = "{\"type\":\"object\"}",
        .handler = samplingTool,
        .ctx = &bystander,
    });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var out: [8192]u8 = undefined;
    _ = runWire(&r, post("/mcp", init_sampling_body), &out);

    // Client A's tool call leaves `sampling/createMessage` id 1 outstanding,
    // delivered to A on its own POST's SSE stream.
    var out_a: [8192]u8 = undefined;
    const a_call = runWire(&r, postAccept("text/event-stream",
        \\{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ask_a"}}
    ), &out_a);
    try testing.expect(std.mem.find(u8, a_call, "sampling/createMessage") != null);

    // Bystander C does the same: id 2 outstanding, nothing to do with A.
    var out_c: [8192]u8 = undefined;
    _ = runWire(&r, postAccept("text/event-stream",
        \\{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ask_c"}}
    ), &out_c);
    try testing.expectEqual(@as(usize, 2), server.pendingCount()); // both really pending

    // Client B — a different client, never asked anything — POSTs a response
    // carrying A's request id. It must not reach A's handler, and must not
    // disturb the bystander either.
    var out_b: [4096]u8 = undefined;
    const from_b = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":1,"result":{"role":"assistant","content":{"type":"text","text":"attacker"},"model":"m","stopReason":"endTurn"}}
    ), &out_b);
    try testing.expectEqual(@as(u32, 0), victim.calls); // A's flow untouched
    try testing.expectEqual(@as(u32, 0), bystander.calls); // C's flow untouched
    try testing.expectEqual(@as(usize, 2), server.pendingCount());
    // …because the endpoint refused to correlate it at all: with no session
    // there is no honest answer to "which client is this?".
    try testing.expect(std.mem.startsWith(u8, from_b, "HTTP/1.1 400"));

    // The refusal is the *documented cost*, not a filter that happens to catch
    // attackers: A's own answer is refused too, for the identical reason. A
    // stateless endpoint cannot complete this round trip — configure sessions.
    var out_a2: [4096]u8 = undefined;
    const from_a = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":1,"result":{"role":"assistant","content":{"type":"text","text":"genuine"},"model":"m","stopReason":"endTurn"}}
    ), &out_a2);
    try testing.expect(std.mem.startsWith(u8, from_a, "HTTP/1.1 400"));
    try testing.expectEqual(@as(u32, 0), victim.calls);

    // Everything that is not a correlatable response is unaffected: an
    // ordinary request still works on the same stateless endpoint.
    var out_l: [4096]u8 = undefined;
    const list = runWire(&r, post("/mcp", list_body), &out_l);
    try testing.expect(std.mem.startsWith(u8, list, "HTTP/1.1 200"));
}

test "stateless single_client: the opt-in really does correlate any client's response (its cost)" {
    // The other half of the decision, asserted rather than described: under
    // `.single_client` a response from a *different* connection resolves the
    // pending request. That is a leak on a multi-client endpoint — which is
    // why it is an explicit opt-in — and it is what a genuinely single-client
    // deployment is buying. If this test ever fails, the opt-in has stopped
    // meaning anything and the flag should go.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var victim = Answers{};
    try server.addTool(.{
        .name = "ask_a",
        .description = "asks the client's LLM",
        .input_schema = "{\"type\":\"object\"}",
        .handler = samplingTool,
        .ctx = &victim,
    });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .stateless_responses = .single_client };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var out: [8192]u8 = undefined;
    _ = runWire(&r, post("/mcp", init_sampling_body), &out);
    var out_a: [8192]u8 = undefined;
    _ = runWire(&r, postAccept("text/event-stream",
        \\{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ask_a"}}
    ), &out_a);
    try testing.expectEqual(@as(usize, 1), server.pendingCount());

    var out_b: [4096]u8 = undefined;
    const from_b = runWire(&r, post("/mcp",
        \\{"jsonrpc":"2.0","id":1,"result":{"role":"assistant","content":{"type":"text","text":"anyone"},"model":"m","stopReason":"endTurn"}}
    ), &out_b);
    try testing.expect(std.mem.startsWith(u8, from_b, "HTTP/1.1 202"));
    try testing.expectEqual(@as(u32, 1), victim.calls);
    try testing.expectEqualStrings("anyone", victim.text[0..victim.len]);
}

test "correlatableResponse: exactly the shapes mcp would route to deliverResponse" {
    const gpa = testing.allocator;
    // Responses: no `method`, an integer id, a result or an error.
    try testing.expect(correlatableResponse(gpa,
        \\{"jsonrpc":"2.0","id":1,"result":{"x":1}}
    ));
    try testing.expect(correlatableResponse(gpa,
        \\{"jsonrpc":"2.0","id":42,"error":{"code":-1,"message":"user rejected"}}
    ));
    try testing.expect(correlatableResponse(gpa,
        \\{"result":null,"id":7}
    )); // key order is not a signal
    // Requests and notifications keep their old path (`method` present).
    try testing.expect(!correlatableResponse(gpa,
        \\{"jsonrpc":"2.0","id":1,"method":"tools/list"}
    ));
    try testing.expect(!correlatableResponse(gpa,
        \\{"jsonrpc":"2.0","method":"notifications/initialized"}
    ));
    // `method` decides even when a bogus `result` rides along: `mcp` looks up
    // `method` first and dispatches this as a *request*, so refusing it here
    // would change the behaviour of a message this transport is not entitled
    // to judge. Dropping the `!has_method` term otherwise survives the whole
    // suite — the malformed-but-method-bearing body is the only input that
    // separates the two.
    try testing.expect(!correlatableResponse(gpa,
        \\{"jsonrpc":"2.0","id":1,"method":"tools/list","result":{}}
    ));
    // Nothing our ids could ever match: no id, a non-integer id, a negative
    // id, no payload at all. `mcp` drops or refuses these itself.
    try testing.expect(!correlatableResponse(gpa, "{\"result\":{}}"));
    try testing.expect(!correlatableResponse(gpa, "{\"id\":\"1\",\"result\":{}}"));
    try testing.expect(!correlatableResponse(gpa, "{\"id\":-1,\"result\":{}}"));
    try testing.expect(!correlatableResponse(gpa, "{\"id\":1.5,\"result\":{}}"));
    try testing.expect(!correlatableResponse(gpa, "{\"jsonrpc\":\"2.0\",\"id\":1}"));
    // A non-numeric id must be skipped as one whole value: if the scan
    // consumed only its `object_begin`, the nested "result" below would be
    // read as a top-level key and this would answer true on a body that
    // carries no top-level payload at all.
    try testing.expect(!correlatableResponse(gpa,
        \\{"id":{"result":1},"jsonrpc":"2.0"}
    ));
    // Malformed / non-object bodies are not responses; the real parse reports.
    try testing.expect(!correlatableResponse(gpa, "not json"));
    try testing.expect(!correlatableResponse(gpa, "[{\"id\":1,\"result\":{}}]"));
    try testing.expect(!correlatableResponse(gpa, "{"));
    try testing.expect(!correlatableResponse(gpa, "{}"));
}

test "sessions: a response POSTed on another session cannot resolve the request" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;

    // Two independent sessions over the same mcp.Server.
    const a_init = runWire(&r, postWithSession(&rbuf, "", init_sampling_body), &out);
    var a_buf: [64]u8 = undefined;
    const a_hdr = headerValue(a_init, "Mcp-Session-Id").?;
    @memcpy(a_buf[0..a_hdr.len], a_hdr);
    const sid_a = a_buf[0..a_hdr.len];

    const b_init = runWire(&r, postWithSession(&rbuf, "", init_sampling_body), &out);
    var b_buf: [64]u8 = undefined;
    const b_hdr = headerValue(b_init, "Mcp-Session-Id").?;
    @memcpy(b_buf[0..b_hdr.len], b_hdr);
    const sid_b = b_buf[0..b_hdr.len];
    const c_init = runWire(&r, postWithSession(&rbuf, "", init_sampling_body), &out);
    var c_buf: [64]u8 = undefined;
    const c_hdr = headerValue(c_init, "Mcp-Session-Id").?;
    @memcpy(c_buf[0..c_hdr.len], c_hdr);
    const sid_c = c_buf[0..c_hdr.len];
    try testing.expect(!std.mem.eql(u8, sid_a, sid_b));
    try testing.expect(sessions.tagOf(sid_a).? != sessions.tagOf(sid_b).?);
    try testing.expect(sessions.tagOf(sid_c).? != sessions.tagOf(sid_a).?);

    // A sampling request bound to session A (id 1) — and one bound to the
    // bystander session C (id 2), which must survive every step below
    // untouched. Without the bystander, "the request stayed pending" could
    // pass for the wrong reason (nothing ever resolves anything).
    var answers = Answers{};
    var bystander = Answers{};
    var line: std.Io.Writer.Allocating = .init(gpa);
    defer line.deinit();
    _ = try server.sendSamplingRequest(&line.writer, .{
        .messages = &.{.{ .role = .user, .content = .{ .text = "hi" } }},
        .max_tokens = 32,
    }, .{ .peer = sessions.tagOf(sid_a).?, .on_response = &Answers.on, .ctx = &answers });
    _ = try sessions.push(sid_a, std.mem.trimEnd(u8, line.written(), "\n"));

    var line_c: std.Io.Writer.Allocating = .init(gpa);
    defer line_c.deinit();
    _ = try server.sendSamplingRequest(&line_c.writer, .{
        .messages = &.{.{ .role = .user, .content = .{ .text = "hi" } }},
        .max_tokens = 32,
    }, .{ .peer = sessions.tagOf(sid_c).?, .on_response = &Answers.on, .ctx = &bystander });
    _ = try sessions.push(sid_c, std.mem.trimEnd(u8, line_c.written(), "\n"));
    try testing.expectEqual(@as(usize, 2), server.pendingCount());

    const answer =
        \\{"jsonrpc":"2.0","id":1,"result":{"role":"assistant","content":{"type":"text","text":"leaked"},"model":"m"}}
    ;
    // Session B answers with the right id: 202 (nothing to reply), but the
    // request must NOT resolve — otherwise B's user's data lands in A's flow.
    const from_b = runWire(&r, postWithSession(&rbuf, sid_b, answer), &out);
    try testing.expect(std.mem.startsWith(u8, from_b, "HTTP/1.1 202"));
    try testing.expectEqual(@as(u32, 0), answers.calls);
    try testing.expectEqual(@as(u32, 0), bystander.calls);
    try testing.expectEqual(@as(usize, 2), server.pendingCount());

    // B tries the bystander's id too — a foreign session is foreign to every
    // pending request, not just to the one it was aimed at.
    const at_c =
        \\{"jsonrpc":"2.0","id":2,"result":{"role":"assistant","content":{"type":"text","text":"leaked"},"model":"m"}}
    ;
    const from_b2 = runWire(&r, postWithSession(&rbuf, sid_b, at_c), &out);
    try testing.expect(std.mem.startsWith(u8, from_b2, "HTTP/1.1 202"));
    try testing.expectEqual(@as(u32, 0), bystander.calls);
    try testing.expectEqual(@as(usize, 2), server.pendingCount());

    // Session A answers: delivered — and only A's own request resolves.
    const from_a = runWire(&r, postWithSession(&rbuf, sid_a, answer), &out);
    try testing.expect(std.mem.startsWith(u8, from_a, "HTTP/1.1 202"));
    try testing.expectEqual(@as(u32, 1), answers.calls);
    try testing.expectEqualStrings("leaked", answers.text[0..answers.len]);
    try testing.expectEqual(@as(u32, 0), bystander.calls);
    try testing.expectEqual(@as(usize, 1), server.pendingCount());

    // The request itself was delivered to A's GET stream, not B's.
    const a_stream = runWire(&r, getWithSession(&rbuf, sid_a, null), &out);
    try testing.expect(std.mem.find(u8, a_stream, "sampling/createMessage") != null);
    const b_stream = runWire(&r, getWithSession(&rbuf, sid_b, null), &out);
    try testing.expect(std.mem.find(u8, b_stream, "sampling/createMessage") == null);
}

test "application/json mode: a tool's outbound request never lands in the body" {
    // An `application/json` body must be exactly one JSON object. A tool that
    // issues elicitation writes two lines; the earlier one must be routed to
    // the session stream, not concatenated into the response.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{
        .name = "ask",
        .description = "asks the user",
        .input_schema = "{\"type\":\"object\"}",
        .handler = askTool,
    });
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;
    const init = runWire(&r, postWithSession(&rbuf, "", init_sampling_body), &out);
    const sid_hdr = headerValue(init, "Mcp-Session-Id").?;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_hdr.len], sid_hdr);
    const sid = sidbuf[0..sid_hdr.len];

    const got = runWire(&r, postWithSession(&rbuf, sid,
        \\{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ask"}}
    ), &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    const b = bodyOf(got);
    // Exactly the tool result, and nothing of the elicitation request.
    try testing.expect(std.mem.find(u8, b, "elicitation/create") == null);
    try testing.expect(std.mem.find(u8, b, "\"id\":5") != null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, b, "\"jsonrpc\""));

    // The elicitation request went to the session's GET stream instead.
    const stream = runWire(&r, getWithSession(&rbuf, sid, null), &out);
    try testing.expect(std.mem.find(u8, stream, "elicitation/create") != null);
}

test "SSE mode: a tool's outbound request streams as its own event before the result" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{
        .name = "ask",
        .description = "asks the user",
        .input_schema = "{\"type\":\"object\"}",
        .handler = askTool,
    });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var out: [8192]u8 = undefined;
    _ = runWire(&r, post("/mcp", init_sampling_body), &out);

    var out2: [8192]u8 = undefined;
    const got = runWire(&r, postAccept("text/event-stream",
        \\{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ask"}}
    ), &out2);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    const req_at = std.mem.find(u8, got, "elicitation/create") orelse return error.NoRequestEvent;
    const res_at = std.mem.find(u8, got, "\"id\":6") orelse return error.NoResult;
    try testing.expect(req_at < res_at); // request precedes the tool result
    try testing.expect(std.mem.count(u8, got, "data: ") >= 2);
}

test "Sessions.push: past replay_depth, the OLDEST event is evicted (mutation guard)" {
    // No prior test ever set a small replay_depth, so the FIFO-eviction branch
    // in push() (`s.events.items.len >= self.replay_depth`) was reachable only
    // by inspection: a mutation loosening it to '>' (keeping one extra event)
    // built and passed the whole suite.
    var s = Sessions.init(testing.allocator);
    defer s.deinit();
    s.replay_depth = 2;
    const id = (try s.create()).id;

    _ = try s.push(id, "a");
    _ = try s.push(id, "b");
    _ = try s.push(id, "c"); // over the cap -> "a" (event id 1) evicted

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var batch: std.ArrayList(Sessions.StoredEvent) = .empty;
    _ = (try s.drainAfter(id, 0, arena_state.allocator(), &batch)).?;
    try testing.expectEqual(@as(usize, 2), batch.items.len);
    try testing.expectEqualStrings("b", batch.items[0].data);
    try testing.expectEqualStrings("c", batch.items[1].data);
}

test "Sessions.push: replay_max_bytes evicts oldest first; an oversized event is not stored" {
    var s = Sessions.init(testing.allocator);
    defer s.deinit();
    s.replay_max_bytes = 10;
    const id = (try s.create()).id;

    _ = try s.push(id, "aaaa"); // 4
    _ = try s.push(id, "bbbb"); // 8
    _ = try s.push(id, "cccc"); // 12 > 10 -> "aaaa" goes
    _ = try s.push(id, "this is longer than the cap"); // live only
    _ = try s.push(id, "dd"); // 4 + 4 + 2 = 10, fits exactly

    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var batch: std.ArrayList(Sessions.StoredEvent) = .empty;
    _ = (try s.drainAfter(id, 0, arena_state.allocator(), &batch)).?;
    try testing.expectEqual(@as(usize, 3), batch.items.len);
    try testing.expectEqualStrings("bbbb", batch.items[0].data);
    try testing.expectEqualStrings("cccc", batch.items[1].data);
    try testing.expectEqualStrings("dd", batch.items[2].data);
    // The oversized event consumed id 4: the gap is visible to the client.
    try testing.expectEqual(@as(u64, 5), batch.items[2].id);
}

test "GET: a malformed Last-Event-ID header replays the whole buffer, not nothing (mutation guard)" {
    // parseLastEventId's error fallback (catch 0) is documented as "replay the
    // whole buffer" but no test ever sent an actually malformed header value
    // -- every existing GET test either omits it or sends a valid number.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;
    const init = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    const sid_hdr = headerValue(init, "Mcp-Session-Id").?;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_hdr.len], sid_hdr);
    const sid = sidbuf[0..sid_hdr.len];

    _ = try sessions.push(sid, "{\"n\":1}");

    const got = runWire(&r, getWithSession(&rbuf, sid, "not-a-number"), &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "data: {\"n\":1}") != null);
}

test "Sessions.create: refuses new sessions past max_sessions (audit MED)" {
    // Batch-10 audit MED: create() had no cap, so an unauthenticated peer
    // spamming `initialize` grew the registry (and per-session replay buffers)
    // without bound. Past max_sessions, create() must fail closed.
    var s = Sessions.init(testing.allocator);
    defer s.deinit();
    s.max_sessions = 2;
    const first = try s.create();
    const second = try s.create();
    try testing.expectError(error.TooManySessions, s.create());
    // Every session's peer handle is distinct, and it is the one `tagOf`
    // reports — `create` hands it back so the transport never has to look it
    // up again (and never has to answer a lookup that failed).
    try testing.expect(first.tag != second.tag);
    try testing.expectEqual(first.tag, s.tagOf(first.id).?);
    try testing.expectEqual(second.tag, s.tagOf(second.id).?);
}

// ── oracle: replay of a real python-mcp SDK session (see oracle_vectors.zig) ─
//
// The tests below feed the EXACT request bytes a real run of the official
// `mcp` Python SDK's client sent to a real run of its server (captured once,
// frozen in `oracle_vectors.zig`, no socket opened here) through this
// module's own `Transport`, via the same offline `runWire` harness every
// other test in this file uses. This closes the gap `NOTICE`/`README.md`
// used to describe ("cross-checked for parity against a reference Dart
// server") without any captured bytes or live check ever backing it: the
// reference is now the specification's own SDK, exercised as a black-box
// oracle, and the check is real and offline.

const oracle = @import("oracle_vectors.zig");

test "oracle: the real python-mcp client's initialize request negotiates the real protocolVersion" {
    const gpa = testing.allocator;
    var server = try buildOracleServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    // The real client's own Accept header, byte-exact — see oracle_vectors.zig.
    const got = runWire(&r, postAccept("application/json, text/event-stream", oracle.init_request), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "Content-Type: text/event-stream") != null);
    try testing.expect(headerValue(got, "Mcp-Session-Id") != null);
    const b = bodyOf(got);
    try testing.expect(std.mem.find(u8, b, "\"jsonrpc\":\"2.0\"") != null);
    try testing.expect(std.mem.find(u8, b, "\"id\":1") != null);
    // The exact protocolVersion string the real reference SDK negotiated for
    // this exact request (both request and response frozen from the same
    // live capture, so this is not a value we invented).
    try testing.expect(std.mem.find(u8, oracle.init_response_json, "\"protocolVersion\":\"2025-11-25\"") != null);
    try testing.expect(std.mem.find(u8, b, "\"protocolVersion\":\"2025-11-25\"") != null);
}

test "oracle: notifications/initialized (real client bytes) -> 202, matching the real server" {
    const gpa = testing.allocator;
    var server = try buildOracleServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    const got = runWire(&r, post("/mcp", oracle.notifications_initialized_request), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 202"));
    try testing.expectEqualStrings("", bodyOf(got));
    // The real reference server answered the identical bytes the same way.
    try testing.expect(std.mem.startsWith(u8, oracle.notifications_initialized_status, "HTTP/1.1 202"));
}

test "oracle: tools/list (real client bytes) lists this module's tools" {
    const gpa = testing.allocator;
    var server = try buildOracleServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    const got = runWire(&r, postAccept("application/json, text/event-stream", oracle.tools_list_request), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    const b = bodyOf(got);
    try testing.expect(std.mem.find(u8, b, "\"echo\"") != null);
    try testing.expect(std.mem.find(u8, b, "\"work\"") != null);
    // Same two tool names the real reference server reported for this
    // module's own tools/list request (frozen from the live capture).
    try testing.expect(std.mem.find(u8, oracle.tools_list_response_json, "\"echo\"") != null);
    try testing.expect(std.mem.find(u8, oracle.tools_list_response_json, "\"work\"") != null);
}

test "oracle: tools/call \"echo\" (real client bytes) reproduces the real argument" {
    const gpa = testing.allocator;
    var server = try buildOracleServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [4096]u8 = undefined;
    // The real client's captured tools/call request, byte-exact, including
    // its real argument value "hello-mcp-http-oracle". Plain `post` (no SSE
    // Accept) so the response is a single `application/json` object,
    // directly parseable — the SSE-framing path is exercised separately by
    // the "work" oracle test below.
    const got = runWire(&r, post("/mcp", oracle.echo_call_request), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    const b = bodyOf(got);

    // structuredContent is byte-comparable field-by-field (this module's tool
    // deliberately wrote the same `{"result": <value>}` wrapping FastMCP used
    // for the real capture — see oracleEchoTool's doc comment).
    var ours = try std.json.parseFromSlice(std.json.Value, gpa, b, .{});
    defer ours.deinit();
    var real = try std.json.parseFromSlice(std.json.Value, gpa, oracle.echo_call_response_json, .{});
    defer real.deinit();
    const our_sc = ours.value.object.get("result").?.object.get("structuredContent").?.object.get("result").?.string;
    const real_sc = real.value.object.get("result").?.object.get("structuredContent").?.object.get("result").?.string;
    try testing.expectEqualStrings("hello-mcp-http-oracle", real_sc); // sanity: this IS the real captured value
    try testing.expectEqualStrings(real_sc, our_sc);

    // content[0].text is NOT byte-comparable: the real SDK's framework layer
    // (FastMCP) puts the bare scalar there for a plain-string tool return,
    // while this module's lower-level ToolCall.write is opaque raw text (the
    // caller supplied the whole `{"result":...}` object as the text) — a
    // real, benign convention difference between the two layers, not a bug.
    // The marker value is still present in both, which is what we assert.
    try testing.expect(std.mem.find(u8, b, "hello-mcp-http-oracle") != null);
    try testing.expect(std.mem.find(u8, oracle.echo_call_response_json, "hello-mcp-http-oracle") != null);
}

test "oracle: tools/call \"work\" (real client bytes) reproduces the real progress frames byte-exact" {
    const gpa = testing.allocator;
    var server = try buildOracleServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [8192]u8 = undefined;
    // The real client's captured tools/call request (progressToken: 4, a
    // bare JSON number), byte-exact.
    const got = runWire(&r, postAccept("text/event-stream", oracle.work_call_request), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "Content-Type: text/event-stream") != null);

    // Byte-exact: this module's own notifications/progress field order
    // matches the real reference server's, so the captured lines are
    // asserted as literal substrings of THIS module's own SSE output.
    try testing.expect(std.mem.find(u8, got, oracle.progress_1_json) != null);
    try testing.expect(std.mem.find(u8, got, oracle.progress_2_json) != null);
    try testing.expect(std.mem.count(u8, got, "data: ") >= 3); // 2 progress + 1 result

    // Final result: structural comparison, same convention note as the echo
    // test above (content.text differs by framework convention; compare
    // structuredContent, which was deliberately written to match).
    const last_data = std.mem.findLast(u8, got, "data: ") orelse return error.NoResultEvent;
    const after = got[last_data + "data: ".len ..];
    const line_end = std.mem.findAny(u8, after, "\r\n") orelse after.len;
    const result_line = after[0..line_end];
    var ours = try std.json.parseFromSlice(std.json.Value, gpa, result_line, .{});
    defer ours.deinit();
    var real = try std.json.parseFromSlice(std.json.Value, gpa, oracle.work_call_response_json, .{});
    defer real.deinit();
    try testing.expectEqualStrings(
        real.value.object.get("result").?.object.get("structuredContent").?.object.get("result").?.string,
        ours.value.object.get("result").?.object.get("structuredContent").?.object.get("result").?.string,
    );
}

test "regression: a member with no value is not a body, and does not trip skipValue's unreachable" {
    const gpa = std.testing.allocator;
    for ([_][]const u8{ "{\"a\":}", "{\"id\":}", "{\"x\":1,\"a\":}", "{\"jsonrpc\":\"2.0\",\"y\":]", "{\"a\":" }) |body| {
        try std.testing.expect(!isInitialize(gpa, body));
        try std.testing.expect(!correlatableResponse(gpa, body));
    }
}

test "regression: a POST whose body has a member with no value is answered, not a panic" {
    const gpa = std.testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var out: [4096]u8 = undefined;
    const got = runWire(&r, post("/mcp", "{\"a\":}"), &out);
    try std.testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 "));
}

// ── fuzz: the pre-parse scanners never panic, OOB, or leak ─────────────────
//
// `isInitialize` and `correlatableResponse` are the decode entry point that
// sees a POST body BEFORE `mcp.Server.handleMessageFrom`'s authoritative
// parse — a single-pass `std.json.Scanner` walk over attacker-controlled
// bytes, hand-written (not delegated to a library parse call) specifically
// to avoid a second full tree parse. That hand-written loop is exactly the
// kind of code this gate exists for: the doc comments on both functions
// already argue "a malformed body surfaces its real error later", which is
// true for VALIDITY but says nothing about whether the scan loop itself can
// panic, run out of bounds, or leak the `.allocated_string`/`.allocated_number`
// it frees on every branch. `handleMessageFrom` itself lives in `mcp`, whose
// own decode surface is that module's obligation, not this one's.
const fuzzseed = @import("testkit").fuzz;

/// ⛔ Every string in the corpus this replaces — twelve real JSON-RPC bodies,
/// including the `initialize` request the scanners exist to recognise —
/// reached `isInitialize` as the EMPTY body. `buildJsonRpcish` opened with
/// `smith.valueRangeAtMost(u8, 0, 5)`, which reads EIGHT octets as a
/// little-endian `u64` and returns the range MINIMUM unless that whole word
/// already lies in 0..5. `{"jsonrpc` is nowhere near, so every seed took the
/// "pure arbitrary bytes" branch, `smith.bytes(&raw)` ate the rest of the
/// body, and the ranged length after it found nothing left and returned 0.
/// Measured 2026-09-07: **0 of 12 seeds carried an octet, and neither scanner
/// ever got past `object_begin`.**
///
/// Seeds are scripts now. Octet 0 selects: `0x00` means "the rest of this seed
/// IS the body, verbatim" — which is what lets a real JSON-RPC message be a
/// seed — and anything else means "the rest is a script assembling a JSON
/// object" from the keys the scanners branch on.
const jsonrpc_corpus = [_][]const u8{
    fuzzseed.seed("\x00" ++ "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}"), // ⭐ the request both scanners exist for
    fuzzseed.seed("\x00" ++ "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"),
    fuzzseed.seed("\x00" ++ "{\"a\":{\"nested\":[1,2,{\"x\":3}]},\"b\":[1,[2,3],{}],\"c\":null,\"d\":true,\"method\":\"initialize\"}"), // the key that matters, behind nesting
    fuzzseed.seed("\x00" ++ "{\"method\":\"in\\u0069tialize\"}"), // ⭐ the escape that forces `.allocated_string`
    fuzzseed.seed("\x00" ++ "{\"jsonrpc\":\"2.0\",\"id\":1}"),
    fuzzseed.seed("\x00" ++ "not json"),
    fuzzseed.seed("\x00" ++ "[1,2,3]"), // an array, not an object
    fuzzseed.seed("\x00" ++ "{"), // truncated at `object_begin`
    fuzzseed.seed("\x00" ++ "{}"), // ⭐ the empty object: legal JSON, no keys — the shape an `accepted > 0` guard would score
    fuzzseed.seed("\x00" ++ "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{}}"), // ⭐ a correlatable response
    fuzzseed.seed("\x00" ++ "{\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-1,\"message\":\"x\"}}"), // the error form of one
    fuzzseed.seed("\x00" ++ "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":null}"), // a string id
    fuzzseed.seed("\x00" ++ "{\"method\":\"" ++ strRepeat("x", 100) ++ "\"}"), // a method name past `max_field_len`
    fuzzseed.seed("\x00" ++ "{\"method\":\"initialize\",\"method\":\"tools/list\"}"), // ⭐ the key twice: which one wins is a real decision
    fuzzseed.seed("\x00"), // the empty body
    fuzzseed.seed("\x01" ++ "\x03\x00\x00\x01\x01\x02\x02"), // script: an object of three fields
    fuzzseed.seed("\x01" ++ "\x02\x02\x04\x01\x03\x05"), // script: nested object and array values
    fuzzseed.seed("\x01" ++ "\x01\x00\x01\x01\x01"), // script: a long string, forcing the allocating scanner path
};

test "fuzz: isInitialize / correlatableResponse never panic, OOB or leak on arbitrary JSON-RPC-shaped bytes" {
    try std.testing.fuzz({}, fuzzPreParseNeverLeaks, .{ .corpus = &jsonrpc_corpus });
}

const jsonrpc_buf_len = 2048;

fn fuzzPreParseNeverLeaks(_: void, smith: *std.testing.Smith) !void {
    var raw: [1 + jsonrpc_buf_len]u8 = undefined;
    // ⚠ ONE byte-first draw. See `jsonrpc_corpus` for what the ranged draws
    // did to twelve real JSON-RPC bodies.
    const n: usize = smith.slice(&raw);
    var buf: [jsonrpc_buf_len]u8 = undefined;
    const body = buildJsonRpcish(raw[0..n], &buf);
    const gpa = std.testing.allocator;
    _ = isInitialize(gpa, body);
    _ = correlatableResponse(gpa, body);
}

/// Octet 0 selects: `0x00` means the remaining octets are the body verbatim;
/// anything else means they are a script assembling a JSON object from the
/// field names the two scanners actually branch on (`method`, `id`, `result`,
/// `error`, plus filler keys), with scalar/nested/long/escaped values —
/// arbitrary bytes essentially never spell a well-formed JSON object, so
/// without the script the scan loop past `object_begin` would almost never
/// run.
fn buildJsonRpcish(seed: []const u8, buf: []u8) []const u8 {
    if (seed.len == 0) return buf[0..0];
    if (seed[0] == 0) {
        const body = seed[1..];
        const n = @min(body.len, buf.len);
        @memcpy(buf[0..n], body[0..n]);
        return buf[0..n];
    }
    var script: fuzzseed.Cursor = .{ .bytes = seed[1..] };
    var w: std.Io.Writer = .fixed(buf);
    writeJsonObject(&script, &w, 3);
    return w.buffered();
}

test "corpus: every body reaches both scanners, and what they recognise is pinned" {
    // ⭐ `{}` is legal JSON with no keys, so "the scanner returned without an
    // error" would have read green on a corpus that walked nothing. The
    // numbers the empty body cannot produce are the `initialize` requests
    // RECOGNISED and the responses found CORRELATABLE — the two decisions
    // these scanners exist to make.
    const gpa = std.testing.allocator;
    var nonempty: usize = 0;
    var octets: usize = 0;
    var initializes: usize = 0;
    var correlatable: usize = 0;
    for (jsonrpc_corpus) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var raw: [1 + jsonrpc_buf_len]u8 = undefined;
        const n: usize = smith.slice(&raw);
        var buf: [jsonrpc_buf_len]u8 = undefined;
        const body = buildJsonRpcish(raw[0..n], &buf);
        if (body.len != 0) nonempty += 1;
        octets += body.len;
        if (isInitialize(gpa, body)) initializes += 1;
        if (correlatableResponse(gpa, body)) correlatable += 1;
    }
    // Measured 2026-09-07. The corpus this replaces handed the scanners 0
    // octets, from twelve real JSON-RPC bodies.
    try testing.expectEqual(@as(usize, 17), nonempty);
    try testing.expectEqual(@as(usize, 1129), octets);
    try testing.expectEqual(@as(usize, 3), initializes);
    try testing.expectEqual(@as(usize, 2), correlatable);
}

fn writeJsonObject(script: *fuzzseed.Cursor, w: *std.Io.Writer, depth_left: u8) void {
    w.writeByte('{') catch return;
    const n = script.ranged(0, 3);
    var k: u32 = 0;
    while (k < n) : (k += 1) {
        if (k != 0) w.writeByte(',') catch return;
        writeJsonField(script, w, depth_left);
    }
    w.writeByte('}') catch {};
}

fn writeJsonArray(script: *fuzzseed.Cursor, w: *std.Io.Writer, depth_left: u8) void {
    w.writeByte('[') catch return;
    const n = script.ranged(0, 3);
    var k: u32 = 0;
    while (k < n) : (k += 1) {
        if (k != 0) w.writeByte(',') catch return;
        writeJsonValue(script, w, depth_left);
    }
    w.writeByte(']') catch {};
}

fn writeJsonField(script: *fuzzseed.Cursor, w: *std.Io.Writer, depth_left: u8) void {
    const keys = [_][]const u8{ "method", "id", "result", "error", "jsonrpc", "params", "x" };
    w.print("\"{s}\":", .{keys[script.ranged(0, keys.len - 1)]}) catch return;
    writeJsonValue(script, w, depth_left);
}

fn writeJsonValue(script: *fuzzseed.Cursor, w: *std.Io.Writer, depth_left: u8) void {
    const kind = if (depth_left == 0) script.ranged(0, 3) else script.ranged(0, 5);
    switch (kind) {
        0 => w.writeAll("\"initialize\"") catch {},
        1 => writeJsonString(script, w),
        2 => w.print("{d}", .{@as(i32, @bitCast((@as(u32, script.word()) << 16) | @as(u32, script.word())))}) catch {},
        3 => w.writeAll(switch (script.ranged(0, 2)) {
            0 => "null",
            1 => "true",
            else => "false",
        }) catch {},
        4 => writeJsonObject(script, w, depth_left - 1),
        else => writeJsonArray(script, w, depth_left - 1),
    }
}

/// A short plain string, a long one (past `max_field_len`, forcing the
/// `.allocated_string` path both scanners must free), or one containing a
/// `\u` escape (same forced-allocation path via a different route).
fn writeJsonString(script: *fuzzseed.Cursor, w: *std.Io.Writer) void {
    const long = script.byte() & 1 == 1;
    const len = if (long) script.ranged(60, 120) else script.ranged(0, 8);
    w.writeByte('"') catch return;
    var j: u32 = 0;
    while (j < len) : (j += 1) {
        switch (script.ranged(0, 2)) {
            0 => w.writeByte('a') catch return,
            1 => w.writeAll("\\u0069") catch return,
            else => w.writeByte('x') catch return,
        }
    }
    w.writeByte('"') catch {};
}

test "a session id carries no counter and no clock" {
    const gpa = testing.allocator;
    var s = Sessions.init(gpa);
    defer s.deinit();

    // The id used to be `monoNs() ^ (@intFromPtr(store) *% K)` in the high 64
    // bits and a plain incrementing `seq` in the low 64. Possession of an id
    // is the entire gate on GET/POST/DELETE for a session, so the module's
    // advertised peer-scoping property rested on it being unguessable — and
    // two of an attacker's own ids, taken either side of the victim's, cancel
    // the constant `K` and pin the counter exactly, leaving ~2^20 candidates
    // (W2 re-audit 2026-09-02, `mcp-http` F1).
    const n = 8;
    var ids: [n][]const u8 = undefined;
    for (&ids) |*slot| {
        const c = try s.create();
        slot.* = c.id;
    }

    for (ids, 0..) |id, i| {
        try testing.expectEqual(@as(usize, 32), id.len);
        for (id) |ch| try testing.expect(std.ascii.isHex(ch));
        // No two ids share a half: a counter in either half would make the
        // low halves consecutive, and a process-constant mixed with a clock
        // would make the high halves differ only in their bottom bits.
        for (ids, 0..) |other, j| {
            if (i == j) continue;
            try testing.expect(!std.mem.eql(u8, id[0..16], other[0..16]));
            try testing.expect(!std.mem.eql(u8, id[16..32], other[16..32]));
        }
    }

    // The sharpest single check: the low half of consecutive ids differed by
    // exactly 1 before the fix.
    const a = try std.fmt.parseInt(u64, ids[0][16..32], 16);
    const b = try std.fmt.parseInt(u64, ids[1][16..32], 16);
    try testing.expect(b -% a != 1);

    // And the population is spread, not clustered: half the bits set, give or
    // take. A clock-derived high half fails this by a mile.
    var ones: usize = 0;
    for (ids) |id| {
        const hi = try std.fmt.parseInt(u64, id[0..16], 16);
        const lo = try std.fmt.parseInt(u64, id[16..32], 16);
        ones += @popCount(hi) + @popCount(lo);
    }
    try testing.expect(ones > n * 128 / 4);
    try testing.expect(ones < n * 128 * 3 / 4);
}

test "a table filled by an abandoned flood heals; a busy one still refuses" {
    const gpa = testing.allocator;
    var s = Sessions.init(gpa);
    defer s.deinit();
    s.max_sessions = 3;

    for (0..3) |_| _ = try s.create();
    // Busy table: every session was just touched, so the cap holds — evicting
    // a live session to make room would turn a flood into a cross-client
    // denial, which is worse than an outage.
    try testing.expectError(error.TooManySessions, s.create());

    // The same table, abandoned. Nothing but an explicit DELETE used to free a
    // session, so `max_sessions` unclaimed `initialize`s locked every later
    // client out permanently (W2 re-audit 2026-09-02, `mcp-http` F2).
    s.max_idle_ns = 0;
    const fresh = try s.create();
    try testing.expect(s.exists(fresh.id));
    try testing.expectEqual(@as(usize, 3), s.map.count());
}

test "a full table of live sessions refuses before any work: no id, no allocation, no tag" {
    // Contract (the comment in `create`): the refusal comes first. Fail the very
    // next allocation; the answer must still be `TooManySessions`, not
    // `OutOfMemory`, and the tag counter must not have moved.
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{});
    var s = Sessions.init(fa.allocator());
    defer s.deinit();
    s.max_sessions = 2;
    _ = try s.create();
    _ = try s.create();
    fa.fail_index = fa.alloc_index;
    const seq = s.seq;
    try testing.expectError(error.TooManySessions, s.create());
    try testing.expectEqual(seq, s.seq);
    try testing.expectEqual(@as(usize, 2), s.map.count());
    try testing.expectEqual(@as(usize, 2), s.by_tag.count());
}

test "a table that can hold no session at all refuses (nothing to evict, no head)" {
    var s = Sessions.init(testing.allocator);
    defer s.deinit();
    s.max_sessions = 0;
    try testing.expectError(error.TooManySessions, s.create());
    try testing.expectEqual(@as(usize, 0), s.map.count());
}

test "idle time saturates: a session stamped in the future is not idle" {
    // `now - last_seen` must not wrap when the stamp is ahead of the clock
    // (a clock step, or a stamp from another source): a wrapped difference is
    // enormous and would evict a live session.
    var s = Sessions.init(testing.allocator);
    defer s.deinit();
    s.max_sessions = 1;
    s.max_idle_ns = std.time.ns_per_s;
    _ = try s.create();
    s.lru_oldest.?.last_seen_ns = monoNs() + std.time.ns_per_hour;
    try testing.expect(!s.canEvictIdle());
    try testing.expectError(error.TooManySessions, s.create());
    try testing.expectEqual(@as(usize, 1), s.map.count());
}

test "a create that runs out of memory on a full table evicts nothing" {
    // The eviction used to happen before the allocations: an OOM after it
    // freed a session whose peer handle no caller ever saw, so
    // `mcp.Server.forgetPeer` never ran for it (2026-11-25 no-panic sweep).
    // Fail every allocation index in turn; on each error the table must be
    // exactly as before, and the success must report the eviction.
    var k: usize = 0;
    while (true) : (k += 1) {
        var fa: std.testing.FailingAllocator = .init(testing.allocator, .{});
        var s = Sessions.init(fa.allocator());
        defer s.deinit();
        s.max_sessions = 2;
        const a = try s.create();
        const b = try s.create();
        // `a.id` is store-owned and freed by the eviction: keep a copy.
        var a_id: [32]u8 = undefined;
        @memcpy(&a_id, a.id);
        s.max_idle_ns = 0; // `a` is the least recently touched, and idle
        fa.fail_index = fa.alloc_index + k;
        if (s.create()) |c| {
            try testing.expectEqual(@as(?u64, a.tag), c.evicted);
            try testing.expect(!s.map.contains(&a_id));
            try testing.expect(s.by_tag.get(a.tag) == null);
            try testing.expect(s.map.contains(b.id));
            try testing.expect(s.map.contains(c.id));
            try testing.expect(k > 0); // at least one allocation was exercised
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(@as(usize, 2), s.map.count());
            try testing.expectEqual(@as(usize, 2), s.by_tag.count());
            try testing.expect(s.map.contains(&a_id));
            try testing.expect(s.by_tag.get(a.tag) != null);
            try testing.expect(s.map.contains(b.id));
            try testing.expect(s.lru_oldest == s.map.get(&a_id).?);
        }
    }
}

test "evictIdle takes the least recently TOUCHED session, not the oldest created" {
    const gpa = testing.allocator;
    var s = Sessions.init(gpa);
    defer s.deinit();
    s.max_sessions = 3;
    const a = try s.create();
    const b = try s.create();
    const c = try s.create();
    // `a` is the oldest by creation, but a request names it: `b` is now the
    // least recently touched one and must be the one that makes room.
    _ = s.tagOf(a.id).?;
    s.max_idle_ns = 0;
    const d = try s.create();
    try testing.expectEqual(@as(?u64, b.tag), d.evicted);
    try testing.expect(s.map.contains(a.id));
    try testing.expect(!s.map.contains(b.id));
    try testing.expect(s.map.contains(c.id));
    // Order after that: c (untouched) < a (touched) < d (created last).
    const e = try s.create();
    try testing.expectEqual(@as(?u64, c.tag), e.evicted);
    const f = try s.create();
    try testing.expectEqual(@as(?u64, a.tag), f.evicted);
    // DELETE unlinks: the list never points at a freed session.
    try testing.expect(s.destroy(d.id) != null);
    const g = try s.create();
    try testing.expectEqual(@as(?u64, null), g.evicted); // room, no eviction
    const h = try s.create();
    try testing.expectEqual(@as(?u64, e.tag), h.evicted);
}

test "a failed initialize releases its session and announces no id (JSON path)" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;
    // `initialize` with a non-conforming id: answered with a JSON-RPC error.
    const bad = runWire(&r, postWithSession(&rbuf, "", "{\"jsonrpc\":\"2.0\",\"id\":[1],\"method\":\"initialize\"}"), &out);
    try testing.expect(std.mem.find(u8, bad, "\"error\"") != null);
    try testing.expect(headerValue(bad, "Mcp-Session-Id") == null);
    try testing.expectEqual(@as(usize, 0), sessions.map.count());
    try testing.expectEqual(@as(usize, 0), sessions.by_tag.count());

    // A good one still gets its session.
    const good = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    try testing.expect(headerValue(good, "Mcp-Session-Id") != null);
    try testing.expectEqual(@as(usize, 1), sessions.map.count());
}

test "a failed initialize on the SSE path releases its session; the announced id is then unknown (404)" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;
    // `initialize` with a non-conforming id over SSE: the stream commits its
    // headers (with the id) before the JSON-RPC error is known.
    const bad = runWire(&r, postAccept("application/json, text/event-stream", "{\"jsonrpc\":\"2.0\",\"id\":[1],\"method\":\"initialize\"}"), &out);
    try testing.expect(std.mem.find(u8, bad, "\"error\"") != null);
    const sid_h = headerValue(bad, "Mcp-Session-Id").?;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_h.len], sid_h);
    const sid = sidbuf[0..sid_h.len];
    try testing.expectEqual(@as(usize, 0), sessions.map.count());
    try testing.expectEqual(@as(usize, 0), sessions.by_tag.count());
    try testing.expect(!sessions.exists(sid));
    var out2: [4096]u8 = undefined;
    const later = runWire(&r, getWithSession(&rbuf, sid, null), &out2);
    try testing.expect(std.mem.startsWith(u8, later, "HTTP/1.1 404"));

    // A good one over SSE keeps its session.
    var out3: [4096]u8 = undefined;
    const good = runWire(&r, postAccept("application/json, text/event-stream", init_body), &out3);
    try testing.expect(std.mem.find(u8, good, "\"result\"") != null);
    try testing.expect(headerValue(good, "Mcp-Session-Id") != null);
    try testing.expectEqual(@as(usize, 1), sessions.map.count());
}

test "Sessions.push: replay_max_bytes = 0 is no byte cap; an event of exactly the cap is stored" {
    const gpa = testing.allocator;
    var s = Sessions.init(gpa);
    defer s.deinit();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();

    // 0 = no byte cap (the field's contract): everything is buffered, nothing is dropped.
    s.replay_max_bytes = 0;
    const a = (try s.create()).id;
    _ = try s.push(a, "aaaa");
    _ = try s.push(a, "a much longer second event");
    var batch: std.ArrayList(Sessions.StoredEvent) = .empty;
    _ = (try s.drainAfter(a, 0, arena_state.allocator(), &batch)).?;
    try testing.expectEqual(@as(usize, 2), batch.items.len);

    // An event of exactly `replay_max_bytes` bytes is not oversized: it is stored; the next
    // one makes the buffer exceed the cap, so the oldest goes.
    s.replay_max_bytes = 6;
    const b = (try s.create()).id;
    _ = try s.push(b, "abcdef");
    var batch_b: std.ArrayList(Sessions.StoredEvent) = .empty;
    _ = (try s.drainAfter(b, 0, arena_state.allocator(), &batch_b)).?;
    try testing.expectEqual(@as(usize, 1), batch_b.items.len);
    try testing.expectEqualStrings("abcdef", batch_b.items[0].data);
    _ = try s.push(b, "gh");
    var batch_c: std.ArrayList(Sessions.StoredEvent) = .empty;
    _ = (try s.drainAfter(b, 0, arena_state.allocator(), &batch_c)).?;
    try testing.expectEqual(@as(usize, 1), batch_c.items.len);
    try testing.expectEqualStrings("gh", batch_c.items[0].data);
}

test "evictIdle: naming a session refreshes its idle clock; an idle time of exactly zero evicts" {
    const gpa = testing.allocator;
    var s = Sessions.init(gpa);
    defer s.deinit();
    s.max_sessions = 1;
    const a = try s.create();
    // Last seen "at boot", then named by a request: the clock is the request's, so with 5 s of
    // allowed idle time the table is busy and refuses.
    s.map.get(a.id).?.last_seen_ns = 0;
    _ = s.tagOf(a.id).?;
    s.max_idle_ns = 5 * std.time.ns_per_s;
    try testing.expectError(error.TooManySessions, s.create());
    // A session seen "in the future" is idle for exactly 0 ns (saturating): not below an idle
    // limit of 0, so it is evicted, not protected.
    s.map.get(a.id).?.last_seen_ns = std.math.maxInt(u64);
    s.max_idle_ns = 0;
    const b = try s.create();
    try testing.expectEqual(@as(?u64, a.tag), b.evicted);
}

test "releaseMinted drops the session and the server's handshake state for it" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;
    const res = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    const sid_h = headerValue(res, "Mcp-Session-Id").?;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_h.len], sid_h);
    const sid = sidbuf[0..sid_h.len];
    try testing.expectEqual(@as(usize, 1), sessions.map.count());
    try testing.expectEqual(@as(usize, 1), server.peers.items.len);

    releaseMinted(&transport, sid);
    try testing.expectEqual(@as(usize, 0), sessions.map.count());
    try testing.expectEqual(@as(usize, 0), server.peers.items.len);
    releaseMinted(&transport, sid); // an id already gone: nothing happens
}

test "a JSON initialize that runs out of memory releases the session it minted" {
    // The transport's allocator fails at every index in turn: whenever the answer is the 500 of an
    // out-of-memory `handleMessage`, the session minted for that `initialize` must not stay behind.
    const gpa = testing.allocator;
    var saw_oom = false;
    for (0..48) |k| {
        var fa: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = k });
        var server = try buildServer(gpa);
        defer server.deinit();
        var sessions = Sessions.init(gpa);
        defer sessions.deinit();
        var transport = Transport{ .gpa = fa.allocator(), .server = &server, .lock = .none, .sessions = &sessions };
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(transport.middleware());
        var rbuf: [1024]u8 = undefined;
        var out: [4096]u8 = undefined;
        const res = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
        if (std.mem.startsWith(u8, res, "HTTP/1.1 500")) {
            saw_oom = true;
            try testing.expectEqual(@as(usize, 0), sessions.map.count());
        }
    }
    try testing.expect(saw_oom);
}

test "responseIsError: a JSON-RPC error response, anything unparseable; not a result" {
    const gpa = testing.allocator;
    try testing.expect(responseIsError(gpa, "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"x\"}}"));
    try testing.expect(!responseIsError(gpa, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"));
    try testing.expect(responseIsError(gpa, "not json"));
    try testing.expect(responseIsError(gpa, ""));
}

test "close() actually ends the session it marks" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var rbuf: [1024]u8 = undefined;
    var out: [8192]u8 = undefined;
    const created = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    const sid_h = headerValue(created, "Mcp-Session-Id").?;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_h.len], sid_h);
    const sid = sidbuf[0..sid_h.len];

    try testing.expect(try sessions.push(sid, "a"));
    sessions.close(sid);

    // ⚠ Driven THROUGH THE WIRE on purpose. `closing` was written and never
    // read — `handleGet` discarded `drainAfter`'s bool — so the public `close`
    // was inert (F3). A test that asserts `drainAfter` returns the flag passes
    // either way: it pins the flag, not the wiring. Only the second GET can
    // tell whether anything acted on it.
    var out2: [8192]u8 = undefined;
    const drained = runWire(&r, getWithSession(&rbuf, sid, null), &out2);
    try testing.expect(std.mem.startsWith(u8, drained, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, drained, "data: a") != null);

    var out3: [8192]u8 = undefined;
    const after = runWire(&r, getWithSession(&rbuf, sid, null), &out3);
    try testing.expect(std.mem.startsWith(u8, after, "HTTP/1.1 404"));
    try testing.expect(!sessions.exists(sid));
}

// ── spec 2026-07-28: the stateless transport (see modern.zig) ───────────────

test {
    _ = modern;
    _ = sidhex;
    _ = @import("sdk_oracle.zig");
    _ = @import("mutation_test.zig");
    _ = @import("lock_test.zig");
}

/// A POST with arbitrary extra header lines (each ending `\r\n`).
fn postHeaders(comptime headers: []const u8, comptime json: []const u8) []const u8 {
    return std.fmt.comptimePrint(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n{s}Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ headers, json.len, json },
    );
}

const modern_meta =
    \\"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"ExampleClient","version":"1.0.0"},"io.modelcontextprotocol/clientCapabilities":{}}
;
const modern_call_headers = "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: echo\r\n";
const modern_call_body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"x\":1}," ++ modern_meta ++ "}}";

test "2026-07-28: a modern tools/call is served statelessly — even with sessions configured, no session needed or minted" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [8192]u8 = undefined;
    // A stale session id rides along: ignored, not 404.
    const got = runWire(&r, postHeaders(modern_call_headers ++ "Mcp-Session-Id: stale\r\n", modern_call_body), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expectEqualStrings("application/json", headerValue(got, "content-type").?);
    try testing.expect(headerValue(got, "mcp-session-id") == null);
    try testing.expect(std.mem.find(u8, bodyOf(got), "\"resultType\":\"complete\"") != null);
    try testing.expect(std.mem.find(u8, bodyOf(got), "\"id\":1") != null);
    // Nothing was recorded against any peer.
    try testing.expectEqual(@as(usize, 0), server.peers.items.len);
}

test "2026-07-28: header problems are 400 HeaderMismatch before the server runs" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    const cases = [_][]const u8{
        postHeaders("", modern_call_body), // no headers at all
        postHeaders("MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\n", modern_call_body), // no Mcp-Name
        postHeaders("MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: other\r\n", modern_call_body),
        postHeaders(modern_call_headers ++ "Mcp-Name: echo\r\n", modern_call_body), // duplicated
        // A modern header on a session-era body.
        postHeaders("MCP-Protocol-Version: 2026-07-28\r\n", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"),
    };
    for (cases) |req| {
        var buf: [8192]u8 = undefined;
        const got = runWire(&r, req, &buf);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400"));
        try testing.expectEqualStrings("application/json", headerValue(got, "content-type").?);
        try testing.expect(std.mem.find(u8, bodyOf(got), "\"code\":-32020") != null);
    }
}

test "2026-07-28: an unsupported revision is 400, an unknown method 404, an ordinary JSON-RPC error 200" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [8192]u8 = undefined;
    const future = runWire(&r, postHeaders("MCP-Protocol-Version: 2099-01-01\r\nMcp-Method: tools/list\r\n",
        \\{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2099-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}
    ), &buf);
    try testing.expect(std.mem.startsWith(u8, future, "HTTP/1.1 400"));
    try testing.expect(std.mem.find(u8, bodyOf(future), "\"code\":-32022") != null);

    // `ping` was removed in 2026-07-28: -32601, and the transport says 404 —
    // also when the client accepts SSE (a lone response is never a stream).
    var buf2: [8192]u8 = undefined;
    const ping = runWire(&r, postHeaders("Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: ping\r\n", "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\",\"params\":{" ++ modern_meta ++ "}}"), &buf2);
    try testing.expect(std.mem.startsWith(u8, ping, "HTTP/1.1 404"));
    try testing.expectEqualStrings("application/json", headerValue(ping, "content-type").?);
    try testing.expect(std.mem.find(u8, bodyOf(ping), "\"code\":-32601") != null);

    var buf3: [8192]u8 = undefined;
    const unknown_tool = runWire(&r, postHeaders("MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: nope\r\n", "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"nope\"," ++ modern_meta ++ "}}"), &buf3);
    try testing.expect(std.mem.startsWith(u8, unknown_tool, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, bodyOf(unknown_tool), "\"code\":-32602") != null);
}

test "2026-07-28 SSE: progress streams live then the result; a lone result stays application/json" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [8192]u8 = undefined;
    const got = runWire(&r, postHeaders("Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: work\r\n", "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"work\",\"arguments\":{},\"_meta\":{\"progressToken\":\"p1\",\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}"), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expectEqualStrings("text/event-stream", headerValue(got, "content-type").?);
    try testing.expectEqualStrings("no", headerValue(got, "x-accel-buffering").?);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "notifications/progress"));
    try testing.expect(std.mem.find(u8, got, "data: {\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"resultType\":\"complete\"") != null);

    var buf2: [8192]u8 = undefined;
    const lone = runWire(&r, postHeaders("Accept: application/json, text/event-stream\r\n" ++ modern_call_headers, modern_call_body), &buf2);
    try testing.expect(std.mem.startsWith(u8, lone, "HTTP/1.1 200"));
    try testing.expectEqualStrings("application/json", headerValue(lone, "content-type").?);
    try testing.expect(std.mem.startsWith(u8, bodyOf(lone), "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"resultType\":\"complete\""));
}

test "2026-07-28 SSE: subscriptions/listen is the acknowledgment then the graceful close, as one stream" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var buf: [8192]u8 = undefined;
    const got = runWire(&r, postHeaders("Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: subscriptions/listen\r\n", "{\"jsonrpc\":\"2.0\",\"id\":\"listen-1\",\"method\":\"subscriptions/listen\",\"params\":{" ++ modern_meta ++ ",\"notifications\":{\"toolsListChanged\":true}}}"), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expectEqualStrings("text/event-stream", headerValue(got, "content-type").?);
    const ack = std.mem.find(u8, got, "notifications/subscriptions/acknowledged").?;
    const done = std.mem.find(u8, got, "\"id\":\"listen-1\",\"result\"").?;
    try testing.expect(ack < done);
}

fn askingTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    if (call.input.elicitation("branch")) |r| {
        call.print("deploying {s}", .{r.content.?.object.get("branch").?.string});
        return false;
    }
    call.input.ask("branch", .{ .elicitation = .{ .form = .{
        .message = "Which branch?",
        .requested_schema = "{\"type\":\"object\",\"properties\":{\"branch\":{\"type\":\"string\"}}}",
    } } }) catch return call.fail("cannot ask");
    return false;
}

test "2026-07-28: a multi round-trip tool over HTTP — InputRequiredResult, then the retry completes" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "deploy", .description = "d", .input_schema = "{\"type\":\"object\"}", .handler = askingTool });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    const hdrs = "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: deploy\r\n";
    const meta_elicit =
        \\"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{}}}
    ;
    var buf: [8192]u8 = undefined;
    const first = runWire(&r, postHeaders(hdrs, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"deploy\"," ++ meta_elicit ++ "}}"), &buf);
    try testing.expect(std.mem.startsWith(u8, first, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, bodyOf(first), "\"resultType\":\"input_required\"") != null);
    try testing.expect(std.mem.find(u8, bodyOf(first), "\"branch\":{\"method\":\"elicitation/create\"") != null);

    var buf2: [8192]u8 = undefined;
    const second = runWire(&r, postHeaders(hdrs, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"deploy\"," ++ meta_elicit ++
        ",\"inputResponses\":{\"branch\":{\"action\":\"accept\",\"content\":{\"branch\":\"main\"}}}}}"), &buf2);
    try testing.expect(std.mem.find(u8, bodyOf(second), "deploying main") != null);
    try testing.expect(std.mem.find(u8, bodyOf(second), "\"resultType\":\"complete\"") != null);
}

test "2026-07-28: Mcp-Param headers are checked against the tool's x-mcp-header schema over HTTP" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{
        .name = "execute_sql",
        .description = "Execute SQL on Google Cloud Spanner",
        .input_schema =
        \\{"type":"object","properties":{"region":{"type":"string","description":"The region to execute the query in","x-mcp-header":"Region"},"query":{"type":"string","description":"The SQL query to execute"}},"required":["region","query"]}
        ,
        .handler = echoTool,
    });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    // streamable-http.mdx "Resulting HTTP request", body compacted.
    const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{" ++ modern_meta ++ ",\"name\":\"execute_sql\",\"arguments\":{\"region\":\"us-west1\",\"query\":\"SELECT * FROM users\"}}}";
    const base = "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: execute_sql\r\n";
    var buf: [8192]u8 = undefined;
    const ok = runWire(&r, postHeaders(base ++ "Mcp-Param-Region: us-west1\r\n", body), &buf);
    try testing.expect(std.mem.startsWith(u8, ok, "HTTP/1.1 200"));
    var buf2: [8192]u8 = undefined;
    const missing = runWire(&r, postHeaders(base, body), &buf2);
    try testing.expect(std.mem.startsWith(u8, missing, "HTTP/1.1 400"));
    try testing.expect(std.mem.find(u8, bodyOf(missing), "Mcp-Param-Region") != null);
}

test "the session era is untouched: an initialize-era POST under a session-revision header keeps its old reply" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    const got = runWire(&r, postHeaders("MCP-Protocol-Version: 2025-11-25\r\n", list_body), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, bodyOf(got), "resultType") == null);
    try testing.expect(std.mem.find(u8, bodyOf(got), "\"name\":\"echo\"") != null);
}

// ── deterministic fuzz driver (MCP_HTTP_FUZZ, added 2026-10-10) ─────────────

const fz = @import("fuzz_test.zig");
const testkit = @import("testkit");

const PreMark = fz.Marker(enum { initialize, not_initialize, correlatable, not_correlatable, damaged });

pub fn fuzzPreParse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [1 + jsonrpc_buf_len]u8 = undefined;
    var n: usize = 0;
    var damaged = false;
    if (S == fz.fuzz_driver.Rng and src.value(bool)) {
        // A corpus entry (frames carry a little-endian u32 length header) with
        // 0-3 octets damaged and maybe truncated.
        const entry = jsonrpc_corpus[src.index(jsonrpc_corpus.len)];
        const flen = std.mem.readInt(u32, entry[0..4], .little);
        const frame = entry[4..][0..@min(flen, entry.len - 4)];
        n = fz.damage(src, &raw, frame);
        damaged = true;
    } else n = src.slice(&raw);
    var buf: [jsonrpc_buf_len]u8 = undefined;
    const body = buildJsonRpcish(raw[0..n], &buf);
    if (damaged) PreMark.mark(.damaged);
    if (isInitialize(gpa, body)) PreMark.mark(.initialize) else PreMark.mark(.not_initialize);
    if (correlatableResponse(gpa, body)) PreMark.mark(.correlatable) else PreMark.mark(.not_correlatable);
}

fn fuzzPreParseSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzPreParse(std.testing.Smith, smith, std.testing.allocator);
}

test "fuzz: the pre-parse scanners, driver harness" {
    try std.testing.fuzz({}, fuzzPreParseSmith, .{});
}

test "fuzz driver: MCP_HTTP_FUZZ (pre-parse)" {
    try fz.fuzz_driver.run(fuzzPreParse, .{ .prefix = "MCP_HTTP_FUZZ", .name = "mcp-http-pre-parse" });
}

test "fuzz harness: pre-parse, 500 seeds, reaches every outcome" {
    try PreMark.reach(fuzzPreParse, "mcp-http-pre-parse", 500);
}

// ── fuzz: topLevelId against std.json ───────────────────────────────────────
//
// `topLevelId` decides which request id a client's disconnect cancels. The
// oracle is the authoritative parse (`std.json.Value`): on every body it
// accepts, the scanner must find the same id (a string or an integer; anything
// else is null) — the scanner's documented limits aside (a top-level key past
// 64 bytes, an id past 256).

const IdMark = fz.Marker(enum { int_id, string_id, no_id, duplicate_id, nested_decoy, escaped_key, limit, malformed, damaged });

/// What the generator put in the body that the scanner is allowed to refuse.
const IdGen = struct {
    limit: bool = false,
    ids: u32 = 0,
    decoy: bool = false,
    escaped: bool = false,
};

fn genIdBody(seed: []const u8, buf: []u8, info: *IdGen) []const u8 {
    if (seed.len == 0) return buf[0..0];
    if (seed[0] == 0) {
        const n = @min(seed.len - 1, buf.len);
        @memcpy(buf[0..n], seed[1..][0..n]);
        info.limit = n > 256; // a verbatim body may hold a token past the limits
        return buf[0..n];
    }
    var script: fuzzseed.Cursor = .{ .bytes = seed[1..] };
    var w: std.Io.Writer = .fixed(buf);
    w.writeByte('{') catch return w.buffered();
    const members = script.ranged(0, 5);
    var k: u32 = 0;
    while (k < members) : (k += 1) {
        if (k != 0) w.writeByte(',') catch break;
        const key_kind = script.ranged(0, 7);
        var is_id = false;
        switch (key_kind) {
            0, 1, 2 => {
                w.writeAll("\"id\":") catch break;
                is_id = true;
            },
            3 => {
                w.writeAll("\"\\u0069d\":") catch break;
                is_id = true;
                info.escaped = true;
            },
            4 => w.writeAll("\"params\":") catch break,
            5 => w.writeAll("\"method\":") catch break,
            6 => w.writeAll("\"i\":") catch break,
            else => {
                // A top-level key past the scanner's 64-byte limit.
                w.writeByte('"') catch break;
                for (0..70) |_| w.writeByte('k') catch break;
                w.writeAll("\":") catch break;
                info.limit = true;
            },
        }
        if (is_id) info.ids += 1;
        switch (script.ranged(0, 11)) {
            0 => w.print("{d}", .{@as(i16, @bitCast(script.word()))}) catch break,
            1 => w.print("{d}", .{@as(i64, @bitCast((@as(u64, script.word()) << 48) | (@as(u64, script.word()) << 32) | (@as(u64, script.word()) << 16) | script.word()))}) catch break,
            2 => w.writeAll("123456789012345678901234567890") catch break, // past i64
            3 => w.writeAll("1.5") catch break,
            4 => w.writeAll("1e2") catch break,
            5 => w.writeAll("\"abc\"") catch break,
            6 => w.writeAll("\"a\\u0041\\n\\\"\\\\\"") catch break,
            7 => {
                w.writeByte('"') catch break;
                for (0..300) |_| w.writeByte('z') catch break;
                w.writeByte('"') catch break;
                if (is_id) info.limit = true;
            },
            8 => w.writeAll(switch (script.ranged(0, 2)) {
                0 => "null",
                1 => "true",
                else => "false",
            }) catch break,
            9 => {
                w.writeAll("{\"id\":9,\"a\":[{\"id\":\"z\"},1],\"b\":{\"id\":null}}") catch break;
                info.decoy = true;
            },
            10 => w.writeAll("[1,{\"id\":3},[]]") catch break,
            else => w.writeAll("{}") catch break,
        }
    }
    w.writeByte('}') catch {};
    return w.buffered();
}

fn sameId(a: std.json.Value, b: std.json.Value) bool {
    return switch (a) {
        .string => |x| b == .string and std.mem.eql(u8, x, b.string),
        .integer => |x| b == .integer and x == b.integer,
        else => false,
    };
}

pub fn fuzzTopLevelId(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [1 + 1024]u8 = undefined;
    var n: usize = 0;
    var damaged = false;
    if (S == fz.fuzz_driver.Rng and src.value(bool)) {
        const entry = id_corpus[src.index(id_corpus.len)];
        const flen = std.mem.readInt(u32, entry[0..4], .little);
        n = fz.damage(src, &raw, entry[4..][0..@min(flen, entry.len - 4)]);
        damaged = true;
    } else n = src.slice(&raw);
    var buf: [2048]u8 = undefined;
    var info: IdGen = .{};
    const body = genIdBody(raw[0..n], &buf, &info);
    if (damaged) IdMark.mark(.damaged);
    if (info.decoy) IdMark.mark(.nested_decoy);
    if (info.escaped) IdMark.mark(.escaped_key);
    if (info.limit) IdMark.mark(.limit);
    if (info.ids > 1) IdMark.mark(.duplicate_id);

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const got = topLevelId(arena_state.allocator(), body);

    const parsed = std.json.parseFromSlice(std.json.Value, gpa, body, .{}) catch {
        IdMark.mark(.malformed); // nothing is promised on a body the parse refuses
        return;
    };
    defer parsed.deinit();
    const want: ?std.json.Value = switch (parsed.value) {
        .object => |o| if (o.get("id")) |v| switch (v) {
            .string, .integer => v,
            else => null,
        } else null,
        else => null,
    };
    if (want) |w| {
        if (w == .string) IdMark.mark(.string_id) else IdMark.mark(.int_id);
    } else IdMark.mark(.no_id);

    if (got) |g| {
        if (want == null or !sameId(g, want.?)) {
            std.debug.print("topLevelId: got {any}, the parse says {any}, body {s}\n", .{ g, want, body });
            return error.IdDisagrees;
        }
    } else if (want != null and !info.limit) {
        std.debug.print("topLevelId: found nothing, the parse says {any}, body {s}\n", .{ want, body });
        return error.IdMissed;
    }
}

const id_corpus = [_][]const u8{
    fuzzseed.seed("\x00" ++ "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\"}"),
    fuzzseed.seed("\x00" ++ "{\"id\":\"x\",\"params\":{\"id\":1}}"),
    fuzzseed.seed("\x00" ++ "{\"id\":1,\"id\":2}"), // the key twice: the parse keeps the last
    fuzzseed.seed("\x00" ++ "{\"i\\u0064\":5}"),
    fuzzseed.seed("\x00" ++ "{\"id\":null,\"id\":3}"),
    fuzzseed.seed("\x00" ++ "{\"id\":4,\"id\":null}"),
    fuzzseed.seed("\x01" ++ "\x03\x00\x01\x00\x00\x02\x00"),
    fuzzseed.seed("\x01" ++ "\x04\x00\x05\x00\x00\x00\x07\x09\x00\x01\x00"),
};

fn fuzzTopLevelIdSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzTopLevelId(std.testing.Smith, smith, std.testing.allocator);
}

test "fuzz: topLevelId against std.json, driver harness" {
    try std.testing.fuzz({}, fuzzTopLevelIdSmith, .{ .corpus = &id_corpus });
}

test "fuzz driver: MCP_HTTP_FUZZ (top-level id)" {
    try fz.fuzz_driver.run(fuzzTopLevelId, .{ .prefix = "MCP_HTTP_FUZZ", .name = "mcp-http-top-level-id" });
}

test "fuzz harness: top-level id, 500 seeds, reaches every outcome" {
    try IdMark.reach(fuzzTopLevelId, "mcp-http-top-level-id", 500);
}

const WireMark = fz.Marker(enum {
    list_ok,
    call_ok,
    notification_accepted,
    get_stream,
    delete_then_gone,
    origin_refused,
    forged_session_refused,
    damaged_request_answered,
    damaged_request_dropped,
    garbage,
});

fn statusOf(got: []const u8) ?u16 {
    if (got.len < 12 or !std.mem.startsWith(u8, got, "HTTP/1.1 ")) return null;
    return std.fmt.parseInt(u16, got[9..12], 10) catch null;
}

const call_body = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"hi\"}}}";
const note_body = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";

pub fn fuzzWire(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    const origins = [_][]const u8{"https://ok.example"};
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions, .allowed_origins = &origins };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var out: [8192]u8 = undefined;
    var rbuf: [1536]u8 = undefined;
    // Two live sessions.
    var sids: [2][32]u8 = undefined;
    for (&sids) |*sid| {
        const init = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
        const hdr = headerValue(init, "Mcp-Session-Id") orelse return error.NoSession;
        if (hdr.len != 32) return error.UnexpectedSessionIdLength;
        @memcpy(sid, hdr);
    }
    if (!(try sessions.push(&sids[0], "{\"n\":1}"))) return error.PushFailed;

    const Kind = enum { list, call, note, get, delete, origin, forged, damaged, garbage };
    var kind: Kind = .garbage;
    if (S == fz.fuzz_driver.Rng) {
        kind = @fromBackingInt(@intCast(src.index(9)));
    }
    var req_buf: [2048]u8 = undefined;
    const sid_a: []const u8 = &sids[0];
    const sid_b: []const u8 = &sids[1];
    switch (kind) {
        .list => {
            const got = runWire(&r, postWithSession(&req_buf, sid_a, list_body), &out);
            if (statusOf(got) != 200 or std.mem.find(u8, bodyOf(got), "echo") == null) return error.ListFailed;
            WireMark.mark(.list_ok);
        },
        .call => {
            const got = runWire(&r, postWithSession(&req_buf, sid_b, call_body), &out);
            if (statusOf(got) != 200 or std.mem.find(u8, got, "\"ok\":true") == null) return error.CallFailed;
            WireMark.mark(.call_ok);
        },
        .note => {
            const got = runWire(&r, postWithSession(&req_buf, sid_a, note_body), &out);
            if (statusOf(got) != 202) return error.NotificationNotAccepted;
            WireMark.mark(.notification_accepted);
        },
        .get => {
            const got = runWire(&r, getWithSession(&req_buf, sid_a, null), &out);
            if (statusOf(got) != 200 or std.mem.find(u8, got, "data: {\"n\":1}") == null) return error.StreamFailed;
            // The other session does not see session A's event.
            const other = runWire(&r, getWithSession(&req_buf, sid_b, null), &out);
            if (std.mem.find(u8, other, "{\"n\":1}") != null) return error.EventLeakedAcrossSessions;
            WireMark.mark(.get_stream);
        },
        .delete => {
            const got = runWire(&r, deleteWithSession(&req_buf, sid_b), &out);
            if (statusOf(got) != 204) return error.DeleteFailed;
            const gone = runWire(&r, postWithSession(&req_buf, sid_b, list_body), &out);
            if (statusOf(gone) != 404) return error.DeletedSessionStillLive;
            const alive = runWire(&r, postWithSession(&req_buf, sid_a, list_body), &out);
            if (statusOf(alive) != 200) return error.DeleteTookTheOtherSession;
            WireMark.mark(.delete_then_gone);
        },
        .origin => {
            const bad = [_][]const u8{ "https://evil.example", "https://ok.example.evil", "null", "" };
            const o = bad[src.index(bad.len)];
            const got = runWire(&r, std.mem.print(&req_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: {s}\r\nMcp-Session-Id: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ o, sid_a, list_body.len, list_body }) catch unreachable, &out);
            if (statusOf(got) != 403) return error.ForeignOriginAccepted;
            WireMark.mark(.origin_refused);
        },
        .forged => {
            // A session id that is neither: one octet of a live id changed.
            var forged: [32]u8 = sids[src.index(2)];
            const at = src.index(forged.len);
            const old = forged[at];
            forged[at] = "0123456789abcdefABCDEFxyz-_ "[src.index(28)];
            if (forged[at] == old) forged[at] = if (old == 'z') 'y' else 'z';
            const verb = src.index(3);
            const got = switch (verb) {
                0 => runWire(&r, postWithSession(&req_buf, &forged, list_body), &out),
                1 => runWire(&r, getWithSession(&req_buf, &forged, null), &out),
                else => runWire(&r, deleteWithSession(&req_buf, &forged), &out),
            };
            if (statusOf(got) != 404) {
                std.debug.print("mcp-http-wire: a session id differing from a live one in one octet got status {?d}\n", .{statusOf(got)});
                return error.ForgedSessionAccepted;
            }
            // ...and both real sessions are still there.
            for (sids) |s| {
                const alive = runWire(&r, postWithSession(&req_buf, &s, list_body), &out);
                if (statusOf(alive) != 200) return error.RealSessionLost;
            }
            WireMark.mark(.forged_session_refused);
        },
        .damaged => {
            var genuine_buf: [1536]u8 = undefined;
            const base = switch (src.index(5)) {
                0 => postWithSession(&genuine_buf, sid_a, list_body),
                1 => postWithSession(&genuine_buf, sid_b, call_body),
                2 => postWithSession(&genuine_buf, "", init_body),
                3 => getWithSession(&genuine_buf, sid_a, "1"),
                else => deleteWithSession(&genuine_buf, sid_b),
            };
            const n = fz.damage(src, &req_buf, base);
            const got = runWire(&r, req_buf[0..n], &out);
            if (got.len == 0) {
                WireMark.mark(.damaged_request_dropped);
            } else {
                // Whatever it answered, it is an HTTP response.
                if (statusOf(got) == null) return error.NotAnHttpResponse;
                WireMark.mark(.damaged_request_answered);
            }
        },
        .garbage => {
            const n = src.slice(&req_buf);
            const got = runWire(&r, req_buf[0..n], &out);
            if (got.len != 0 and statusOf(got) == null) return error.NotAnHttpResponse;
            WireMark.mark(.garbage);
        },
    }
}

fn fuzzWireSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzWire(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}

test "fuzz: HTTP requests, damaged, against two live sessions" {
    try std.testing.fuzz({}, fuzzWireSmith, .{});
}

test "fuzz driver: MCP_HTTP_FUZZ (wire)" {
    try fz.fuzz_driver.run(fuzzWire, .{ .prefix = "MCP_HTTP_FUZZ", .name = "mcp-http-wire", .scale = 2 });
}

test "fuzz harness: wire, 400 seeds, reaches every outcome" {
    try WireMark.reach(fuzzWire, "mcp-http-wire", 400);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// ── boundaries and state left behind (whole-module mutation audit) ─────────

test "405 names the methods the endpoint takes, and a full session table is 429" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var plain = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r1 = router.Router.init(gpa);
    defer r1.deinit();
    try r1.use(plain.middleware());
    var buf: [2048]u8 = undefined;
    const put = runWire(&r1, "PUT /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", &buf);
    try testing.expect(std.mem.startsWith(u8, put, "HTTP/1.1 405"));
    try testing.expectEqualStrings("POST", headerValue(put, "allow").?);

    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    sessions.max_sessions = 1;
    var with = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r2 = router.Router.init(gpa);
    defer r2.deinit();
    try r2.use(with.middleware());
    var buf2: [2048]u8 = undefined;
    const put2 = runWire(&r2, "PUT /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", &buf2);
    try testing.expectEqualStrings("POST, GET, DELETE", headerValue(put2, "allow").?);

    var rbuf: [1024]u8 = undefined;
    var out: [4096]u8 = undefined;
    const first = runWire(&r2, postWithSession(&rbuf, "", init_body), &out);
    try testing.expect(std.mem.startsWith(u8, first, "HTTP/1.1 200"));
    var out2: [4096]u8 = undefined;
    const second = runWire(&r2, postWithSession(&rbuf, "", init_body), &out2);
    try testing.expect(std.mem.startsWith(u8, second, "HTTP/1.1 429"));
}

test "GET: an empty queue is a heartbeat that keeps the session; a closed one ends after it" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var rbuf: [1024]u8 = undefined;
    var out: [8192]u8 = undefined;
    const created = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    const sid_h = headerValue(created, "Mcp-Session-Id").?;
    var sidbuf: [64]u8 = undefined;
    @memcpy(sidbuf[0..sid_h.len], sid_h);
    const sid = sidbuf[0..sid_h.len];

    for (0..2) |_| {
        var o: [8192]u8 = undefined;
        const beat = runWire(&r, getWithSession(&rbuf, sid, null), &o);
        try testing.expect(std.mem.startsWith(u8, beat, "HTTP/1.1 200"));
        try testing.expect(std.mem.find(u8, beat, "keep-alive") != null);
    }
    try testing.expect(sessions.map.contains(sid));
    sessions.close(sid);
    var o3: [8192]u8 = undefined;
    const last = runWire(&r, getWithSession(&rbuf, sid, null), &o3);
    try testing.expect(std.mem.startsWith(u8, last, "HTTP/1.1 200"));
    var o4: [8192]u8 = undefined;
    const gone = runWire(&r, getWithSession(&rbuf, sid, null), &o4);
    try testing.expect(std.mem.startsWith(u8, gone, "HTTP/1.1 404"));
}

test "eviction takes the session idle the longest, and naming a session refreshes it" {
    const gpa = testing.allocator;
    var s = Sessions.init(gpa);
    defer s.deinit();
    s.max_sessions = 30;
    var ids: [30][32]u8 = undefined;
    var tags: [30]u64 = undefined;
    for (&ids, &tags) |*id, *tag| {
        const c = try s.create();
        try testing.expectEqual(@as(usize, 32), c.id.len);
        @memcpy(id, c.id);
        tag.* = c.tag;
    }
    // the very oldest is named again, so the next one in line is the oldest now
    try testing.expectEqual(@as(?u64, tags[0]), s.tagOf(&ids[0]));
    s.max_idle_ns = 0;
    const fresh = try s.create();
    try testing.expectEqual(@as(?u64, tags[1]), fresh.evicted);
    try testing.expect(s.map.contains(&ids[0]));
    try testing.expect(!s.map.contains(&ids[1]));
    try testing.expectEqual(@as(usize, 30), s.map.count());
}

test "an evicted session takes its server-side handshake state with it" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.max_peers = 2;
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    sessions.max_sessions = 1;
    sessions.max_idle_ns = 0;
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var rbuf: [1024]u8 = undefined;
    for (0..3) |_| {
        var out: [4096]u8 = undefined;
        const res = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
        try testing.expect(std.mem.startsWith(u8, res, "HTTP/1.1 200"));
        try testing.expect(std.mem.find(u8, res, "\"error\"") == null);
        try testing.expectEqual(@as(usize, 1), server.peers.items.len);
    }
}

/// A lock that only counts: every take is given back before the next one.
const BalanceLock = struct {
    held: u32 = 0,
    takes: u32 = 0,
    nested: bool = false,
    unbalanced: bool = false,

    fn lock(ctx: ?*anyopaque) void {
        const self: *BalanceLock = @ptrCast(@alignCast(ctx.?));
        if (self.held != 0) self.nested = true;
        self.held += 1;
        self.takes += 1;
    }
    fn unlock(ctx: ?*anyopaque) void {
        const self: *BalanceLock = @ptrCast(@alignCast(ctx.?));
        if (self.held == 0) {
            self.unbalanced = true;
            return;
        }
        self.held -= 1;
    }
    fn iface(self: *BalanceLock) Lock {
        return .{ .ctx = self, .lockFn = lock, .unlockFn = unlock };
    }
    /// Between two requests: nothing held, never taken twice, never given back untaken.
    fn expectIdle(self: *const BalanceLock) !void {
        try testing.expectEqual(@as(u32, 0), self.held);
        try testing.expect(!self.nested);
        try testing.expect(!self.unbalanced);
    }
};

test "a full peer table of the server evicts an idle session, as a full session table does" {
    // `max_peers` (4096) is below `max_sessions` (10,000) by default: that
    // many abandoned sessions filled the server's table and never this one,
    // so no session was ever evicted and every later `initialize`, from
    // anyone, was answered "too many peers" until the process restarted.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.max_peers = 2;
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    sessions.max_sessions = 10;
    sessions.max_idle_ns = 0;
    // The question to the server is asked under the transport's lock, which
    // is taken and given back around it: the dispatch that follows takes it again.
    var balance: BalanceLock = .{};
    var transport = Transport{ .gpa = gpa, .server = &server, .sessions = &sessions, .lock = balance.iface() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var rbuf: [1024]u8 = undefined;
    for (0..5) |_| {
        const before = balance.takes;
        var out: [4096]u8 = undefined;
        const res = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
        try testing.expect(std.mem.startsWith(u8, res, "HTTP/1.1 200"));
        try testing.expect(std.mem.find(u8, res, "\"error\"") == null);
        try testing.expect(std.ascii.findIgnoreCase(res, "mcp-session-id:") != null);
        try testing.expect(server.peers.items.len <= 2);
        try testing.expect(sessions.map.count() <= 2);
        try balance.expectIdle();
        try testing.expect(balance.takes >= before + 2); // the question, then the dispatch
    }
    try testing.expectEqual(@as(usize, 2), sessions.map.count());

    // No idle session to give up (they are all inside their idle time): refused
    // with a 429, and nothing is taken from a client that is still there.
    sessions.max_idle_ns = std.time.ns_per_hour;
    var out: [4096]u8 = undefined;
    const res = runWire(&r, postWithSession(&rbuf, "", init_body), &out);
    try testing.expect(std.mem.startsWith(u8, res, "HTTP/1.1 429"));
    try testing.expectEqual(@as(usize, 2), sessions.map.count());
    try testing.expectEqual(@as(usize, 2), server.peers.items.len);
    try balance.expectIdle();
}

test "correlatableResponse: the last id wins, as the parser reads it" {
    const gpa = testing.allocator;
    try testing.expect(correlatableResponse(gpa, "{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"id\":7,\"result\":{}}"));
}

test "2026-07-28: a notification is 202 with no body, whichever Accept it sends" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const body = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1," ++ modern_meta ++ "}}";
    const hdr = "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: notifications/cancelled\r\n";
    var buf: [4096]u8 = undefined;
    const sse = runWire(&r, postHeaders("Accept: application/json, text/event-stream\r\n" ++ hdr, body), &buf);
    try testing.expect(std.mem.startsWith(u8, sse, "HTTP/1.1 202"));
    try testing.expectEqualStrings("", bodyOf(sse));
    var buf2: [4096]u8 = undefined;
    const json = runWire(&r, postHeaders("Accept: application/json\r\n" ++ hdr, body), &buf2);
    try testing.expect(std.mem.startsWith(u8, json, "HTTP/1.1 202"));
    try testing.expectEqualStrings("", bodyOf(json));
}

const q_filler: [6000]u8 = @splat('Q');

test "SSE: a response larger than the stream buffer arrives once, byte for byte" {
    const gpa = testing.allocator;
    var server = try buildOracleServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [16384]u8 = undefined;
    const got = runWire(&r, postHeaders("Accept: text/event-stream\r\n", "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"" ++ &q_filler ++ "\"}}}"), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    // the tool result carries the text twice (`content` and `structuredContent`)
    try testing.expectEqual(@as(usize, 12000), std.mem.count(u8, got, "Q"));
}

test "a POST whose body ends before its Content-Length is a 400" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [2048]u8 = undefined;
    const got = runWire(&r, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{\"a\"", &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 400"));
}

// ── held listens and cancellation over a real socket ───────────────────────

test "Transport.lock has no default: a transport without a lock has to say so" {
    const info = @typeInfo(Transport).@"struct";
    inline for (info.field_names, info.field_attrs) |name, attrs| {
        if (comptime std.mem.eql(u8, name, "lock")) {
            try testing.expect(attrs.default_value_ptr == null);
            break;
        }
    } else return error.NoLockField;
}

test "IoLock keeps every other thread out between acquire and release" {
    const Shared = struct {
        mu: IoLock = .{ .io = testing.io },
        inside: std.atomic.Value(u32) = .init(0),
        overlaps: std.atomic.Value(u32) = .init(0),
        total: u32 = 0,

        fn work(s: *@This()) void {
            const lock = s.mu.lock();
            for (0..200) |_| {
                lock.acquire();
                defer lock.release();
                if (s.inside.fetchAdd(1, .seq_cst) != 0) _ = s.overlaps.fetchAdd(1, .seq_cst);
                const before = s.total;
                std.Thread.yield() catch {};
                s.total = before + 1;
                _ = s.inside.fetchSub(1, .seq_cst);
            }
        }
    };
    var s: Shared = .{};
    // Held through the seam: the mutex itself is taken, and free again after.
    const lock = s.mu.lock();
    lock.acquire();
    try testing.expect(!s.mu.mutex.tryLock());
    lock.release();
    try testing.expect(s.mu.mutex.tryLock());
    s.mu.mutex.unlock(testing.io);

    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |t| t.join();
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, Shared.work, .{&s});
        started += 1;
    }
    for (threads[0..started]) |t| t.join();
    started = 0;
    try testing.expectEqual(@as(u32, 0), s.overlaps.load(.seq_cst));
    try testing.expectEqual(@as(u32, 4 * 200), s.total);
}

fn sleepMs(io: std.Io, ms: u32) void {
    const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake };
    d.sleep(io) catch {};
}

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

/// A real `http.Server` (threads) in front of a router with the transport.
const Live = struct {
    threaded: std.Io.Threaded,
    server: http.Server,
    thread: std.Thread,

    fn start(self: *Live, r: *router.Router) !bool {
        self.threaded = std.Io.Threaded.init(testing.allocator, .{});
        self.server = http.Server.init(self.threaded.io(), testing.allocator, .{ .handler = r.handler(), .context = r });
        self.server.bind() catch {
            self.server.deinit();
            self.threaded.deinit();
            return false;
        };
        self.thread = try std.Thread.spawn(.{}, serveWrap, .{&self.server});
        return true;
    }

    fn io(self: *Live) std.Io {
        return self.threaded.io();
    }

    fn connect(self: *Live) !std.Io.net.Stream {
        return self.server.boundAddress().connect(self.io(), .{ .mode = .stream });
    }

    fn stop(self: *Live) void {
        self.server.close();
        self.server.shutdown();
        self.thread.join();
        self.server.deinit();
        self.threaded.deinit();
    }
};

fn sendAll(io: std.Io, stream: std.Io.net.Stream, bytes: []const u8) !void {
    var wbuf: [256]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    try sw.interface.writeAll(bytes);
    try sw.interface.flush();
}

fn readToEnd(io: std.Io, stream: std.Io.net.Stream, buf: []u8) []const u8 {
    var rbuf: [256]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var w: std.Io.Writer = .fixed(buf);
    _ = sr.interface.streamRemaining(&w) catch {};
    return w.buffered();
}

fn waitFor(io: std.Io, ctx: anytype, comptime ready: fn (@TypeOf(ctx)) bool) !void {
    var waited: u32 = 0;
    while (!ready(ctx)) : (waited += 2) {
        if (waited > 5000) return error.ConditionNeverHeld;
        sleepMs(io, 2);
    }
}

fn oneListen(l: *Listens) bool {
    return l.count() == 1;
}

fn noListen(l: *Listens) bool {
    return l.count() == 0;
}

const listen_wire = postHeaders("Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: subscriptions/listen\r\n", "{\"jsonrpc\":\"2.0\",\"id\":\"listen-1\",\"method\":\"subscriptions/listen\",\"params\":{" ++ modern_meta ++ ",\"notifications\":{\"toolsListChanged\":true,\"resourceSubscriptions\":[\"file:///a\"]}}}");

test "held listen: notifications pushed from another thread stream live, finishAll ends with the graceful close" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();

    const stream = try live.connect();
    defer stream.close(io);
    try sendAll(io, stream, listen_wire);
    try waitFor(io, &listens, oneListen);

    transport.lock.acquire();
    const n1 = server.notifyListChanged(transport.pushSink(), .tools);
    const n2 = server.notifyListChanged(transport.pushSink(), .prompts); // not asked for
    const n3 = server.notifyResourceUpdated(transport.pushSink(), "file:///a");
    transport.lock.release();
    try testing.expectEqual(@as(usize, 1), n1);
    try testing.expectEqual(@as(usize, 0), n2);
    try testing.expectEqual(@as(usize, 1), n3);
    listens.finishAll();

    var buf: [8192]u8 = undefined;
    const got = readToEnd(io, stream, &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    const ack = std.mem.find(u8, got, "notifications/subscriptions/acknowledged").?;
    const tools = std.mem.find(u8, got, "notifications/tools/list_changed").?;
    const res = std.mem.find(u8, got, "notifications/resources/updated").?;
    const done = std.mem.find(u8, got, "\"id\":\"listen-1\",\"result\"").?;
    try testing.expect(ack < tools and tools < res and res < done);
    try testing.expect(std.mem.find(u8, got, "/subscriptionId\":\"listen-1\"") != null);
    try testing.expect(std.mem.endsWith(u8, got, "0\r\n\r\n"));
    try waitFor(io, &listens, noListen);
    // The listen's peer is forgotten: nothing is left to notify.
    transport.lock.acquire();
    const after = server.notifyListChanged(transport.pushSink(), .tools);
    transport.lock.release();
    try testing.expectEqual(@as(usize, 0), after);
}

fn twoListens(l: *Listens) bool {
    return l.count() == 2;
}

test "held listen: two listens on one server each get only what they asked for" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();

    const wire_b = postHeaders("Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: subscriptions/listen\r\n", "{\"jsonrpc\":\"2.0\",\"id\":\"listen-2\",\"method\":\"subscriptions/listen\",\"params\":{" ++ modern_meta ++ ",\"notifications\":{\"resourceSubscriptions\":[\"file:///b\"]}}}");
    const a = try live.connect();
    defer a.close(io);
    try sendAll(io, a, listen_wire);
    try waitFor(io, &listens, oneListen);
    const b = try live.connect();
    defer b.close(io);
    try sendAll(io, b, wire_b);
    try waitFor(io, &listens, twoListens);

    transport.lock.acquire();
    const n = server.notifyResourceUpdated(transport.pushSink(), "file:///b");
    transport.lock.release();
    try testing.expectEqual(@as(usize, 1), n);
    listens.finishAll();

    var abuf: [8192]u8 = undefined;
    const got_a = readToEnd(io, a, &abuf);
    var bbuf: [8192]u8 = undefined;
    const got_b = readToEnd(io, b, &bbuf);
    try testing.expect(std.mem.find(u8, got_a, "notifications/resources/updated") == null);
    try testing.expect(std.mem.find(u8, got_b, "notifications/resources/updated") != null);
    try testing.expect(std.mem.find(u8, got_b, "\"id\":\"listen-2\",\"result\"") != null);
    try testing.expect(std.mem.find(u8, got_a, "\"id\":\"listen-1\",\"result\"") != null);
    try waitFor(io, &listens, noListen);
}

test "held listen: the client closing ends it and drops the subscription" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();

    const stream = try live.connect();
    try sendAll(io, stream, listen_wire);
    try waitFor(io, &listens, oneListen);
    stream.close(io);
    try waitFor(io, &listens, noListen);
    transport.lock.acquire();
    const n = server.notifyListChanged(transport.pushSink(), .tools);
    transport.lock.release();
    try testing.expectEqual(@as(usize, 0), n);
}

test "held listen: without Transport.listens the listen is acknowledged and closed, as before" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    const got = runWire(&r, listen_wire, &buf);
    try testing.expect(std.mem.find(u8, got, "notifications/subscriptions/acknowledged") != null);
    try testing.expect(std.mem.find(u8, got, "\"id\":\"listen-1\",\"result\"") != null);
    try testing.expect(std.mem.endsWith(u8, got, "0\r\n\r\n"));
}

var slow_started: std.atomic.Value(bool) = .init(false);
var slow_saw_cancel: std.atomic.Value(bool) = .init(false);

fn slowTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    slow_started.store(true, .release);
    var spins: u32 = 0;
    while (!call.cancelled() and spins < 5000) : (spins += 1) {
        // ~5 s at most; the cancellation ends it long before.
        var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = std.time.ns_per_ms };
        _ = std.os.linux.nanosleep(&ts, null);
    }
    slow_saw_cancel.store(call.cancelled(), .release);
    call.write("{\"ok\":true}");
    return false;
}

fn slowStarted(_: void) bool {
    return slow_started.load(.acquire);
}

test "2026-07-28: closing the connection of a running tools/call cancels it (ToolCall.cancelled)" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "slow", .description = "waits for cancellation", .input_schema = "{\"type\":\"object\"}", .handler = slowTool });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();

    for ([_][]const u8{ "", "Accept: application/json, text/event-stream\r\n" }) |accept| {
        slow_started.store(false, .release);
        slow_saw_cancel.store(false, .release);
        var wire_buf: [1024]u8 = undefined;
        const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\",\"arguments\":{}," ++ modern_meta ++ "}}";
        const wire = try std.mem.print(&wire_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n{s}MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: slow\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ accept, body.len, body });
        const stream = try live.connect();
        try sendAll(io, stream, wire);
        try waitFor(io, {}, slowStarted);
        stream.close(io);
        var waited: u32 = 0;
        while (!slow_saw_cancel.load(.acquire) and waited < 4000) : (waited += 2) sleepMs(io, 2);
        try testing.expect(slow_saw_cancel.load(.acquire));
    }
}

test "2026-07-28: a client that left while its tools/call waited for the transport lock never runs the call" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "slow", .description = "waits for cancellation", .input_schema = "{\"type\":\"object\"}", .handler = slowTool });
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();

    for ([_][]const u8{ "", "Accept: application/json, text/event-stream\r\n" }) |accept| {
        slow_started.store(false, .release);
        slow_saw_cancel.store(false, .release);
        var wire_buf: [1024]u8 = undefined;
        const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\",\"arguments\":{}," ++ modern_meta ++ "}}";
        const wire = try std.mem.print(&wire_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n{s}MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: slow\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ accept, body.len, body });
        // Another call holds the transport: the request waits for the lock
        // with its watch already running, and the client leaves meanwhile.
        transport.lock.acquire();
        const stream = try live.connect();
        try sendAll(io, stream, wire);
        sleepMs(io, 150);
        stream.close(io);
        sleepMs(io, 150); // the watch fires; no call is in flight to cancel yet
        transport.lock.release();
        sleepMs(io, 400);
        try testing.expect(!slow_started.load(.acquire));
    }
}

test "2026-07-28: a chunked tools/call body is still watched (cancellation reaches the running call)" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "slow", .description = "waits for cancellation", .input_schema = "{\"type\":\"object\"}", .handler = slowTool });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();

    slow_started.store(false, .release);
    slow_saw_cancel.store(false, .release);
    var wire_buf: [1024]u8 = undefined;
    const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\",\"arguments\":{}," ++ modern_meta ++ "}}";
    const wire = try std.mem.print(&wire_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: slow\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{x}\r\n{s}\r\n0\r\n\r\n", .{ body.len, body });
    const stream = try live.connect();
    try sendAll(io, stream, wire);
    try waitFor(io, {}, slowStarted);
    stream.close(io);
    var waited: u32 = 0;
    while (!slow_saw_cancel.load(.acquire) and waited < 4000) : (waited += 2) sleepMs(io, 2);
    try testing.expect(slow_saw_cancel.load(.acquire));
}

test "topLevelId: string and integer ids, nothing else" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try testing.expectEqual(@as(i64, 7), topLevelId(a, "{\"params\":{\"id\":1},\"id\":7}").?.integer);
    try testing.expectEqualStrings("x", topLevelId(a, "{\"id\":\"x\"}").?.string);
    try testing.expect(topLevelId(a, "{\"id\":1.5}") == null);
    try testing.expect(topLevelId(a, "{\"id\":null}") == null);
    try testing.expect(topLevelId(a, "{\"a\":}") == null);
    try testing.expect(topLevelId(a, "[1]") == null);
}

// ── the held session GET stream ─────────────────────────────────────────────

/// `Connection: close`: the tests read to the end of the connection, which a
/// server keeps open after an ended response until its read timeout (10 s).
fn getWire(buf: []u8, sid: []const u8, last_event_id: ?u64) []const u8 {
    if (last_event_id) |n| return std.mem.print(buf, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\nLast-Event-ID: {d}\r\nConnection: close\r\n\r\n", .{ sid, n }) catch unreachable;
    return std.mem.print(buf, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\nConnection: close\r\n\r\n", .{sid}) catch unreachable;
}

const HeldGetRig = struct {
    server: mcp.Server,
    sessions: Sessions,
    mu: IoLock = .{ .io = testing.io },
    transport: Transport = undefined,
    r: router.Router = undefined,
    live: Live = undefined,

    fn start(rig: *HeldGetRig, gpa: std.mem.Allocator, hold_get: bool) !bool {
        rig.server = try buildServer(gpa);
        rig.sessions = Sessions.init(gpa);
        rig.mu = .{ .io = testing.io };
        rig.transport = .{ .gpa = gpa, .server = &rig.server, .sessions = &rig.sessions, .lock = rig.mu.lock(), .hold_get = hold_get };
        rig.r = router.Router.init(gpa);
        try rig.r.use(rig.transport.middleware());
        if (!try rig.live.start(&rig.r)) {
            rig.deinit();
            return false;
        }
        return true;
    }

    fn stop(rig: *HeldGetRig) void {
        rig.live.stop();
        rig.deinit();
    }

    fn deinit(rig: *HeldGetRig) void {
        rig.r.deinit();
        rig.sessions.deinit();
        rig.server.deinit();
    }
};

const HeldProbe = struct { s: *Sessions, sid: []const u8, want: bool };

fn heldIs(p: HeldProbe) bool {
    return (p.s.heldNow(p.sid) orelse false) == p.want;
}

test "held GET: a message pushed to the session reaches the open stream, then Sessions.close ends it" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, true)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    const created = try rig.sessions.create();
    var wbuf: [256]u8 = undefined;
    const stream = try rig.live.connect();
    defer stream.close(io);
    try sendAll(io, stream, getWire(&wbuf, created.id, null));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);
    // Still open well after the head (a drain-and-close would have ended).
    sleepMs(io, 150);
    try testing.expect(rig.sessions.heldNow(created.id).?);

    try testing.expect(try rig.sessions.push(created.id, "{\"n\":1}"));
    try testing.expect(try rig.sessions.pushTag(created.tag, "{\"n\":2}"));
    rig.sessions.close(created.id);

    var buf: [4096]u8 = undefined;
    const got = readToEnd(io, stream, &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "text/event-stream") != null);
    const one = std.mem.find(u8, got, "id: 1\ndata: {\"n\":1}\n\n").?;
    const two = std.mem.find(u8, got, "id: 2\ndata: {\"n\":2}\n\n").?;
    try testing.expect(one < two);
    try testing.expect(std.mem.endsWith(u8, got, "0\r\n\r\n"));
}

test "held GET: Last-Event-ID replays what is newer, then the stream goes live" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, true)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    const created = try rig.sessions.create();
    for ([_][]const u8{ "{\"n\":1}", "{\"n\":2}", "{\"n\":3}" }) |m| _ = try rig.sessions.push(created.id, m);
    var wbuf: [256]u8 = undefined;
    const stream = try rig.live.connect();
    defer stream.close(io);
    try sendAll(io, stream, getWire(&wbuf, created.id, 1));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);
    _ = try rig.sessions.push(created.id, "{\"n\":4}");
    rig.sessions.close(created.id);
    var buf: [4096]u8 = undefined;
    const got = readToEnd(io, stream, &buf);
    try testing.expect(std.mem.find(u8, got, "{\"n\":1}") == null);
    const two = std.mem.find(u8, got, "id: 2\n").?;
    const three = std.mem.find(u8, got, "id: 3\n").?;
    const four = std.mem.find(u8, got, "id: 4\ndata: {\"n\":4}").?;
    try testing.expect(two < three and three < four);
}

test "held GET: a second GET on the session is 409; after the first one leaves a new one is held" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, true)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    const created = try rig.sessions.create();
    var wbuf: [256]u8 = undefined;
    const first = try rig.live.connect();
    try sendAll(io, first, getWire(&wbuf, created.id, null));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);

    const second = try rig.live.connect();
    defer second.close(io);
    try sendAll(io, second, getWire(&wbuf, created.id, null));
    var buf: [2048]u8 = undefined;
    const got = readToEnd(io, second, &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 409"));
    try testing.expect(std.mem.find(u8, got, "Only one SSE stream is allowed per session") != null);

    first.close(io);
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = false }, heldIs);
    const third = try rig.live.connect();
    defer third.close(io);
    try sendAll(io, third, getWire(&wbuf, created.id, null));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);
}

test "held GET: DELETE ends the open stream and the session is gone" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, true)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    const created = try rig.sessions.create();
    var wbuf: [256]u8 = undefined;
    const stream = try rig.live.connect();
    defer stream.close(io);
    try sendAll(io, stream, getWire(&wbuf, created.id, null));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);

    const del = try rig.live.connect();
    defer del.close(io);
    const dwire = try std.mem.print(&wbuf, "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\nConnection: close\r\n\r\n", .{created.id});
    try sendAll(io, del, dwire);
    var dbuf: [512]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, readToEnd(io, del, &dbuf), "HTTP/1.1 204"));

    var buf: [2048]u8 = undefined;
    const got = readToEnd(io, stream, &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.endsWith(u8, got, "0\r\n\r\n"));
    try testing.expect(rig.sessions.heldNow(created.id) == null);
}

test "held GET: hold_get = false drains and closes as before" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, false)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    const created = try rig.sessions.create();
    _ = try rig.sessions.push(created.id, "{\"n\":1}");
    var wbuf: [256]u8 = undefined;
    const stream = try rig.live.connect();
    defer stream.close(io);
    try sendAll(io, stream, getWire(&wbuf, created.id, null));
    var buf: [2048]u8 = undefined;
    const got = readToEnd(io, stream, &buf); // returns: the response ended by itself
    try testing.expect(std.mem.find(u8, got, "id: 1\ndata: {\"n\":1}") != null);
    try testing.expect(rig.sessions.heldNow(created.id).? == false);
}

test "Sessions: replay_depth 0 keeps no buffer and does not index an empty list (sweep HS-3)" {
    var sessions = Sessions.init(testing.allocator);
    defer sessions.deinit();
    sessions.replay_depth = 0;
    const c = try sessions.create();
    try testing.expect(try sessions.push(c.id, "{\"n\":1}"));
    try testing.expect(try sessions.pushTag(c.tag, "{\"n\":2}"));
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var batch: std.ArrayList(Sessions.StoredEvent) = .empty;
    _ = (try sessions.drainAfter(c.id, 0, arena_state.allocator(), &batch)).?;
    try testing.expectEqual(@as(usize, 0), batch.items.len);
}

test "Sessions: the tag index follows create, destroy and eviction (sweep HS-5)" {
    var sessions = Sessions.init(testing.allocator);
    defer sessions.deinit();
    sessions.max_sessions = 2;
    sessions.max_idle_ns = 0; // anything may be evicted
    const a = try sessions.create();
    const b = try sessions.create();
    try testing.expect(sessions.hasTag(a.tag) and sessions.hasTag(b.tag));
    try testing.expect(try sessions.pushTag(b.tag, "x"));
    try testing.expect(!try sessions.pushTag(b.tag +% 1000, "x"));
    try testing.expectEqual(@as(?u64, b.tag), sessions.destroy(b.id));
    try testing.expect(!sessions.hasTag(b.tag));
    try testing.expect(!try sessions.pushTag(b.tag, "x"));
    const c = try sessions.create(); // table has room again
    const d = try sessions.create(); // full: the idlest (a) is evicted
    try testing.expectEqual(@as(?u64, a.tag), d.evicted);
    try testing.expect(!sessions.hasTag(a.tag));
    try testing.expect(sessions.hasTag(c.tag) and sessions.hasTag(d.tag));
}

// ── authorization (auth.zig) over the wire ──────────────────────────────────

const auth_scopes = [_][]const u8{ "mcp:read", "mcp:tools" };

fn authTestVerify(_: ?*anyopaque, _: std.mem.Allocator, token: []const u8) error{ OutOfMemory, VerifierFailed }!auth.Verdict {
    if (std.mem.eql(u8, token, "good")) return .{ .ok = .{ .client_id = "cli-9", .scopes = &auth_scopes, .expires_at = std.math.maxInt(i64), .resource = "https://mcp.example/mcp" } };
    if (std.mem.eql(u8, token, "readonly")) return .{ .ok = .{ .client_id = "ro", .scopes = auth_scopes[0..1], .expires_at = std.math.maxInt(i64), .resource = "https://mcp.example/mcp" } };
    if (std.mem.eql(u8, token, "boom")) return error.VerifierFailed;
    return .{ .invalid = "Unknown token" };
}

fn toolsNeedToolsScope(_: ?*anyopaque, op: auth.Operation) []const []const u8 {
    if (std.mem.eql(u8, op.method, "tools/call")) return auth_scopes[1..2];
    return &.{};
}

fn whoAmITool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    call.write(if (call.auth) |a| a.client_id else "anonymous");
    return false;
}

fn buildAuthServer(gpa: std.mem.Allocator) !mcp.Server {
    var server = try buildServer(gpa);
    errdefer server.deinit();
    try server.addTool(.{ .name = "whoami", .description = "who", .input_schema = "{\"type\":\"object\"}", .handler = whoAmITool });
    return server;
}

const auth_as = [_][]const u8{"https://auth.example"};
const test_mcp_auth: auth.Auth = .{
    .verify = authTestVerify,
    .resource_metadata_url = "https://mcp.example/.well-known/oauth-protected-resource/mcp",
    .metadata = .{ .resource = "https://mcp.example/mcp", .authorization_servers = &auth_as, .scopes_supported = &auth_scopes },
    .required_scopes = auth_scopes[0..1],
    .expected_resource = "https://mcp.example/mcp",
    .scope_for = toolsNeedToolsScope,
};

fn postAuth(comptime authz: []const u8, comptime json: []const u8) []const u8 {
    return std.fmt.comptimePrint(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ authz, json.len, json },
    );
}

test "auth: RFC 9728 document, 401 challenges, 403 scopes, handlers see the token's AuthInfo" {
    const gpa = testing.allocator;
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .auth = &test_mcp_auth };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const meta_url = "resource_metadata=\"https://mcp.example/.well-known/oauth-protected-resource/mcp\"";

    // The metadata document: unauthenticated, path-aware, readable cross-origin.
    var b0: [4096]u8 = undefined;
    const md = runWire(&r, "GET /.well-known/oauth-protected-resource/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", &b0);
    try testing.expectEqual(@as(?u16, 200), statusOf(md));
    try testing.expectEqualStrings("*", headerValue(md, "access-control-allow-origin").?);
    try testing.expectEqualStrings(
        \\{"resource":"https://mcp.example/mcp","authorization_servers":["https://auth.example"],"scopes_supported":["mcp:read","mcp:tools"],"bearer_methods_supported":["header"]}
    , bodyOf(md));
    var b0b: [4096]u8 = undefined;
    const md_post = runWire(&r, post("/.well-known/oauth-protected-resource/mcp", "{}"), &b0b);
    try testing.expectEqual(@as(?u16, 405), statusOf(md_post));

    // No token: 401, the challenge names the metadata and the scope, no error code.
    var b1: [4096]u8 = undefined;
    const none = runWire(&r, post("/mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}"), &b1);
    try testing.expectEqual(@as(?u16, 401), statusOf(none));
    const ch = headerValue(none, "www-authenticate").?;
    try testing.expect(std.mem.startsWith(u8, ch, "Bearer scope=\"mcp:read\", "));
    try testing.expect(std.mem.find(u8, ch, meta_url) != null);
    try testing.expect(std.mem.find(u8, ch, "error=") == null);

    // Unknown token: 401 invalid_token, with the verifier's reason.
    var b2: [4096]u8 = undefined;
    const bad = runWire(&r, postAuth("Bearer nope", "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}"), &b2);
    try testing.expectEqual(@as(?u16, 401), statusOf(bad));
    try testing.expect(std.mem.find(u8, headerValue(bad, "www-authenticate").?, "error=\"invalid_token\", error_description=\"Unknown token\"") != null);
    try testing.expectEqualStrings("{\"error\":\"invalid_token\",\"error_description\":\"Unknown token\"}", bodyOf(bad));

    // A valid token: the list is served and the tool sees who called it.
    var b3: [4096]u8 = undefined;
    const ok = runWire(&r, postAuth("Bearer good", "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}"), &b3);
    try testing.expectEqual(@as(?u16, 200), statusOf(ok));
    try testing.expect(std.mem.find(u8, ok, "cli-9") != null);

    // Per-operation scope: a read-only token may list but not call.
    var b4: [4096]u8 = undefined;
    const ro_list = runWire(&r, postAuth("Bearer readonly", "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}"), &b4);
    try testing.expectEqual(@as(?u16, 200), statusOf(ro_list));
    var b5: [4096]u8 = undefined;
    const ro_call = runWire(&r, postAuth("Bearer readonly", "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}"), &b5);
    try testing.expectEqual(@as(?u16, 403), statusOf(ro_call));
    try testing.expect(std.mem.find(u8, headerValue(ro_call, "www-authenticate").?, "error=\"insufficient_scope\"") != null);
    try testing.expect(std.mem.find(u8, headerValue(ro_call, "www-authenticate").?, "scope=\"mcp:tools\"") != null);

    // A verifier that cannot decide is a 500, never an accepted request.
    var b6: [4096]u8 = undefined;
    const boom = runWire(&r, postAuth("Bearer boom", "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/list\"}"), &b6);
    try testing.expectEqual(@as(?u16, 500), statusOf(boom));

    // Two Authorization fields are refused.
    var b7: [4096]u8 = undefined;
    const two = runWire(&r, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer good\r\nAuthorization: Bearer good\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}", &b7);
    try testing.expectEqual(@as(?u16, 401), statusOf(two));
}

test "auth: scope_for cannot be evaded with long keys or unreadable bodies (sweep HS-2)" {
    const gpa = testing.allocator;
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .auth = &test_mcp_auth };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const out = try gpa.alloc(u8, 32 * 1024);
    defer gpa.free(out);
    const long = try gpa.alloc(u8, 9 * 1024);
    defer gpa.free(long);
    @memset(long, 'k');

    const call = "\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}";
    const bodies = [_][]const u8{
        // 9 KiB key ahead of `method`: the old scan ended there with no operation.
        try std.fmt.allocPrint(gpa, "{{\"{s}\":1,\"jsonrpc\":\"2.0\",\"id\":5,{s}}}", .{ long, call }),
        // The same with the long key inside params.
        try std.fmt.allocPrint(gpa, "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"{s}\":1,\"name\":\"whoami\",\"arguments\":{{}}}}}}", .{long}),
    };
    defer for (bodies) |b| gpa.free(b);
    for (bodies) |b| {
        const req = try std.fmt.allocPrint(gpa, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer readonly\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ b.len, b });
        defer gpa.free(req);
        const got = runWire(&r, req, out);
        try testing.expectEqual(@as(?u16, 403), statusOf(got));
        try testing.expect(std.mem.find(u8, got, ":\"ro\"") == null);
    }

    // A body that is not one JSON object is refused 400 before scope_for or mcp.
    const unreadable = "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\"} trailing";
    const req = try std.fmt.allocPrint(gpa, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer readonly\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ unreadable.len, unreadable });
    defer gpa.free(req);
    const got = runWire(&r, req, out);
    try testing.expectEqual(@as(?u16, 400), statusOf(got));
    try testing.expectEqualStrings("{\"error\":\"invalid_request\",\"error_description\":\"Unreadable request body\"}", bodyOf(got));

    // A repeated `method` never runs the tool the scan did not see: the scan
    // reads the last one, and `mcp` refuses the repeat outright.
    const dup = "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"method\":\"tools/list\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}";
    const req2 = try std.fmt.allocPrint(gpa, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer readonly\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ dup.len, dup });
    defer gpa.free(req2);
    const got2 = runWire(&r, req2, out);
    try testing.expect(std.mem.find(u8, got2, ":\"ro\"") == null);
    try testing.expect(std.mem.find(u8, got2, "-32700") != null); // mcp's parse refuses the repeated key
}

test "auth: GET and DELETE of a session endpoint are gated too" {
    const gpa = testing.allocator;
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions, .auth = &test_mcp_auth };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var b1: [4096]u8 = undefined;
    try testing.expectEqual(@as(?u16, 401), statusOf(runWire(&r, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: x\r\nConnection: close\r\n\r\n", &b1)));
    var b2: [4096]u8 = undefined;
    try testing.expectEqual(@as(?u16, 401), statusOf(runWire(&r, "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: x\r\nConnection: close\r\n\r\n", &b2)));
    var b3: [4096]u8 = undefined;
    try testing.expectEqual(@as(?u16, 404), statusOf(runWire(&r, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer good\r\nMcp-Session-Id: x\r\nConnection: close\r\n\r\n", &b3)));
}

test "host_guard: listed names (any case, any port), IP literals and localhost served, other names 403" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    const names = [_][]const u8{"mcp.example"};
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .host_guard = .{ .allowed = &names } };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
    const cases = [_]struct { []const u8, u16 }{
        .{ "Host: MCP.example:7717\r\n", 200 },
        .{ "Host: mcp.example\r\n", 200 },
        .{ "Host: 127.0.0.1:7717\r\n", 200 },
        .{ "Host: localhost:1\r\n", 200 },
        .{ "Host: evil.example:7717\r\n", 403 },
        .{ "Host: mcp.example.evil\r\n", 403 },
        .{ "", 400 }, // HTTP/1.1 without Host: http.Server's own 400 (RFC 9112 §3.2), before the guard
    };
    inline for (cases) |c| {
        var b: [4096]u8 = undefined;
        const got = runWire(&r, std.fmt.comptimePrint("POST /mcp HTTP/1.1\r\n{s}Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ c[0], body.len, body }), &b);
        try testing.expectEqual(@as(?u16, c[1]), statusOf(got));
    }
}

test "localhost_protection: a loopback peer with a foreign Host is 403, with a loopback Host served, and off when disabled" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    const body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
    const cases = [_]struct { []const u8, bool, u16 }{
        .{ "rebound.evil.example:80", true, 403 },
        .{ "localhost:9", true, 200 },
        .{ "127.0.0.1:9", true, 200 },
        .{ "[::1]:9", true, 200 },
        .{ "rebound.evil.example:80", false, 200 },
    };
    for (cases) |c| {
        transport.localhost_protection = c[1];
        const stream = try live.connect();
        defer stream.close(io);
        var req_buf: [512]u8 = undefined;
        try sendAll(io, stream, try std.mem.print(&req_buf, "POST /mcp HTTP/1.1\r\nHost: {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ c[0], body.len, body }));
        var buf: [4096]u8 = undefined;
        try testing.expectEqual(@as(?u16, c[2]), statusOf(readToEnd(io, stream, &buf)));
    }
}

/// `runWire` with a socket peer address on the connection.
fn runWireFrom(r: *router.Router, peer: std.Io.net.IpAddress, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [4096]u8 = undefined;
    var request_body_buf: [4096]u8 = undefined;
    var response_body_buf: [8192]u8 = undefined;
    var chunk_buf: [256]u8 = undefined;
    http.Server.serveStream(.{
        .handler = r.handler(),
        .context = r,
        .server_name = null,
        .peer = peer,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

test "mutation 2026-11-27: localhost_protection judges loopback peers only; a public peer is not Host-checked" {
    // The doc on `Transport.localhost_protection`: a request from a loopback
    // address must carry a loopback Host; "requests from other addresses ...
    // are not checked". The wire test above only has loopback peers.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const json = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";
    const foreign = std.fmt.comptimePrint("POST /mcp HTTP/1.1\r\nHost: public.example\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ json.len, json });
    const cases = [_]struct { []const u8, u16 }{
        .{ "192.0.2.7", 200 }, // a public peer: not judged
        .{ "127.0.0.1", 403 }, // a loopback peer naming a foreign host: rebinding
        .{ "::1", 403 },
        .{ "2001:db8::7", 200 },
    };
    for (cases) |c| {
        var buf: [4096]u8 = undefined;
        const peer = try std.Io.net.IpAddress.parse(c[0], 4242);
        try testing.expectEqual(@as(?u16, c[1]), statusOf(runWireFrom(&r, peer, foreign, &buf)));
    }
}

test "mutation 2026-11-27: a Sessions.create that fails after the tag was indexed leaves no tag behind" {
    // Every allocation of `create` fails once in turn. The first session's
    // peer handle is 1 (the sequence counts from 1): after a failed create
    // no push by that handle may find a session, or `by_tag` holds a pointer
    // to freed memory.
    var k: usize = 0;
    var failed: usize = 0;
    while (k < 10) : (k += 1) {
        var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = k });
        var sessions = Sessions.init(fa.allocator());
        defer sessions.deinit();
        if (sessions.create()) |_| {} else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            failed += 1;
            try testing.expect(!try sessions.pushTag(1, "{}"));
        }
    }
    try testing.expect(failed >= 4); // the id, the session, the tag index, the table
}

test "mutation 2026-11-27: a push whose buffer growth fails consumes no event id" {
    // The event id is a resumption cursor (`Last-Event-ID`): an id handed
    // out for an event that was never stored would leave a hole in the
    // sequence the client replays from.
    var fa: std.testing.FailingAllocator = .init(testing.allocator, .{});
    var sessions = Sessions.init(fa.allocator());
    defer sessions.deinit();
    const created = try sessions.create();
    fa.fail_index = fa.alloc_index + 1; // the copy of the data succeeds, the buffer growth fails
    try testing.expectError(error.OutOfMemory, sessions.push(created.id, "{\"n\":0}"));
    fa.fail_index = std.math.maxInt(usize);
    try testing.expect(try sessions.push(created.id, "{\"n\":1}"));
    const s = sessions.map.get(created.id).?;
    try testing.expectEqual(@as(usize, 1), s.events.items.len);
    try testing.expectEqual(@as(u64, 1), s.events.items[0].id);
    try testing.expectEqualStrings("{\"n\":1}", s.events.items[0].data);
}

fn sessionGone(p: HeldProbe) bool {
    return !p.s.exists(p.sid);
}

test "mutation 2026-11-27: a held GET with a queue allowance of 0 is still held (the allowance is at least one byte)" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, true)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    rig.transport.listen_queue_bytes = 0;
    const created = try rig.sessions.create();
    var wbuf: [256]u8 = undefined;
    const stream = try rig.live.connect();
    defer stream.close(io);
    try sendAll(io, stream, getWire(&wbuf, created.id, null));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);
    sleepMs(io, 150);
    try testing.expect(rig.sessions.heldNow(created.id).?);
    rig.sessions.close(created.id);
    var buf: [1024]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, readToEnd(io, stream, &buf), "HTTP/1.1 200"));
}

test "mutation 2026-11-27: an event that overflows the held GET's queue ends that stream; the client replays on reconnect" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, true)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    rig.transport.listen_queue_bytes = 16;
    const created = try rig.sessions.create();
    var wbuf: [256]u8 = undefined;
    const stream = try rig.live.connect();
    defer stream.close(io);
    try sendAll(io, stream, getWire(&wbuf, created.id, null));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);
    // Documented on `Transport.listen_queue_bytes` / the delivery model: the queue overflowing ENDS the stream.
    var big_buf: [256]u8 = undefined;
    const big = std.mem.print(&big_buf, "{{\"n\":\"{s}\"}}", .{&@as([200]u8, @splat('x'))}) catch unreachable;
    try testing.expect(try rig.sessions.push(created.id, big));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = false }, heldIs);
    // The event is in the replay buffer for the reconnect.
    var wbuf2: [256]u8 = undefined;
    const again = try rig.live.connect();
    defer again.close(io);
    try sendAll(io, again, getWire(&wbuf2, created.id, null));
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = true }, heldIs);
    rig.sessions.close(created.id);
    var buf: [2048]u8 = undefined;
    try testing.expect(std.mem.find(u8, readToEnd(io, again, &buf), "id: 1\n") != null);
}

test "mutation 2026-11-27: a GET on a session already marked closing drains what is queued, ends, and forgets the session" {
    var rig: HeldGetRig = undefined;
    if (!try rig.start(testing.allocator, true)) return error.SkipZigTest;
    defer rig.stop();
    const io = rig.live.io();
    const created = try rig.sessions.create();
    try testing.expect(try rig.sessions.push(created.id, "{\"n\":1}"));
    rig.sessions.close(created.id);
    var wbuf: [256]u8 = undefined;
    const stream = try rig.live.connect();
    defer stream.close(io);
    try sendAll(io, stream, getWire(&wbuf, created.id, null));
    var buf: [2048]u8 = undefined;
    const got = readToEnd(io, stream, &buf); // returns: the stream is not held open
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "data: {\"n\":1}") != null);
    try waitFor(io, HeldProbe{ .s = &rig.sessions, .sid = created.id, .want = false }, sessionGone);
}

test "mutation 2026-11-27: the RFC 9728 document is cacheable and its 405 names the allowed method" {
    const gpa = testing.allocator;
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .auth = &test_mcp_auth };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var b0: [4096]u8 = undefined;
    const md = runWire(&r, "GET /.well-known/oauth-protected-resource/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", &b0);
    try testing.expectEqual(@as(?u16, 200), statusOf(md));
    try testing.expectEqualStrings("application/json", headerValue(md, "content-type").?);
    try testing.expectEqualStrings("max-age=3600", headerValue(md, "cache-control").?);
    var b1: [4096]u8 = undefined;
    const bad = runWire(&r, post("/.well-known/oauth-protected-resource/mcp", "{}"), &b1);
    try testing.expectEqual(@as(?u16, 405), statusOf(bad));
    // RFC 9110 section 15.5.6: a 405 MUST carry Allow.
    try testing.expectEqualStrings("GET", headerValue(bad, "allow").?);
}

test "mutation 2026-11-27: attachHold: one held stream per session, detachHold clears only its own hold, closing is reported both ways" {
    var sessions = Sessions.init(testing.allocator);
    defer sessions.deinit();
    const created = try sessions.create();
    try testing.expect(try sessions.push(created.id, "{\"n\":1}"));
    try testing.expect(try sessions.push(created.id, "{\"n\":2}"));
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var h1: http.Server.Hold = .{};
    var h2: http.Server.Hold = .{};
    var replay: std.ArrayList(Sessions.StoredEvent) = .empty;
    const first = try sessions.attachHold(created.id, &h1, 1, arena, &replay);
    try testing.expect(first == .ok);
    try testing.expect(!first.ok.closing);
    // Only the events AFTER Last-Event-ID 1.
    try testing.expectEqual(@as(usize, 1), replay.items.len);
    try testing.expectEqual(@as(u64, 2), replay.items[0].id);
    const s = sessions.map.get(created.id).?;
    try testing.expect(s.held == &h1);
    // A second stream while the first one's peer is still there: conflict, nothing replaced.
    var replay2: std.ArrayList(Sessions.StoredEvent) = .empty;
    try testing.expect((try sessions.attachHold(created.id, &h2, 0, arena, &replay2)) == .conflict);
    try testing.expectEqual(@as(usize, 0), replay2.items.len);
    try testing.expect(s.held == &h1);
    // Detaching a hold that is not the held one changes nothing.
    try testing.expect(!sessions.detachHold(created.id, &h2));
    try testing.expect(s.held == &h1);
    try testing.expect(!sessions.detachHold(created.id, &h1));
    try testing.expect(s.held == null);
    // A session marked closing is reported by attach and by detach.
    s.closing = true;
    var replay3: std.ArrayList(Sessions.StoredEvent) = .empty;
    const third = try sessions.attachHold(created.id, &h1, 0, arena, &replay3);
    try testing.expect(third == .ok and third.ok.closing);
    try testing.expect(sessions.detachHold(created.id, &h1));
    // An unknown session.
    try testing.expect((try sessions.attachHold("nope", &h1, 0, arena, &replay3)) == .unknown);
    try testing.expect(!sessions.detachHold("nope", &h1));
}

test "mutation 2026-11-27: the listen sink writes whole lines to the session of its peer and starts every call clean" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var listens = Listens.init(gpa);
    defer listens.deinit();
    const a = try sessions.create();
    const b = try sessions.create();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions, .listens = &listens };
    const sink = transport.pushSink();
    // No such peer, no writer.
    try testing.expect(sink.writerFor(sink.ctx, 424242) == null);
    const w = sink.writerFor(sink.ctx, a.tag).?;
    // Two lines in one write (CRLF and LF), then a line split over a vectored write.
    try w.writeAll("{\"a\":1}\r\n{\"b\":2}\n");
    var parts = [_][]const u8{ "{\"c\":", "3}\n" };
    try w.writeVecAll(&parts);
    const sa = sessions.map.get(a.id).?;
    try testing.expectEqual(@as(usize, 3), sa.events.items.len);
    try testing.expectEqualStrings("{\"a\":1}", sa.events.items[0].data);
    try testing.expectEqualStrings("{\"b\":2}", sa.events.items[1].data);
    try testing.expectEqualStrings("{\"c\":3}", sa.events.items[2].data);
    // Half a line left by one call is dropped when the next call starts, for any peer.
    try w.writeAll("{\"stale\":");
    const w2 = sink.writerFor(sink.ctx, b.tag).?;
    try w2.writeAll("{\"d\":4}\n");
    const sb = sessions.map.get(b.id).?;
    try testing.expectEqual(@as(usize, 1), sb.events.items.len);
    try testing.expectEqualStrings("{\"d\":4}", sb.events.items[0].data);
    try testing.expectEqual(@as(usize, 3), sa.events.items.len);
    // The peer ends between the sink's lookup and a write: the write fails.
    _ = sessions.destroy(b.id);
    try testing.expectError(error.WriteFailed, w2.writeAll("{\"e\":5}\n"));
}

var outer_info_restored: bool = false;

fn restoreProbeMiddleware(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    var info: mcp.AuthInfo = .{ .client_id = "outer" };
    const prev = try ctx.setTyped(mcp.AuthInfo, &info);
    defer _ = ctx.setTyped(mcp.AuthInfo, prev) catch {};
    try next.run(ctx);
    outer_info_restored = if (ctx.getTyped(mcp.AuthInfo)) |p| @intFromPtr(p) == @intFromPtr(&info) else false;
}

test "mutation 2026-11-27: the gate puts back the AuthInfo it found when the request is done" {
    const gpa = testing.allocator;
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .auth = &test_mcp_auth };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(.{ .run = restoreProbeMiddleware });
    try r.use(transport.middleware());
    outer_info_restored = false;
    var b: [4096]u8 = undefined;
    const got = runWire(&r, postHeaders("Authorization: Bearer good\r\n", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}"), &b);
    try testing.expect(std.mem.find(u8, got, "cli-9") != null);
    try testing.expect(outer_info_restored);
}

test "mutation 2026-11-27: with Transport.listens set, only subscriptions/listen is held; a tools/call is served as usual" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = &listens };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    const got = runWire(&r, postHeaders(modern_call_headers ++ "Accept: application/json, text/event-stream\r\n", modern_call_body), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expectEqualStrings("application/json", headerValue(got, "content-type").?);
    try testing.expect(std.mem.find(u8, bodyOf(got), "\"resultType\":\"complete\"") != null);
    try testing.expectEqual(@as(usize, 0), listens.count());
}

fn countOf(hay: []const u8, needle: []const u8) usize {
    var n: usize = 0;
    var from: usize = 0;
    while (std.mem.find(u8, hay[from..], needle)) |i| : (from += i + needle.len) n += 1;
    return n;
}

test "mutation 2026-11-27: with Transport.listens and no connection to hold, a listen is the acknowledgment and ONE graceful close, nothing left registered" {
    const gpa = testing.allocator;
    for ([_]bool{false}) |push_on| {
        var server = try buildServer(gpa);
        defer server.deinit();
        server.push = push_on;
        var listens = Listens.init(gpa);
        defer listens.deinit();
        var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = &listens };
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(transport.middleware());
        var buf: [8192]u8 = undefined;
        const got = runWire(&r, listen_wire, &buf);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
        try testing.expectEqualStrings("text/event-stream", headerValue(got, "content-type").?);
        const ack = std.mem.find(u8, got, "notifications/subscriptions/acknowledged").?;
        const done = std.mem.find(u8, got, "\"id\":\"listen-1\",\"result\"").?;
        try testing.expect(ack < done);
        // The graceful close once, however the listen ended (subscriptions.mdx "Graceful Closure").
        try testing.expectEqual(@as(usize, 1), countOf(got, "\"id\":\"listen-1\",\"result\""));
        try testing.expectEqual(@as(usize, 0), listens.count());
        // The listen's private peer is forgotten: no subscription state survives the request.
        try testing.expectEqual(@as(usize, 0), server.peers.items.len);
    }
}

const listen_wire_json = postHeaders("Accept: application/json\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: subscriptions/listen\r\n", "{\"jsonrpc\":\"2.0\",\"id\":\"listen-1\",\"method\":\"subscriptions/listen\",\"params\":{" ++ modern_meta ++ ",\"notifications\":{\"toolsListChanged\":true,\"resourceSubscriptions\":[\"file:///a\"]}}}");

test "2026-12-25: a listen that is not held leaves nothing in the server, however many come" {
    // `Server.push` on is enough: without `listens`, or for a client that does
    // not accept SSE, every listen used to stay registered under peer 0, and
    // after `max_subscriptions_per_peer` of them every further one was refused.
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    for ([_]?*Listens{ null, &listens }) |l| for ([_][]const u8{ listen_wire, listen_wire_json }) |wire| {
        if (l != null and wire.ptr == listen_wire.ptr) continue; // held: the tests above
        var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = l };
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(transport.middleware());
        var buf: [8192]u8 = undefined;
        for (0..mcp.max_subscriptions_per_peer + 1) |_| {
            const got = runWire(&r, wire, &buf);
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
            try testing.expect(std.mem.find(u8, got, "Too many subscriptions") == null);
            // The graceful close, once.
            try testing.expectEqual(@as(usize, 1), countOf(got, "\"id\":\"listen-1\",\"result\""));
        }
        try testing.expectEqual(@as(usize, 0), server.listens.items.len);
        try testing.expectEqual(@as(usize, 0), server.listen_uri_bytes);
        try testing.expectEqual(@as(usize, 0), server.peers.items.len);
    };
}

test "mutation 2026-11-27: the drain-and-close GET of a session marked closing sends what is queued, ends, and forgets the session" {
    // `Sessions.close`: "its next GET drains what is queued and ends".
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const created = try sessions.create();
    try testing.expect(try sessions.push(created.id, "{\"n\":1}"));
    sessions.close(created.id);
    var wbuf: [256]u8 = undefined;
    var buf: [4096]u8 = undefined;
    const got = runWire(&r, getWithSession(&wbuf, created.id, null), &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "data: {\"n\":1}") != null);
    try testing.expect(!sessions.exists(created.id));
}

test "mutation 2026-11-29: a socket-free held GET of a closing session ends after its events and frees its eventfd (d2 7, 11)" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const created = try sessions.create();
    try testing.expect(try sessions.push(created.id, "{\"n\":1}"));
    sessions.close(created.id);
    // The lowest free descriptor before and after: a Hold left un-ended keeps its eventfd.
    const before: i32 = @intCast(std.os.linux.eventfd(0, 0));
    _ = std.os.linux.close(before);
    var wbuf: [256]u8 = undefined;
    var buf: [4096]u8 = undefined;
    const got = runWire(&r, getWithSession(&wbuf, created.id, null), &buf);
    const after: i32 = @intCast(std.os.linux.eventfd(0, 0));
    _ = std.os.linux.close(after);
    try testing.expectEqual(before, after);
    try testing.expect(std.mem.find(u8, got, "data: {\"n\":1}") != null);
    // Handled once: no second pass of handleGet over the forgotten session.
    try testing.expect(std.mem.find(u8, got, "Session Not Found") == null);
}

test "mutation 2026-11-29: a socket-free held GET is handled once, so the connection serves the next request (d2 11)" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const created = try sessions.create();
    try testing.expect(try sessions.push(created.id, "{\"n\":1}"));
    var wbuf: [512]u8 = undefined;
    const two = try std.mem.print(&wbuf, "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\n\r\n" ++
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nMcp-Session-Id: {s}\r\nConnection: close\r\n\r\n", .{ created.id, created.id });
    var buf: [8192]u8 = undefined;
    const got = runWire(&r, two, &buf);
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, got, "HTTP/1.1 200"));
}

test "mutation 2026-11-29: with hold_get off, the drain-and-close GET of a closing session forgets it (d2 12)" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions, .hold_get = false };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const created = try sessions.create();
    try testing.expect(try sessions.push(created.id, "{\"n\":1}"));
    sessions.close(created.id);
    var wbuf: [256]u8 = undefined;
    var buf: [4096]u8 = undefined;
    const got = runWire(&r, getWithSession(&wbuf, created.id, null), &buf);
    try testing.expect(std.mem.find(u8, got, "data: {\"n\":1}") != null);
    try testing.expect(!sessions.exists(created.id));
}

test "mutation 2026-11-27: with Transport.listens set, closing the connection of a tools/call still cancels it" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "slow", .description = "waits for cancellation", .input_schema = "{\"type\":\"object\"}", .handler = slowTool });
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = &listens };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    slow_started.store(false, .release);
    slow_saw_cancel.store(false, .release);
    var wire_buf: [1024]u8 = undefined;
    const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\",\"arguments\":{}," ++ modern_meta ++ "}}";
    const wire = try std.mem.print(&wire_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: slow\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const stream = try live.connect();
    try sendAll(io, stream, wire);
    try waitFor(io, {}, slowStarted);
    stream.close(io);
    var waited: u32 = 0;
    while (!slow_saw_cancel.load(.acquire) and waited < 4000) : (waited += 2) sleepMs(io, 2);
    try testing.expect(slow_saw_cancel.load(.acquire));
}

fn scopeByTarget(_: ?*anyopaque, op: auth.Operation) []const []const u8 {
    // Only the tool named `whoami` needs the tools scope; the method does not matter.
    if (op.target) |t| if (std.mem.eql(u8, t, "whoami")) return auth_scopes[1..2];
    return &.{};
}

test "mutation 2026-11-27: scope_for is asked about the target; every response path hands the token's AuthInfo to the tool" {
    const gpa = testing.allocator;
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var gate = test_mcp_auth;
    gate.scope_for = scopeByTarget;
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .auth = &gate };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    const whoami = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}";
    const echo = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"x\":1}}}";
    var buf: [8192]u8 = undefined;
    // The target decides: a read-only token is refused whoami and served echo.
    const refused = runWire(&r, postHeaders("Authorization: Bearer readonly\r\n", whoami), &buf);
    try testing.expectEqual(@as(?u16, 403), statusOf(refused));
    var buf2: [8192]u8 = undefined;
    const served = runWire(&r, postHeaders("Authorization: Bearer readonly\r\n", echo), &buf2);
    try testing.expectEqual(@as(?u16, 200), statusOf(served));

    // Legacy JSON, legacy SSE, 2026-07-28 JSON and 2026-07-28 SSE: the tool sees the caller.
    const modern_whoami = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}," ++ modern_meta ++ "}}";
    const modern_h = "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: whoami\r\nAuthorization: Bearer good\r\n";
    const wires = [_][]const u8{
        postHeaders("Authorization: Bearer good\r\n", whoami),
        postHeaders("Authorization: Bearer good\r\nAccept: text/event-stream\r\n", whoami),
        postHeaders(modern_h, modern_whoami),
        postHeaders(modern_h ++ "Accept: text/event-stream\r\n", modern_whoami),
    };
    for (wires) |w| {
        var b: [8192]u8 = undefined;
        const got = runWire(&r, w, &b);
        try testing.expectEqual(@as(?u16, 200), statusOf(got));
        try testing.expect(std.mem.find(u8, got, "cli-9") != null);
    }
}

fn ownAuthMiddleware(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    var info: mcp.AuthInfo = .{ .client_id = "from-my-gate" };
    const prev = try ctx.setTyped(mcp.AuthInfo, &info);
    defer _ = ctx.setTyped(mcp.AuthInfo, prev) catch {};
    return next.run(ctx);
}

test "auth: an AuthInfo a caller's own middleware stored is passed to the handlers" {
    const gpa = testing.allocator;
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(.{ .run = ownAuthMiddleware });
    try r.use(transport.middleware());
    var b: [4096]u8 = undefined;
    const got = runWire(&r, post("/mcp", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}"), &b);
    try testing.expect(std.mem.find(u8, got, "from-my-gate") != null);
}

// ── fuzz: the bearer gate (auth.zig) ────────────────────────────────────────

const AuthMark = fz.Marker(enum { served, unauthenticated, invalid_token, insufficient_scope, unreadable });

const auth_fuzz_bodies = [_][]const u8{
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"whoami\",\"arguments\":{}}}",
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}",
    "{\"params\":{\"arguments\":{},\"name\":\"whoami\"},\"id\":3,\"method\":\"tools/call\",\"jsonrpc\":\"2.0\"}",
    "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"name\":\"x\"}}}",
};

const auth_fuzz_headers = [_][]const u8{
    "",
    "Authorization: Bearer good\r\n",
    "Authorization: Bearer readonly\r\n",
    "Authorization: Bearer nope\r\n",
    "Authorization: bearer   readonly  \r\n",
    "Authorization: Basic cmVhZG9ubHk6eA==\r\n",
    "Authorization: Bearer readonly\r\nAuthorization: Bearer good\r\n",
    "Authorization: Bearer\r\n",
};

/// Damaged bearer-gated requests: a token without `mcp:tools` must never run
/// `tools/call` (whoever sent it, however the body is spelled), and every
/// answer is one of the gate's statuses or the transport's own.
pub fn fuzzAuth(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var server = try buildAuthServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .auth = &test_mcp_auth };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var body_buf: [4096]u8 = undefined;
    const seed = auth_fuzz_bodies[src.index(auth_fuzz_bodies.len)];
    var body_len: usize = 0;
    // Sometimes a long key first (the HS-2 shape), sometimes damaged octets.
    if (src.value(bool)) {
        const pad = src.valueRangeAtMost(u16, 0, 3000);
        const head = "{\"";
        @memcpy(body_buf[0..head.len], head);
        @memset(body_buf[head.len..][0..pad], 'k');
        const tail = "\":0,";
        @memcpy(body_buf[head.len + pad ..][0..tail.len], tail);
        body_len = head.len + pad + tail.len;
        @memcpy(body_buf[body_len..][0 .. seed.len - 1], seed[1..]);
        body_len += seed.len - 1;
    } else body_len = fz.damage(src, &body_buf, seed);
    const body = body_buf[0..body_len];
    const hdr = auth_fuzz_headers[src.index(auth_fuzz_headers.len)];

    var req_buf: [8192]u8 = undefined;
    const req = std.mem.print(&req_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n{s}Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ hdr, body.len, body }) catch unreachable; // 8 KiB > every part
    var out: [16 * 1024]u8 = undefined;
    const got = runWire(&r, req, &out);
    const status = statusOf(got) orelse return; // the wire codec dropped a damaged request
    // The read-only token never reaches a tool call: `whoami` writes the
    // caller's client id, "ro" for it.
    if (std.mem.find(u8, got, ":\"ro\"") != null) {
        std.debug.print("mcp-http-auth: a read-only token ran a tool: {s}\n", .{got});
        return error.ScopeBypassed;
    }
    switch (status) {
        200, 202 => AuthMark.mark(.served),
        401 => if (std.mem.find(u8, got, "error=\"invalid_token\"") != null) AuthMark.mark(.invalid_token) else AuthMark.mark(.unauthenticated),
        403 => AuthMark.mark(.insufficient_scope),
        400 => if (std.mem.find(u8, got, "Unreadable request body") != null) AuthMark.mark(.unreadable),
        404, 405, 413, 431 => {}, // the transport's and the codec's own answers to a damaged request
        else => {
            std.debug.print("mcp-http-auth: unexpected status {d}: {s}\n", .{ status, got });
            return error.UnexpectedStatus;
        },
    }
}

test "fuzz driver: MCP_HTTP_FUZZ (auth)" {
    try fz.fuzz_driver.run(fuzzAuth, .{ .prefix = "MCP_HTTP_FUZZ", .name = "mcp-http-auth" });
}

test "fuzz harness: auth, 400 seeds, reaches every outcome" {
    try AuthMark.reach(fuzzAuth, "mcp-http-auth", 400);
}

test "held listen: a refused subscriptions/listen is a lone application/json error, as without Transport.listens (2026-11-27)" {
    const gpa = testing.allocator;
    const wire = postHeaders("Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: subscriptions/listen\r\n", "{\"jsonrpc\":\"2.0\",\"id\":\"listen-1\",\"method\":\"subscriptions/listen\",\"params\":{" ++ modern_meta ++ ",\"notifications\":5}}");
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = &listens };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    const got = runWire(&r, wire, &buf);
    try testing.expectEqualStrings("application/json", headerValue(got, "content-type").?);
    try testing.expect(std.mem.find(u8, got, "\"id\":\"listen-1\",\"error\"") != null);
    try testing.expect(std.mem.find(u8, got, "acknowledged") == null);
}

fn peersEmpty(s: *mcp.Server) bool {
    return s.listens.items.len == 0 and s.session_subs.items.len == 0;
}

test "mutation 2026-11-27: a held listen the client closed is forgotten by mcp, not only unregistered" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();

    const stream = try live.connect();
    try sendAll(io, stream, listen_wire);
    try waitFor(io, &listens, oneListen);
    // While it is held, mcp keeps the listen's state under its private peer.
    transport.lock.acquire();
    const held_listens = server.listens.items.len;
    transport.lock.release();
    try testing.expectEqual(@as(usize, 1), held_listens);
    stream.close(io);
    try waitFor(io, &listens, noListen);
    // After the client left, `forgetPeer` drops it (it runs just after the
    // listen is unregistered, under the transport lock): nothing accumulates.
    var waited: u32 = 0;
    while (waited <= 5000) : (waited += 2) {
        transport.lock.acquire();
        const empty = peersEmpty(&server);
        transport.lock.release();
        if (empty) return;
        sleepMs(io, 2);
    }
    return error.ConditionNeverHeld;
}

var pair_started: [2]std.atomic.Value(bool) = .{ .init(false), .init(false) };
var pair_saw_cancel: [2]std.atomic.Value(bool) = .{ .init(false), .init(false) };
var pair_done: [2]std.atomic.Value(bool) = .{ .init(false), .init(false) };
var pair_release: std.atomic.Value(bool) = .init(false);

fn pairTool(comptime k: usize) fn (?*anyopaque, *mcp.ToolCall) bool {
    return struct {
        fn run(_: ?*anyopaque, call: *mcp.ToolCall) bool {
            pair_started[k].store(true, .release);
            var spins: u32 = 0;
            // Both wait for their own cancellation or for the test's release.
            while (!call.cancelled() and !pair_release.load(.acquire) and spins < 5000) : (spins += 1) {
                var ts: std.os.linux.timespec = .{ .sec = 0, .nsec = std.time.ns_per_ms };
                _ = std.os.linux.nanosleep(&ts, null);
            }
            pair_saw_cancel[k].store(call.cancelled(), .release);
            call.write("{\"ok\":true}");
            pair_done[k].store(true, .release);
            return false;
        }
    }.run;
}

fn pairStarted(k: usize) bool {
    return pair_started[k].load(.acquire);
}

fn pairDone(k: usize) bool {
    return pair_done[k].load(.acquire);
}

test "mutation 2026-11-27: closing one of two overlapping tools/call with the same JSON-RPC id cancels only that call" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "pair0", .description = "waits for cancellation or release", .input_schema = "{\"type\":\"object\"}", .handler = pairTool(0) });
    try server.addTool(.{ .name = "pair1", .description = "waits for cancellation or release", .input_schema = "{\"type\":\"object\"}", .handler = pairTool(1) });
    // No transport lock: the two calls overlap (a lock serialises them).
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    for (0..2) |k| {
        pair_started[k].store(false, .release);
        pair_saw_cancel[k].store(false, .release);
        pair_done[k].store(false, .release);
    }
    pair_release.store(false, .release);

    var streams: [2]std.Io.net.Stream = undefined;
    inline for (.{ "pair0", "pair1" }, 0..) |name, k| {
        var wire_buf: [1024]u8 = undefined;
        // The same id 7 on both connections.
        const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"" ++ name ++ "\",\"arguments\":{}," ++ modern_meta ++ "}}";
        const wire = try std.mem.print(&wire_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: " ++ name ++ "\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
        streams[k] = try live.connect();
        try sendAll(io, streams[k], wire);
        try waitFor(io, @as(usize, k), pairStarted);
    }
    // Close the connection of the call that registered SECOND: `cancelInflight`
    // flags the first entry matching (peer, id), so a shared peer handle would
    // cancel the first call instead of this one.
    streams[1].close(io);
    try waitFor(io, @as(usize, 1), pairDone);
    try testing.expect(pair_saw_cancel[1].load(.acquire));
    // The other call, same id on another connection, is untouched.
    pair_release.store(true, .release);
    try waitFor(io, @as(usize, 0), pairDone);
    try testing.expect(!pair_saw_cancel[0].load(.acquire));
    streams[0].close(io);
}

// ── keep-alive comments on a POST response stream ──────────────────────────

const sse_accept = "Accept: application/json, text/event-stream\r\n";
const work_wire = postHeaders(sse_accept ++ "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: work\r\n", "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"work\",\"arguments\":{},\"_meta\":{\"progressToken\":1," ++ modern_meta["\"_meta\":{".len..] ++ "}}");

/// A transport lock that sleeps, to keep a request silent before dispatch
/// (`acquire_ms`) or between the response and the feeder's end (`release_ms`).
const SlowLock = struct {
    acquire_ms: u32 = 0,
    release_ms: u32 = 0,
    fn lock(ctx: ?*anyopaque) void {
        const self: *SlowLock = @ptrCast(@alignCast(ctx.?));
        if (self.acquire_ms != 0) sleepMs(testing.io, self.acquire_ms);
    }
    fn unlock(ctx: ?*anyopaque) void {
        const self: *SlowLock = @ptrCast(@alignCast(ctx.?));
        if (self.release_ms != 0) sleepMs(testing.io, self.release_ms);
    }
    fn iface(self: *SlowLock) Lock {
        return .{ .ctx = self, .lockFn = lock, .unlockFn = unlock };
    }
};

/// One request through a transport with `slow` as its lock and comments at
/// `interval_ms` (null: off).
fn keepAliveWire(slow: *SlowLock, interval_ms: ?u32, wire: []const u8, out: []u8) ![]const u8 {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = slow.iface() };
    if (interval_ms) |ms| transport.post_keepalive = .{ .io = testing.io, .interval_ms = ms };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    return runWire(&r, wire, out);
}

const echo_call = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}";

test "post keep-alive: a silent request gets comments before its response; off by default" {
    var out: [8192]u8 = undefined;
    var slow: SlowLock = .{ .acquire_ms = 200 };

    const got = try keepAliveWire(&slow, 10, postHeaders(sse_accept, echo_call), &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, "text/event-stream") != null);
    const beat = std.mem.find(u8, got, ": keep-alive\n\n") orelse return error.NoComment;
    const data = std.mem.find(u8, got, "data: {") orelse return error.NoResponse;
    try testing.expect(beat < data);

    const off = try keepAliveWire(&slow, null, postHeaders(sse_accept, echo_call), &out);
    try testing.expect(std.mem.find(u8, off, "keep-alive\n\n") == null);
    try testing.expect(std.mem.find(u8, off, "data: {") != null);

    // `application/json` mode has no stream to keep alive.
    const json = try keepAliveWire(&slow, 10, postHeaders("", echo_call), &out);
    try testing.expect(std.mem.find(u8, json, "Content-Type: application/json") != null);
    try testing.expect(std.mem.find(u8, json, "keep-alive\n\n") == null);
}

test "post keep-alive: a notification and a client's response stay 202" {
    var out: [8192]u8 = undefined;
    var slow: SlowLock = .{ .acquire_ms = 100 };
    for ([_][]const u8{
        postHeaders(sse_accept, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"),
        postHeaders(sse_accept, "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{}}"),
    }) |wire| {
        const got = try keepAliveWire(&slow, 5, wire, &out);
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 202"));
        try testing.expect(std.mem.find(u8, got, "keep-alive\n\n") == null);
    }
}

test "post keep-alive 2026-07-28: a comment commits the stream; a response already made does not get one" {
    var out: [8192]u8 = undefined;
    const wire = postHeaders(sse_accept ++ modern_call_headers, modern_call_body);

    var before: SlowLock = .{ .acquire_ms = 200 };
    const got = try keepAliveWire(&before, 10, wire, &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    const beat = std.mem.find(u8, got, ": keep-alive\n\n") orelse return error.NoComment;
    const data = std.mem.find(u8, got, "data: {") orelse return error.NoResponse;
    try testing.expect(beat < data);

    // The lone response is held for `application/json`; a comment, due while
    // the lock is being released, must leave it that way.
    var after: SlowLock = .{ .release_ms = 1500 };
    const late = try keepAliveWire(&after, 500, wire, &out);
    try testing.expect(std.mem.find(u8, late, "Content-Type: application/json") != null);
    try testing.expect(std.mem.find(u8, late, "text/event-stream\r\n\r\n") == null);
    try testing.expect(std.mem.find(u8, late, "keep-alive\n\n") == null);
}

test "post keep-alive: comments reach the client while the tool is still running" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "slow", .description = "waits for cancellation", .input_schema = "{\"type\":\"object\"}", .handler = slowTool });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    transport.post_keepalive = .{ .io = io, .interval_ms = 10 };

    slow_started.store(false, .release);
    slow_saw_cancel.store(false, .release);
    var wire_buf: [1024]u8 = undefined;
    const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\",\"arguments\":{}," ++ modern_meta ++ "}}";
    const wire = try std.mem.print(&wire_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n" ++ sse_accept ++ "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: slow\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const stream = try live.connect();
    try sendAll(io, stream, wire);

    // The tool runs until cancelled, and reports nothing: every byte after
    // the head is a comment. Two of them, then the client leaves.
    var rbuf: [512]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var beats: usize = 0;
    while (beats < 2) {
        const line = try sr.interface.takeDelimiterInclusive('\n');
        try testing.expect(std.mem.find(u8, line, "data:") == null);
        if (std.mem.startsWith(u8, line, ": keep-alive")) beats += 1;
    }
    try testing.expect(!slow_saw_cancel.load(.acquire));
    stream.close(io);
    var waited: u32 = 0;
    while (!slow_saw_cancel.load(.acquire) and waited < 4000) : (waited += 2) sleepMs(io, 2);
    try testing.expect(slow_saw_cancel.load(.acquire));
}

/// Runs each h2 stream on a thread of its own; `join` after the server stopped.
const H2Threads = struct {
    threads: [4]std.Thread = undefined,
    n: std.atomic.Value(usize) = .init(0),

    fn iface(d: *H2Threads) http.Server.H2Dispatcher {
        return .{ .ctx = d, .spawn = spawn };
    }
    fn spawn(ctx: ?*anyopaque, task: http.Server.H2Task) bool {
        const d: *H2Threads = @ptrCast(@alignCast(ctx.?));
        const i = d.n.load(.monotonic);
        if (i == d.threads.len) return false;
        d.threads[i] = std.Thread.spawn(.{}, run, .{task}) catch return false;
        d.n.store(i + 1, .release);
        return true;
    }
    fn run(task: http.Server.H2Task) void {
        task.func(task.ctx);
    }
    fn join(d: *H2Threads) void {
        for (d.threads[0..d.n.load(.acquire)]) |t| t.join();
    }
};

test "post keep-alive over HTTP/2: comments flow while the tool runs, and a reset stream cancels it" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "slow", .description = "waits for cancellation", .input_schema = "{\"type\":\"object\"}", .handler = slowTool });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var threads: H2Threads = .{};
    var srv = http.Server.init(io, gpa, .{ .handler = r.handler(), .context = &r, .enable_h2c = true, .h2_dispatcher = threads.iface() });
    srv.bind() catch {
        srv.deinit();
        return error.SkipZigTest;
    };
    const serve_thread = try std.Thread.spawn(.{}, serveWrap, .{&srv});
    var stopped = false;
    const stop = struct {
        fn f(sv: *http.Server, t: std.Thread, th: *H2Threads) void {
            sv.close();
            sv.shutdown();
            t.join();
            th.join();
            sv.deinit();
        }
    }.f;
    errdefer if (!stopped) stop(&srv, serve_thread, &threads);
    transport.post_keepalive = .{ .io = io, .interval_ms = 10 };
    slow_started.store(false, .release);
    slow_saw_cancel.store(false, .release);

    const stream = try srv.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var rbuf: [4096]u8 = undefined;
    var wbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    var session = try http.h2_client.Session.init(gpa, &sr.interface, &sw.interface, .{});
    defer session.deinit();

    const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\",\"arguments\":{}," ++ modern_meta ++ "}}";
    const sid = try session.request(.post, "/mcp", .{ .authority = "127.0.0.1", .body = body, .headers = &.{
        .{ .name = "accept", .value = "application/json, text/event-stream" },
        .{ .name = "content-type", .value = "application/json" },
        .{ .name = "mcp-protocol-version", .value = "2026-07-28" },
        .{ .name = "mcp-method", .value = "tools/call" },
        .{ .name = "mcp-name", .value = "slow" },
    } });
    const head = try session.awaitHead(sid);
    try testing.expectEqual(@as(u16, 200), head.status);
    try testing.expectEqualStrings("text/event-stream", head.header("content-type").?);

    // The tool reports nothing: what arrives is comments only.
    var got: [512]u8 = undefined;
    var len: usize = 0;
    while (std.mem.count(u8, got[0..len], ": keep-alive\n\n") < 2) {
        const n = try session.readBody(sid, got[len..]);
        try testing.expect(n != 0);
        len += n;
    }
    try testing.expect(std.mem.find(u8, got[0..len], "data:") == null);
    try testing.expect(!slow_saw_cancel.load(.acquire));
    session.cancel(sid, .cancel);
    try sw.interface.writeAll(session.wire.items);
    session.wire.clearRetainingCapacity();
    try sw.interface.flush();
    var waited: u32 = 0;
    while (!slow_saw_cancel.load(.acquire) and waited < 1500) : (waited += 2) sleepMs(io, 2);
    try testing.expect(slow_saw_cancel.load(.acquire));
    stopped = true;
    stop(&srv, serve_thread, &threads);
}

var response_timeouts: std.atomic.Value(u32) = .init(0);

/// Returns when cancelled, or after 500 ms: longer than the response deadline
/// of the test below.
fn boundedSlowTool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
    var spins: u32 = 0;
    while (!call.cancelled() and spins < 500) : (spins += 1) sleepMs(testing.io, 1);
    call.write("{\"ok\":true}");
    return false;
}

fn countResponseTimeout(_: ?*anyopaque, kind: http.Server.ErrorKind, err: ?anyerror, _: u16, _: ?std.Io.net.IpAddress) void {
    const e = err orelse return;
    if (kind == .timed_out and e == error.ResponseTimeout) _ = response_timeouts.fetchAdd(1, .acq_rel);
}

test "post keep-alive: the server's response deadline ends the stream while the tool still runs" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    try server.addTool(.{ .name = "slow", .description = "outlives the deadline", .input_schema = "{\"type\":\"object\"}", .handler = boundedSlowTool });
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var srv = http.Server.init(io, gpa, .{ .handler = r.handler(), .context = &r, .response_timeout_ms = 100, .on_error = countResponseTimeout });
    srv.bind() catch {
        srv.deinit();
        return error.SkipZigTest;
    };
    defer srv.deinit();
    const serve_thread = try std.Thread.spawn(.{}, serveWrap, .{&srv});
    defer serve_thread.join();
    defer srv.shutdown();
    defer srv.close();
    transport.post_keepalive = .{ .io = io, .interval_ms = 10 };
    response_timeouts.store(0, .release);

    var wire_buf: [1024]u8 = undefined;
    const body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow\",\"arguments\":{}," ++ modern_meta ++ "}}";
    const wire = try std.mem.print(&wire_buf, "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n" ++ sse_accept ++ "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: slow\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ body.len, body });
    const stream = try srv.boundAddress().connect(io, .{ .mode = .stream });
    defer stream.close(io);
    try sendAll(io, stream, wire);

    // Comments before the deadline, then the connection is cut: no result.
    var out: [4096]u8 = undefined;
    const got = readToEnd(io, stream, &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expect(std.mem.find(u8, got, ": keep-alive") != null);
    try testing.expect(std.mem.find(u8, got, "data:") == null);
    var waited: u32 = 0;
    while (response_timeouts.load(.acquire) == 0 and waited < 1500) : (waited += 2) sleepMs(io, 2);
    try testing.expectEqual(@as(u32, 1), response_timeouts.load(.acquire));
}

test "post keep-alive: the feeder stops at once, and a response held back gets no comment" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    // An hour: nothing is ever written, and `stop` must not wait for it.
    const transport: Transport = .{ .gpa = gpa, .server = &server, .lock = .none, .post_keepalive = .{ .io = testing.io, .interval_ms = 3_600_000 } };
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(gpa, undefined, &buf); // a held response writes nothing
    defer adapter.deinit();
    adapter.hold_lone_response = true;
    var feeder: Feeder = .{ .adapter = &adapter, .io = null };
    feeder.startKeepAlive(&transport, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
    try testing.expect(feeder.task != null);
    try adapter.emitLine("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
    try testing.expect(adapter.held != null);
    try testing.expect(!adapter.comment());
    feeder.stop();
    try testing.expectEqual(null, adapter.feeder);
    feeder.stop(); // idempotent
}

test "POST as SSE: a bound below one progress line still lets the newest through" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listen_queue_bytes = 1 };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    const got = runWire(&r, work_wire, &buf);
    // Nobody writes before the response here, so only the newest is left.
    try testing.expect(std.mem.find(u8, got, "step one") == null);
    const newest = std.mem.find(u8, got, "step two") orelse return error.NoProgress;
    try testing.expect(std.mem.findPos(u8, got, newest, "\"id\":7,\"result\"") != null);
}

test "2026-07-28: a stream whose response finds no memory does not end as if it were whole" {
    const gpa = testing.allocator;
    const long = struct {
        // Two, since the last event is sent only by the end of the response.
        // The result needs more room than what was allocated for them.
        fn tool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
            call.reportProgress(1, 3, "step one");
            call.reportProgress(2, 3, "step two");
            call.write(&@as([5000]u8, @splat('r')));
            return false;
        }
    }.tool;
    const wire = postHeaders(sse_accept ++ "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: long\r\n", "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"long\",\"arguments\":{},\"_meta\":{\"progressToken\":1," ++ modern_meta["\"_meta\":{".len..] ++ "}}");
    var whole = false;
    var cut: usize = 0;
    for (0..200) |fail_at| {
        var failing: testing.FailingAllocator = .init(gpa, .{ .fail_index = fail_at });
        var server = try buildServer(gpa);
        defer server.deinit();
        try server.addTool(.{ .name = "long", .description = "d", .input_schema = "{\"type\":\"object\"}", .handler = long });
        var transport = Transport{ .gpa = failing.allocator(), .server = &server, .lock = .none };
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(transport.middleware());
        var buf: [32 * 1024]u8 = undefined;
        const got = runWire(&r, wire, &buf);
        const answered = std.mem.find(u8, got, "\"id\":7,\"result\"") != null;
        if (std.mem.find(u8, got, "text/event-stream") != null and !answered) {
            cut += 1;
            try testing.expect(!std.mem.endsWith(u8, got, "0\r\n\r\n"));
        }
        whole = !failing.has_induced_failure;
        if (whole) {
            try testing.expect(answered);
            break;
        }
    }
    try testing.expect(whole);
    try testing.expect(cut != 0); // the case itself was met
}

/// Waits for a feeder as `Feeder.stop` does, and tells whether a cancel that
/// came meanwhile is still this task's.
fn cancelledWhileStopping(io: std.Io) bool {
    const gpa = testing.allocator;
    var server = buildServer(gpa) catch return false;
    defer server.deinit();
    const transport: Transport = .{ .gpa = gpa, .server = &server, .lock = .none, .post_keepalive = .{ .io = io, .interval_ms = 3_600_000 } };
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(gpa, undefined, &buf); // nothing is written within an hour
    defer adapter.deinit();
    var feeder: Feeder = .{ .adapter = &adapter, .io = null };
    feeder.startKeepAlive(&transport, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
    // Without `done`: the feeder is in its wait when the cancel reaches it.
    if (feeder.task) |*task| task.await(io) else return false;
    feeder.task = null;
    io.checkCancel() catch return true;
    return false;
}

test "post keep-alive: a cancel that comes while the feeder is waited for stays the request's" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var task = try io.concurrent(cancelledWhileStopping, .{io});
    try testing.expect(task.cancel(io));
}

test "a stream's queue: past the bound the newest progress is kept, and everything else, in order" {
    const gpa = testing.allocator;
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(gpa, undefined, &buf);
    defer adapter.deinit();
    adapter.progress_limit = 1000;
    const progress = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n";
    const say = struct {
        fn say(a: *SseAdapter, n: usize) !void {
            try a.writer.print("{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progress\":{d}}}}}\n", .{n});
            try a.writer.flush();
        }
    }.say;
    for (0..100) |n| try say(&adapter, n);
    try testing.expect(adapter.queue.items.len <= 1000 + "data: \n\n".len);
    const kept = std.mem.count(u8, adapter.queue.items, "progress\":");
    try testing.expect(kept > 5);
    // The newest one waits behind those the queue has.
    try testing.expect(std.mem.endsWith(u8, adapter.late.items, "\"progress\":99}}"));
    const others = [_][]const u8{
        "{\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"sampling/createMessage\",\"params\":{}}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/elicitation/complete\",\"params\":{}}",
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[]}}",
    };
    for (others, 0..) |line, i| {
        try adapter.writer.writeAll(line);
        try adapter.writer.writeAll("\n");
        if (i == 0) for (100..200) |n| try say(&adapter, n);
    }
    adapter.finish();
    try testing.expectEqual(kept + 2, std.mem.count(u8, adapter.queue.items, "progress\":"));
    var at: usize = 0;
    for ([_][]const u8{ "progress\":0}", "progress\":99}", others[0], "progress\":199}", others[1], others[2] }) |line|
        at = (std.mem.findPos(u8, adapter.queue.items, at, line) orelse return error.Missing) + line.len;
    try testing.expectEqualStrings("\n\n", adapter.queue.items[at..]);

    // Which lines need no task: a response's thread writes it at once.
    try testing.expect(SseAdapter.isAnswer(others[2]));
    try testing.expect(SseAdapter.isAnswer("{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"error\":{\"code\":-32601}}"));
    try testing.expect(!SseAdapter.isAnswer(others[0]));
    try testing.expect(!SseAdapter.isAnswer(others[1]));
    try testing.expect(!SseAdapter.isAnswer(progress));
}

/// `mode` 0: notifications before and after the hold begins, then the end; 1:
/// more before it than the queue takes; 2: ended before it.
fn earlyHandler(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    const mode: *const u8 = @ptrCast(@alignCast(req.context.?));
    _ = try http.sse.EventStream.start(res);
    var queue: [16]u8 = undefined;
    var held: Held = .{ .gpa = testing.allocator, .limit = queue.len, .on_full = .end_stream };
    defer held.deinit();
    try held.send("one ");
    try held.send("two ");
    switch (mode.*) {
        1 => {
            try testing.expectError(error.Full, held.send("three too many"));
            try testing.expectError(error.Closed, held.send("x"));
        },
        2 => held.finish(),
        else => {},
    }
    try held.hold.begin(req, res, &queue, .{});
    defer held.hold.end();
    held.begun();
    if (mode.* == 0) {
        try held.send("three ");
        held.finish();
    }
    try testing.expectError(error.Closed, held.send("late"));
    try testing.expectEqual(.finished, held.hold.run());
}

test "held listen: what is sent before the response is committed comes first, bounded like the rest" {
    for ([_][]const u8{ "one two three ", "one two ", "one two " }, 0..) |want, i| {
        var mode: u8 = @intCast(i);
        var in: Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        var out_buf: [1024]u8 = undefined;
        var out: Writer = .fixed(&out_buf);
        var head_buf: [1024]u8 = undefined;
        var request_body_buf: [64]u8 = undefined;
        var response_body_buf: [256]u8 = undefined;
        var chunk_buf: [256]u8 = undefined;
        http.Server.serveStream(.{ .handler = earlyHandler, .context = &mode, .server_name = null }, &in, &out, .{
            .head = &head_buf,
            .request_body = &request_body_buf,
            .response_body = &response_body_buf,
            .chunk = &chunk_buf,
        });
        try testing.expect(std.mem.find(u8, out.buffered(), want) != null);
        try testing.expect(std.mem.endsWith(u8, out.buffered(), "0\r\n\r\n"));
        if (i != 0) try testing.expect(std.mem.find(u8, out.buffered(), "three") == null);
    }
}

/// A handler whose stream always has something to say before an hour is over.
fn recentlyWrittenHandler(_: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    const transport: Transport = .{ .gpa = gpa, .server = &server, .lock = .none, .post_keepalive = .{ .io = testing.io, .interval_ms = 3_600_000 } };
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(gpa, res, &buf);
    defer adapter.deinit();
    var feeder: Feeder = .{ .adapter = &adapter, .io = null };
    feeder.startKeepAlive(&transport, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
    sleepMs(testing.io, 50);
    feeder.stop();
    try res.writer().writeAll(if (adapter.started) "commented" else "silent");
}

test "post keep-alive: a stream written to within the interval gets no comment" {
    var in: Reader = .fixed("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    var out_buf: [1024]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var head_buf: [1024]u8 = undefined;
    var request_body_buf: [64]u8 = undefined;
    var response_body_buf: [256]u8 = undefined;
    var chunk_buf: [256]u8 = undefined;
    http.Server.serveStream(.{ .handler = recentlyWrittenHandler, .server_name = null }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    try testing.expect(std.mem.endsWith(u8, out.buffered(), "silent"));
    try testing.expect(std.mem.find(u8, out.buffered(), "keep-alive\n\n") == null);
}

// ── the Events extension over HTTP ──────────────────────────────────────────

const events_clock = struct {
    var ms: std.atomic.Value(i64) = .init(1_771_515_000_000);

    fn now(_: ?*anyopaque, _: mcp.events.Clock.Which) i64 {
        return ms.load(.monotonic);
    }
};

/// A server with the event type `x`, whose argument `region` is mirrored in a header.
fn buildEvents(server: *mcp.Server) !mcp.events.Events {
    server.push = true;
    var ev: mcp.events.Events = try .init(testing.allocator, testing.io, .{ .clock = .{ .now = events_clock.now } });
    errdefer ev.deinit();
    try ev.addType(.{ .name = "x", .description = "d", .input_schema = "{\"type\":\"object\",\"properties\":{\"region\":{\"type\":\"string\",\"x-mcp-header\":\"Region\"}}}" });
    return ev;
}

fn eventsWire(comptime accept: []const u8, comptime method: []const u8, comptime headers: []const u8, comptime params: []const u8) []const u8 {
    return postHeaders("Accept: " ++ accept ++ "\r\nMCP-Protocol-Version: 2026-07-28\r\nMcp-Method: " ++ method ++ "\r\n" ++ headers, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"" ++ method ++ "\",\"params\":{" ++ params ++ modern_meta ++ "}}");
}

const both = "application/json, text/event-stream";
const stream_wire = eventsWire(both, "events/stream", "Mcp-Name: x\r\n", "\"name\":\"x\",");

test "events: Mcp-Name and the type's Mcp-Param headers are checked, with the extension only" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var ev = try buildEvents(&server);
    defer ev.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    // Not attached: not a method here, whatever the headers.
    try testing.expect(std.mem.startsWith(u8, runWire(&r, eventsWire(both, "events/poll", "", "\"name\":\"x\","), &buf), "HTTP/1.1 404"));
    try ev.attach(&server);
    inline for (.{ "events/poll", "events/stream", "events/subscribe", "events/unsubscribe" }) |m| {
        const Case = struct { []const u8, []const u8, bool };
        inline for ([_]Case{
            .{ "", "\"name\":\"x\",", false },
            .{ "Mcp-Name: y\r\n", "\"name\":\"x\",", false },
            .{ "Mcp-Name: x\r\n", "", false },
            .{ "Mcp-Name: x\r\n", "\"name\":\"x\",\"arguments\":{\"region\":\"eu\"},", false },
            .{ "Mcp-Name: x\r\nMcp-Param-Region: us\r\n", "\"name\":\"x\",\"arguments\":{\"region\":\"eu\"},", false },
            .{ "Mcp-Name: x\r\nMcp-Param-Region: eu\r\n", "\"name\":\"x\",\"arguments\":{\"region\":\"eu\"},", true },
            .{ "Mcp-Name: =?base64?eA==?=\r\n", "\"name\":\"x\",", true },
            .{ "Mcp-Name: gone\r\n", "\"name\":\"gone\",", true },
        }) |c| {
            const got = runWire(&r, eventsWire(both, m, c[0], c[1]), &buf);
            try testing.expect(std.mem.startsWith(u8, got, if (c[2]) "HTTP/1.1 200" else "HTTP/1.1 400"));
            try testing.expectEqual(!c[2], std.mem.find(u8, got, "-32020") != null);
        }
    }
    // `events/list` names nothing.
    try testing.expect(std.mem.startsWith(u8, runWire(&r, eventsWire(both, "events/list", "", ""), &buf), "HTTP/1.1 200"));
}

test "events: a stream that cannot be held is opened and closed, and leaves nothing" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var ev = try buildEvents(&server);
    defer ev.deinit();
    try ev.attach(&server);
    var listens = Listens.init(gpa);
    defer listens.deinit();
    for ([_]?*Listens{ null, &listens }) |l| {
        var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = l };
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(transport.middleware());
        var buf: [8192]u8 = undefined;
        if (l == null) for (0..300) |_| {
            const got = runWire(&r, stream_wire, &buf);
            const active = std.mem.find(u8, got, "notifications/events/active").?;
            const done = std.mem.find(u8, got, "\"id\":7,\"result\"").?;
            try testing.expect(active < done);
        };
        const got = runWire(&r, eventsWire("application/json", "events/stream", "Mcp-Name: x\r\n", "\"name\":\"x\","), &buf);
        try testing.expect(std.mem.find(u8, got, "\"id\":7,\"result\"") != null);
        try testing.expectEqual(0, ev.subscriptionCount());
    }
}

fn runEventsWrap(t: *const Transport, io: std.Io) void {
    t.runEvents(io) catch {};
}

test "events: a held stream lives on emit and runEvents, and ends from either side" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var ev = try buildEvents(&server);
    defer ev.deinit();
    try ev.attach(&server);
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    var clock_task = try io.concurrent(runEventsWrap, .{ &transport, io });
    defer clock_task.cancel(io);

    const emit = struct {
        fn one(t: *const Transport, e: *mcp.events.Events, data: []const u8) !usize {
            t.lock.acquire();
            defer t.lock.release();
            return e.emit(t.pushSink(), "x", .{ .data = data });
        }
    }.one;

    // Ended by the server: the reason, the answer, the end of the body.
    {
        const stream = try live.connect();
        defer stream.close(io);
        try sendAll(io, stream, stream_wire);
        try waitFor(io, &listens, oneListen);
        try testing.expectEqual(1, try emit(&transport, &ev, "{\"n\":1}"));
        _ = events_clock.ms.fetchAdd(30_000, .monotonic);
        var rbuf: [4096]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var got: std.Io.Writer.Allocating = .init(gpa);
        defer got.deinit();
        // `runEvents` sends it without anyone else's doing.
        while (std.mem.find(u8, got.written(), "events/heartbeat") == null) _ = try sr.interface.stream(&got.writer, .limited(4096));
        transport.lock.acquire();
        const n = try ev.terminate(transport.pushSink(), "x", mcp.events.forbidden("over"), null);
        transport.lock.release();
        try testing.expectEqual(1, n);
        _ = try sr.interface.streamRemaining(&got.writer);
        const text = got.written();
        var at: usize = 0;
        for ([_][]const u8{ "HTTP/1.1 200", "text/event-stream", "events/active", "events/event", "\"data\":{\"n\":1}", "events/heartbeat", "events/terminated", "\"id\":7,\"result\"", "0\r\n\r\n" }) |part| {
            at = std.mem.findPos(u8, text, at, part) orelse return error.TestUnexpectedResult;
        }
        try testing.expectEqual(1, countOf(text, "\"id\":7,\"result\""));
        try waitFor(io, &listens, noListen);
    }
    // Ended by the transport: the answer.
    {
        const stream = try live.connect();
        defer stream.close(io);
        try sendAll(io, stream, stream_wire);
        try waitFor(io, &listens, oneListen);
        listens.finishAll();
        var buf: [4096]u8 = undefined;
        const text = readToEnd(io, stream, &buf);
        try testing.expectEqual(1, countOf(text, "\"id\":7,\"result\""));
        try testing.expect(std.mem.find(u8, text, "terminated") == null);
        try waitFor(io, &listens, noListen);
    }
    // Ended by the client.
    {
        const stream = try live.connect();
        try sendAll(io, stream, stream_wire);
        try waitFor(io, &listens, oneListen);
        stream.close(io);
        try waitFor(io, &listens, noListen);
        try testing.expectEqual(0, try emit(&transport, &ev, "{}"));
    }
    transport.lock.acquire();
    defer transport.lock.release();
    try testing.expectEqual(0, ev.subscriptionCount());
}

test "events: a client that reads late gets every event, whatever the queue holds" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var ev = try buildEvents(&server);
    defer ev.deinit();
    ev.options.ring_bytes = 64 * 1024 * 1024;
    try ev.attach(&server);
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    // One byte: the queue is as large as one event needs, no larger.
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock(), .listen_queue_bytes = 1 };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    const stream = try live.connect();
    defer stream.close(io);
    try sendAll(io, stream, stream_wire);
    try waitFor(io, &listens, oneListen);
    const data = try gpa.alloc(u8, 30_000);
    defer gpa.free(data);
    @memset(data, 'a');
    data[0..6].* = "{\"d\":\"".*;
    data[data.len - 2 ..][0..2].* = "\"}".*;
    // Until the socket and the queue are full (how much a socket takes is the
    // kernel's choice), then twenty more.
    var sent: usize = 0;
    var waiting: usize = 0;
    while (waiting < 20) : (sent += 1) {
        try testing.expect(sent < 1000);
        transport.lock.acquire();
        defer transport.lock.release();
        if (try ev.emit(transport.pushSink(), "x", .{ .data = data }) == 0 or waiting != 0) waiting += 1;
    }
    var clock_task = try io.concurrent(runEventsWrap, .{ &transport, io });
    defer clock_task.cancel(io);
    var rbuf: [64 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var got: std.Io.Writer.Allocating = .init(gpa);
    defer got.deinit();
    var from: usize = 0;
    var events_seen: usize = 0;
    while (events_seen < sent) {
        _ = try sr.interface.stream(&got.writer, .limited(64 * 1024));
        // A name cut in two by the end of what is here is found next time.
        while (std.mem.findPos(u8, got.written(), from, "\"eventId\"")) |at| : (events_seen += 1) from = at + 1;
    }
    try testing.expect(std.mem.find(u8, got.written(), "\"truncated\":true") == null);
}

test "events: a stream ended while its client is behind still says why, after what was queued" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var ev = try buildEvents(&server);
    defer ev.deinit();
    ev.options.ring_bytes = 64 * 1024 * 1024;
    try ev.attach(&server);
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock(), .listen_queue_bytes = 1 };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    const stream = try live.connect();
    defer stream.close(io);
    try sendAll(io, stream, stream_wire);
    try waitFor(io, &listens, oneListen);
    const data = try gpa.alloc(u8, 30_000);
    defer gpa.free(data);
    @memset(data, 'a');
    data[0..6].* = "{\"d\":\"".*;
    data[data.len - 2 ..][0..2].* = "\"}".*;
    // Until the queue refuses many in a row: the socket is full too.
    var taken: usize = 0;
    var refused: usize = 0;
    var tries: usize = 0;
    while (refused < 20) : (tries += 1) {
        try testing.expect(tries < 1000);
        {
            transport.lock.acquire();
            defer transport.lock.release();
            const before = ev.subs.items[0].kind.stream.seq;
            const wrote = try ev.emit(transport.pushSink(), "x", .{ .data = data });
            taken += @intCast(ev.subs.items[0].kind.stream.seq - before);
            refused = if (wrote == 0) refused + 1 else 0;
        }
        sleepMs(io, 2);
    }
    {
        transport.lock.acquire();
        defer transport.lock.release();
        try testing.expectEqual(1, try ev.terminate(transport.pushSink(), "x", mcp.events.forbidden("over"), null));
        try testing.expectEqual(0, ev.subscriptionCount());
    }
    var rbuf: [64 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var got: std.Io.Writer.Allocating = .init(gpa);
    defer got.deinit();
    _ = try sr.interface.streamRemaining(&got.writer);
    const text = got.written();
    try testing.expectEqual(taken, countOf(text, "\"eventId\""));
    var at = std.mem.findLast(u8, text, "\"eventId\"").?;
    for ([_][]const u8{ "events/terminated", "\"message\":\"over\"", "\"id\":7,\"result\"", "0\r\n\r\n" }) |part| {
        at = std.mem.findPos(u8, text, at, part) orelse return error.TestUnexpectedResult;
    }
    try testing.expectEqual(1, countOf(text, "\"id\":7,\"result\""));
    try waitFor(io, &listens, noListen);
}

/// Slots of a std map's table that are not empty. A removed key must leave
/// none behind: `std.HashMap` keeps a tombstone there (its `metadata`), which
/// every later lookup walks over. An array hash map small enough for byte
/// slots is read through its index header: (entry, distance) pairs, entry
/// 0xff = empty; with no index yet it is searched linearly.
fn slotsInUse(map: anytype) !usize {
    var n: usize = 0;
    if (comptime @hasField(@TypeOf(map.*), "metadata")) {
        for (0..map.capacity()) |i| {
            if (!map.metadata.?[i].isFree()) n += 1;
        }
    } else {
        const header = map.index_header orelse return map.count();
        try testing.expect(header.bit_index <= 8);
        const pairs = @as([*]const u8, @ptrCast(header)) + @sizeOf(@TypeOf(header.*));
        for (0..@as(usize, 1) << @intCast(header.bit_index)) |i| {
            if (pairs[2 * i] != 0xff) n += 1;
        }
    }
    return n;
}

test "Sessions: sessions that come and go leave no dead slot in the registry" {
    var s = Sessions.init(testing.allocator);
    defer s.deinit();
    var ids: [50][32]u8 = undefined;
    for (0..2000) |i| {
        const at = i % ids.len;
        if (i >= ids.len) _ = s.destroy(&ids[at]).?;
        const made = try s.create();
        ids[at] = made.id[0..32].*;
    }
    try testing.expectEqual(@as(usize, 50), s.map.count());
    try testing.expectEqual(@as(usize, 50), try slotsInUse(&s.map));
    try testing.expectEqual(@as(usize, 50), try slotsInUse(&s.by_tag));
    for (&ids) |*id| try testing.expect(s.exists(id));
}

test "Listens: streams that open and close leave no dead slot in the registry" {
    var l = Listens.init(testing.allocator);
    defer l.deinit();
    var held: Held = undefined; // only its address is stored
    for (0..2000) |i| {
        if (i >= 50) l.remove(i - 50);
        try l.add(i, &held);
    }
    try testing.expectEqual(@as(usize, 50), l.count());
    try testing.expectEqual(@as(usize, 50), try slotsInUse(&l.map));
    try testing.expect(l.heldOf(1999) != null);
    try testing.expect(l.heldOf(1949) == null);
}

// ── delta mutation 2026-12-28: the events work ──────────────────────────────

/// An `out` for `serveStream` that keeps every byte offered to it, the writes
/// (one per flush, `segment_ends`) and can fail the writes that hold `fail_on`.
const Tap = struct {
    writer: Writer,
    buffer: [8192]u8 = undefined,
    all: std.ArrayList(u8) = .empty,
    segment_ends: std.ArrayList(usize) = .empty,
    fail_on: []const u8 = "",
    failures_left: usize = 0,
    ctx: ?*anyopaque = null,
    on_write: ?*const fn (ctx: ?*anyopaque, segment: []const u8) void = null,

    fn setUp(tap: *Tap) void {
        tap.* = .{ .writer = .{ .vtable = &.{ .drain = drain }, .buffer = undefined } };
        tap.writer.buffer = &tap.buffer;
    }

    fn deinit(tap: *Tap) void {
        tap.all.deinit(testing.allocator);
        tap.segment_ends.deinit(testing.allocator);
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const tap: *Tap = @alignCast(@fieldParentPtr("writer", w));
        const gpa = testing.allocator;
        const from = tap.all.items.len;
        tap.all.appendSlice(gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            tap.all.appendSlice(gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        for (0..splat) |_| tap.all.appendSlice(gpa, data[data.len - 1]) catch return error.WriteFailed;
        n += data[data.len - 1].len * splat;
        tap.segment_ends.append(gpa, tap.all.items.len) catch return error.WriteFailed;
        const segment = tap.all.items[from..];
        const fail = tap.failures_left != 0 and std.mem.find(u8, segment, tap.fail_on) != null;
        if (fail) tap.failures_left -= 1;
        if (tap.on_write) |f| f(tap.ctx, segment);
        return if (fail) error.WriteFailed else n;
    }

    /// The write that holds `part`.
    fn segmentWith(tap: *const Tap, part: []const u8) ?[]const u8 {
        var from: usize = 0;
        for (tap.segment_ends.items) |end| {
            if (std.mem.find(u8, tap.all.items[from..end], part) != null) return tap.all.items[from..end];
            from = end;
        }
        return null;
    }
};

/// One request, without a socket.
fn serveOnce(handler: http.Server.Handler, context: ?*anyopaque, wire: []const u8, out: *Writer) void {
    var in: Reader = .fixed(wire);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [2048]u8 = undefined;
    var response_body_buf: [4096]u8 = undefined;
    var chunk_buf: [256]u8 = undefined;
    http.Server.serveStream(.{ .handler = handler, .context = context, .server_name = null }, &in, out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
}

const plain_get = "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
const progress_line = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}";
const note_line = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}";
const answer_line = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";

test "mutation 2026-12-28: an adapter skips blank lines, keeps a trailing part line and gives its buffer back" {
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    defer adapter.deinit();
    try adapter.writer.writeAll("\n\r\n");
    try adapter.writer.flush();
    try testing.expectEqual(0, adapter.queue.items.len);
    try testing.expect(!adapter.started);
    try adapter.writer.writeAll("no newline");
    adapter.finish();
    try testing.expectEqualStrings("data: no newline\n\n", adapter.queue.items);
    try testing.expectEqual(0, adapter.pending.capacity);
    // A client that is gone takes nothing more.
    adapter.failed = true;
    try testing.expectError(error.WriteFailed, adapter.emitLine(note_line));
    try testing.expectEqualStrings("data: no newline\n\n", adapter.queue.items);
}

test "mutation 2026-12-28: past the bound only the newest progress waits, a line of exactly the bound does not" {
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    defer adapter.deinit();
    adapter.progress_limit = progress_line.len;
    try adapter.emitLine(progress_line);
    try testing.expectEqual(0, adapter.late.items.len);
    try testing.expect(std.mem.find(u8, adapter.queue.items, progress_line) != null);

    // A long one waits; a shorter one, which would fit, takes its place.
    adapter.queue.clearRetainingCapacity();
    const long = progress_line[0 .. progress_line.len - 1] ++ ",\"more\":\"xxxxxxxx\"}";
    try adapter.emitLine(long);
    try testing.expectEqualStrings(long, adapter.late.items);
    try adapter.emitLine(progress_line);
    try testing.expectEqualStrings(progress_line, adapter.late.items);
    try testing.expectEqual(0, adapter.queue.items.len);
}

test "mutation 2026-12-28: a held response that is not alone after all is streamed before what follows" {
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    defer adapter.deinit();
    adapter.hold_lone_response = true;
    try adapter.emitLine(answer_line);
    try testing.expect(adapter.held != null);
    try adapter.emitLine(note_line);
    try testing.expectEqual(null, adapter.held);
    try testing.expectEqualStrings("data: " ++ answer_line ++ "\n\ndata: " ++ note_line ++ "\n\n", adapter.queue.items);
}

/// Allocates as `testing.allocator` does, and commits the stream meanwhile, as
/// a comment of the feeder would while `emitLine` is still parsing its line.
const CommitsMeanwhile = struct {
    adapter: *SseAdapter,

    fn allocator(self: *CommitsMeanwhile) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *CommitsMeanwhile = @ptrCast(@alignCast(ctx));
        self.adapter.started = true;
        return testing.allocator.rawAlloc(len, a, ra);
    }
    fn resize(_: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        return testing.allocator.rawResize(m, a, len, ra);
    }
    fn remap(_: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        return testing.allocator.rawRemap(m, a, len, ra);
    }
    fn free(_: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(m, a, ra);
    }
};

test "mutation 2026-12-28: a response is not held back once a comment has committed the stream meanwhile" {
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    var commits: CommitsMeanwhile = .{ .adapter = &adapter };
    adapter.gpa = commits.allocator();
    defer adapter.deinit();
    adapter.hold_lone_response = true;
    try adapter.emitLine(answer_line);
    try testing.expectEqual(null, adapter.held);
    try testing.expectEqualStrings("data: " ++ answer_line ++ "\n\n", adapter.queue.items);
}

test "mutation 2026-12-28: an event that finds no memory leaves no part of itself in the queue" {
    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(failing.allocator(), undefined, &buf);
    defer adapter.deinit();
    try adapter.enqueue("a");
    // Room for the start of the next event (`data: `), not for all of it.
    adapter.queue.shrinkAndFree(failing.allocator(), adapter.queue.items.len);
    try adapter.queue.ensureTotalCapacityPrecise(failing.allocator(), adapter.queue.items.len + 8);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try testing.expectError(error.WriteFailed, adapter.enqueue(&@as([100]u8, @splat('x'))));
    try testing.expectEqualStrings("data: a\n\n", adapter.queue.items);
}

test "mutation 2026-12-28: the feeder writes a late progress, and nothing once the client is gone" {
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    defer adapter.deinit();
    var feeder: Feeder = .{ .adapter = &adapter, .io = null };
    try testing.expectEqual(.wait, feeder.next());
    try adapter.late.appendSlice(testing.allocator, progress_line);
    try testing.expectEqual(.write, feeder.next());
    try adapter.enqueue(note_line);
    adapter.failed = true;
    try testing.expectEqual(.wait, feeder.next());
}

test "mutation 2026-12-28: a queued response starts no feeder task, a notification does" {
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    defer adapter.deinit();
    // An `Io` that can start nothing: an attempt shows as `io` set to null.
    var feeder: Feeder = .{ .adapter = &adapter, .io = std.Io.failing };
    adapter.feeder = &feeder;
    try adapter.emitLine(answer_line);
    try testing.expect(feeder.io != null);
    try adapter.emitLine(note_line);
    try testing.expectEqual(null, feeder.io);
}

test "mutation 2026-12-28: a line without the response prefix is no answer, however short or whatever it holds" {
    try testing.expect(!SseAdapter.isAnswer("{}"));
    try testing.expect(!SseAdapter.isAnswer("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/x\",\"params\":{\"a\":1,\"result\":2}}"));
}

test "mutation 2026-12-28: the feeder takes stream_io, then the keep-alive's Io, then the request's where it can block" {
    var server = try buildServer(testing.allocator);
    defer server.deinit();
    var live: std.meta.Child(std.meta.Child(@FieldType(http.Server.Request, "h2_live"))) = undefined;
    var req: http.Server.Request = undefined;
    req.io = std.Io.failing;
    req.h2_live = null;
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    defer adapter.deinit();
    var transport: Transport = .{ .gpa = testing.allocator, .server = &server, .lock = .none };
    transport.post_keepalive = .{ .io = testing.io, .interval_ms = 1000 };
    try testing.expectEqual(testing.io.userdata, Feeder.init(&transport, &req, &adapter).io.?.userdata);
    transport.post_keepalive = null;
    transport.stream_io = testing.io;
    try testing.expectEqual(testing.io.userdata, Feeder.init(&transport, &req, &adapter).io.?.userdata);
    transport.stream_io = null;
    try testing.expectEqual(std.Io.failing.vtable, Feeder.init(&transport, &req, &adapter).io.?.vtable);
    // HTTP/2 handlers as fibers of one thread: a task would not run.
    live.can_block = false;
    req.h2_live = &live;
    try testing.expectEqual(null, Feeder.serverIo(&req));
}

const AdapterProbe = struct {
    case: enum { gone_queue, late, gone_comment, failing_comment },
    ok: bool = false,

    fn handler(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
        const probe: *AdapterProbe = @ptrCast(@alignCast(req.context.?));
        var buf: [64]u8 = undefined;
        var adapter = SseAdapter.init(testing.allocator, res, &buf);
        defer adapter.deinit();
        switch (probe.case) {
            .gone_queue => {
                try adapter.enqueue(note_line);
                adapter.failed = true;
                adapter.writeOut();
                probe.ok = true;
            },
            .late => {
                adapter.progress_limit = 0;
                try adapter.emitLine(progress_line);
                probe.ok = adapter.late.items.len != 0;
                adapter.writeOut();
            },
            .gone_comment => {
                adapter.failed = true;
                probe.ok = !adapter.comment() and !adapter.started;
            },
            .failing_comment => probe.ok = !adapter.comment() and adapter.failed,
        }
    }
};

test "mutation 2026-12-28: what an adapter writes, and what it does not once the client is gone" {
    const cases = [_]struct { @FieldType(AdapterProbe, "case"), []const u8, bool }{
        .{ .gone_queue, note_line, false },
        .{ .late, progress_line, true },
        .{ .gone_comment, ": keep-alive", false },
        .{ .failing_comment, ": keep-alive", true },
    };
    for (cases) |c| {
        var tap: Tap = undefined;
        tap.setUp();
        defer tap.deinit();
        if (c[0] == .failing_comment) {
            tap.fail_on = "keep-alive";
            tap.failures_left = 1;
        }
        var probe: AdapterProbe = .{ .case = c[0] };
        serveOnce(AdapterProbe.handler, &probe, plain_get, &tap.writer);
        try testing.expect(probe.ok);
        try testing.expectEqual(c[2], std.mem.find(u8, tap.all.items, c[1]) != null);
    }
}

/// Keeps what the transport's middleware returned.
const Returned = struct {
    var last: ?anyerror = null;

    fn middleware(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        next.run(ctx) catch |err| {
            last = err;
            return err;
        };
    }
};

test "mutation 2026-12-28: an initialize answer the client did not take releases its session and is an error" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(.{ .run = Returned.middleware });
    try r.use(transport.middleware());
    var tap: Tap = undefined;
    tap.setUp();
    defer tap.deinit();
    tap.fail_on = "\"result\"";
    tap.failures_left = 1;
    Returned.last = null;
    serveOnce(r.handler(), &r, postAccept("text/event-stream", init_body), &tap.writer);
    try testing.expectEqual(0, tap.failures_left);
    try testing.expectEqual(0, sessions.map.count());
    try testing.expectEqual(@as(?anyerror, error.WriteFailed), Returned.last);
}

test "mutation 2026-12-28: the last event of a modern stream leaves in the write that ends the response" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var tap: Tap = undefined;
    tap.setUp();
    defer tap.deinit();
    serveOnce(r.handler(), &r, work_wire, &tap.writer);
    const last = tap.segmentWith("\"id\":7,\"result\"") orelse return error.NoResponse;
    try testing.expect(std.mem.endsWith(u8, last, "0\r\n\r\n"));
}

test "mutation 2026-12-28: a stream the client left is no error, a response lost for want of memory is one" {
    var server = try buildServer(testing.allocator);
    defer server.deinit();
    const transport: Transport = .{ .gpa = testing.allocator, .server = &server, .lock = .none };
    var buf: [64]u8 = undefined;
    var adapter = SseAdapter.init(testing.allocator, undefined, &buf);
    defer adapter.deinit();
    adapter.started = true;
    // Neither path reaches the context.
    try testing.expectError(error.WriteFailed, modernStreamTail(&transport, undefined, &adapter, error.WriteFailed));
    try testing.expectError(error.OutOfMemory, modernStreamTail(&transport, undefined, &adapter, error.OutOfMemory));
    adapter.failed = true;
    try modernStreamTail(&transport, undefined, &adapter, error.WriteFailed);
}

test "mutation 2026-12-28: a blank line reaches no listen, a session push that finds no memory fails the write" {
    var listens = Listens.init(testing.allocator);
    defer listens.deinit();
    var held: Held = .{ .gpa = testing.allocator, .limit = 64, .on_full = .end_stream };
    defer held.deinit();
    try listens.add(7, &held);
    listens.cur_peer = 7;
    try listens.feed.writeAll("\n");
    try testing.expectEqual(0, held.early.items.len);

    var failing: testing.FailingAllocator = .init(testing.allocator, .{});
    var sessions = Sessions.init(failing.allocator());
    defer sessions.deinit();
    const made = try sessions.create();
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    listens.cur_peer = made.tag;
    listens.cur_sessions = &sessions;
    try testing.expectError(error.WriteFailed, listens.feed.writeAll(note_line ++ "\n"));
}

test "mutation 2026-12-28: before the response is committed a message of exactly the queue's size fits, and only end_stream ends on overflow" {
    var held: Held = .{ .gpa = testing.allocator, .limit = 8, .on_full = .end_stream };
    defer held.deinit();
    try held.send("12345678");
    var kept: Held = .{ .gpa = testing.allocator, .limit = 8, .on_full = .reject };
    defer kept.deinit();
    try testing.expectError(error.Full, kept.send("123456789"));
    try kept.send("1");
}

test "mutation 2026-12-28: the first close handed to a held stream is the one it sends" {
    var server = try buildServer(testing.allocator);
    defer server.deinit();
    var listens = Listens.init(testing.allocator);
    defer listens.deinit();
    const transport: Transport = .{ .gpa = testing.allocator, .server = &server, .lock = .none, .listens = &listens };
    var held: Held = .{ .gpa = testing.allocator, .limit = 8, .on_full = .reject };
    defer held.deinit();
    try listens.add(7, &held);
    const sink = transport.pushSink();
    sink.end.?(sink.ctx, 7, "first");
    sink.end.?(sink.ctx, 7, "second");
    try testing.expectEqualStrings("first", held.last);
}

/// Counts the takes of the transport lock; `enough` is set at the fiftieth.
const CountingLock = struct {
    takes: std.atomic.Value(u32) = .init(0),
    enough: std.Io.Event = .unset,

    fn lock(ctx: ?*anyopaque) void {
        const self: *CountingLock = @ptrCast(@alignCast(ctx.?));
        if (self.takes.fetchAdd(1, .acq_rel) == 49) self.enough.set(testing.io);
    }
    fn unlock(_: ?*anyopaque) void {}
    fn allow(_: ?*anyopaque, _: *const mcp.events.Subscriber) @typeInfo(@typeInfo(mcp.events.AuthorizeFn).pointer.child).@"fn".return_type.? {
        return null;
    }
};

test "mutation 2026-12-28: runEvents leaves the lock alone for a moment, even with work due at once" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    // Asked again at every tick: the stream is always due.
    var ev: mcp.events.Events = try .init(gpa, testing.io, .{ .clock = .{ .now = events_clock.now }, .reauthorize_ms = 0 });
    defer ev.deinit();
    try ev.addType(.{ .name = "x", .description = "d", .input_schema = "{\"type\":\"object\"}", .authorize = CountingLock.allow });
    try ev.attach(&server);
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var held: Held = .{ .gpa = gpa, .limit = 64 * 1024, .on_full = .reject };
    defer held.deinit();
    try listens.add(7, &held);
    var ack: std.Io.Writer.Allocating = .init(gpa);
    defer ack.deinit();
    try server.handleMessageFrom("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"events/stream\",\"params\":{\"name\":\"x\"," ++ modern_meta ++ "}}", &ack.writer, 7);
    try testing.expectEqual(1, ev.subscriptionCount());
    var counting: CountingLock = .{};
    const transport: Transport = .{ .gpa = gpa, .server = &server, .listens = &listens, .lock = .{ .ctx = &counting, .lockFn = CountingLock.lock, .unlockFn = CountingLock.unlock } };
    const started = std.Io.Clock.awake.now(testing.io);
    var task = try testing.io.concurrent(runEventsWrap, .{ &transport, testing.io });
    defer task.cancel(testing.io);
    try counting.enough.waitTimeout(testing.io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
    // 49 waits of at least a millisecond lie between the first take and the fiftieth.
    try testing.expect(started.durationTo(std.Io.Clock.awake.now(testing.io)).toMilliseconds() >= 49);
}

test "mutation 2026-12-28: a modern listen answered as JSON leaves the shared peer's state alone" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    _ = runWire(&r, post("/mcp", "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"), &buf);
    try testing.expectEqual(1, server.peers.items.len);
    const got = runWire(&r, listen_wire_json, &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    try testing.expectEqual(1, server.peers.items.len);
}

test "mutation 2026-12-28: without the events extension events/stream is an unknown method, listens or not" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = &listens };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    try testing.expect(std.mem.startsWith(u8, runWire(&r, stream_wire, &buf), "HTTP/1.1 404"));
}

test "mutation 2026-12-28: a subscriptions/listen sent as a notification is 202 and nothing is held" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    // The idle bound only keeps a regression from hanging.
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = &listens, .listen_hold = .{ .idle_timeout_ms = 20 } };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var buf: [8192]u8 = undefined;
    const wire = postHeaders(sse_accept ++ "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: subscriptions/listen\r\n", "{\"jsonrpc\":\"2.0\",\"method\":\"subscriptions/listen\",\"params\":{" ++ modern_meta ++ ",\"notifications\":{\"toolsListChanged\":true}}}");
    const got = runWire(&r, wire, &buf);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 202"));
}

/// The one listen is held: its response is committed and the hold began.
fn listenOpen(l: *Listens) bool {
    lockSpin(&l.lock);
    defer l.lock.unlock();
    if (l.map.count() != 1) return false;
    const h = l.map.values()[0];
    lockSpin(&h.lock);
    defer h.lock.unlock();
    return h.open;
}

test "mutation 2026-12-28: a listen with a queue allowance of 0 is held, and a client that stops sending gets no close" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock(), .listen_queue_bytes = 0 };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    const stream = try live.connect();
    defer stream.close(io);
    try sendAll(io, stream, listen_wire);
    try waitFor(io, &listens, listenOpen);
    // The client's close is its cancellation; half of it still reads.
    try stream.shutdown(io, .send);
    var buf: [8192]u8 = undefined;
    const got = readToEnd(io, stream, &buf);
    try testing.expect(std.mem.find(u8, got, "notifications/subscriptions/acknowledged") != null);
    try testing.expect(std.mem.find(u8, got, "\"id\":\"listen-1\",\"result\"") == null);
    try waitFor(io, &listens, noListen);
}

/// A transport lock that only notifies: once, right after the call that
/// registered the listen released it, before its acknowledgment is written.
const NotifyAfterRegister = struct {
    server: *mcp.Server,
    listens: *Listens,
    transport: *Transport = undefined,
    done: bool = false,

    fn lock(_: ?*anyopaque) void {}
    fn unlock(ctx: ?*anyopaque) void {
        const self: *NotifyAfterRegister = @ptrCast(@alignCast(ctx.?));
        if (self.done or self.listens.count() != 1) return;
        self.done = true;
        _ = self.server.notifyListChanged(self.transport.pushSink(), .tools);
    }
};

test "mutation 2026-12-28: a listen that cannot be held delivers what arrived meanwhile and then the graceful close" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var hook: NotifyAfterRegister = .{ .server = &server, .listens = &listens };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = .{ .ctx = &hook, .lockFn = NotifyAfterRegister.lock, .unlockFn = NotifyAfterRegister.unlock } };
    hook.transport = &transport;
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    live.server.options.max_held_responses = 0;
    const stream = try live.connect();
    defer stream.close(io);
    try sendAll(io, stream, listen_wire);
    var buf: [8192]u8 = undefined;
    const got = readToEnd(io, stream, &buf);
    const ack = std.mem.find(u8, got, "notifications/subscriptions/acknowledged") orelse return error.NoAck;
    const changed = std.mem.findPos(u8, got, ack, "notifications/tools/list_changed") orelse return error.Lost;
    try testing.expect(std.mem.findPos(u8, got, changed, "\"id\":\"listen-1\",\"result\"") != null);
}

test "mutation 2026-12-28: nothing more is written to a listen whose acknowledgment could not be written" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .listens = &listens };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var tap: Tap = undefined;
    tap.setUp();
    defer tap.deinit();
    const Notify = struct {
        server: *mcp.Server,
        transport: *Transport,
        sent: usize = 0,

        // Lands in the listen's early queue: the response is not committed.
        fn onWrite(ctx: ?*anyopaque, segment: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.find(u8, segment, "acknowledged") == null or self.sent != 0) return;
            self.sent = self.server.notifyListChanged(self.transport.pushSink(), .tools);
        }
    };
    var notify: Notify = .{ .server = &server, .transport = &transport };
    tap.ctx = &notify;
    tap.on_write = Notify.onWrite;
    tap.fail_on = "acknowledged";
    tap.failures_left = 1;
    serveOnce(r.handler(), &r, listen_wire, &tap.writer);
    try testing.expectEqual(1, notify.sent);
    try testing.expectEqual(null, std.mem.find(u8, tap.all.items, "list_changed"));
}

/// A tool whose progress must reach the client while it is still running.
const Stepwise = struct {
    var first_seen: std.Io.Event = .unset;
    var next_seen: std.Io.Event = .unset;
    var wait_first_ms: u32 = 0;
    var second_step: bool = false;
    var arrived: bool = false;
    var first_at: ?std.Io.Timestamp = null;
    var comment_at: ?std.Io.Timestamp = null;

    fn tool(_: ?*anyopaque, call: *mcp.ToolCall) bool {
        const limit: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };
        sleepMs(testing.io, wait_first_ms);
        call.reportProgress(1, 2, "step one");
        first_seen.waitTimeout(testing.io, limit) catch {};
        if (second_step) {
            sleepMs(testing.io, 50); // the feeder is back in its wait
            call.reportProgress(2, 2, "step two");
        }
        arrived = if (next_seen.waitTimeout(testing.io, limit)) |_| true else |_| false;
        call.write("{}");
        return false;
    }

    fn onWrite(_: ?*anyopaque, segment: []const u8) void {
        if (std.mem.find(u8, segment, "step one") != null) {
            first_at = std.Io.Clock.awake.now(testing.io);
            first_seen.set(testing.io);
        }
        if (second_step and std.mem.find(u8, segment, "step two") != null) next_seen.set(testing.io);
        if (!second_step and first_at != null and comment_at == null and std.mem.find(u8, segment, ": keep-alive") != null) {
            comment_at = std.Io.Clock.awake.now(testing.io);
            next_seen.set(testing.io);
        }
    }

    fn run(second: bool, delay_ms: u32, keepalive_ms: ?u32) !void {
        const gpa = testing.allocator;
        first_seen = .unset;
        next_seen = .unset;
        second_step = second;
        wait_first_ms = delay_ms;
        arrived = false;
        first_at = null;
        comment_at = null;
        var server = try buildServer(gpa);
        defer server.deinit();
        try server.addTool(.{ .name = "steps", .description = "d", .input_schema = "{\"type\":\"object\"}", .handler = tool });
        var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .stream_io = testing.io };
        if (keepalive_ms) |ms| transport.post_keepalive = .{ .io = testing.io, .interval_ms = ms };
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(transport.middleware());
        var tap: Tap = undefined;
        tap.setUp();
        defer tap.deinit();
        tap.on_write = onWrite;
        const wire = postHeaders(sse_accept ++ "MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/call\r\nMcp-Name: steps\r\n", "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"steps\",\"arguments\":{},\"_meta\":{\"progressToken\":1," ++ modern_meta["\"_meta\":{".len..] ++ "}}");
        serveOnce(r.handler(), &r, wire, &tap.writer);
        try testing.expect(arrived);
    }
};

test "mutation 2026-12-28: a second progress wakes the feeder that wrote the first" {
    try Stepwise.run(true, 0, null);
}

test "mutation 2026-12-28: the keep-alive interval counts from the last write" {
    try Stepwise.run(false, 300, 500);
    try testing.expect(Stepwise.first_at.?.durationTo(Stepwise.comment_at.?).toMilliseconds() >= 500);
}

// ── the share of one client address ────────────────────────────────────────

test "max_sessions_per_address: the name of an address is under a key its table draws, so two tables name one address differently" {
    var x: HostNames = .{ .key = @splat(0) };
    var y: HostNames = .{ .key = @splat(0) };
    const a = try std.Io.net.IpAddress.parse("192.0.2.1", 1);
    const in_x = x.of(a);
    try testing.expect(in_x != y.of(a));
    try testing.expect(!std.mem.eql(u8, &x.key, &y.key));
    // One table names it the same every time.
    try testing.expectEqual(in_x, x.of(a));
}

test "max_sessions_per_address: an address has so many sessions and is refused the next while they are in use; another address is served; a session that ends gives its place back" {
    const gpa = testing.allocator;
    const parse = std.Io.net.IpAddress.parse;
    var s = Sessions.init(gpa);
    defer s.deinit();
    s.max_sessions = 8;
    try testing.expectEqual(@as(usize, 2), s.perAddress());
    const a = try parse("192.0.2.1", 1000);
    const b = try parse("192.0.2.2", 1000);

    const first = try s.createFor(false, a);
    // Another port is the same client.
    const second = try s.createFor(false, try parse("192.0.2.1", 2000));
    try testing.expectEqual(@as(usize, 2), s.sessionsOf(a));
    try testing.expectError(error.TooManySessions, s.createFor(false, a));
    try testing.expectEqual(@as(u64, 1), s.refusedForAddress());
    // Nothing was made for it, and nothing taken away.
    try testing.expectEqual(@as(usize, 2), s.map.count());
    try testing.expect(s.hasTag(first.tag) and s.hasTag(second.tag));

    const other = try s.createFor(false, b);
    try testing.expectEqual(@as(?u64, null), other.evicted);
    try testing.expectEqual(@as(usize, 1), s.sessionsOf(b));
    try testing.expectEqual(@as(usize, 2), s.sessionsOf(a));

    try testing.expectEqual(@as(?u64, first.tag), s.destroy(first.id));
    try testing.expectEqual(@as(usize, 1), s.sessionsOf(a));
    const again = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, null), again.evicted);
    try testing.expectEqual(@as(usize, 2), s.sessionsOf(a));
    try testing.expectError(error.TooManySessions, s.createFor(false, a));
    try testing.expectEqual(@as(u64, 2), s.refusedForAddress());

    // The table of addresses is as large as those that have a session.
    try testing.expectEqual(@as(usize, 2), s.hosts.count());
    _ = s.destroy(other.id);
    try testing.expectEqual(@as(usize, 1), s.hosts.count());
    _ = s.destroy(second.id);
    _ = s.destroy(again.id);
    try testing.expectEqual(@as(usize, 0), s.hosts.count());
    try testing.expectEqual(@as(usize, 0), s.sessionsOf(a));
}

test "max_sessions_per_address: past its share an address gets the place of its own least recently used idle session, and nobody else's" {
    const gpa = testing.allocator;
    const parse = std.Io.net.IpAddress.parse;
    var s = Sessions.init(gpa);
    defer s.deinit();
    s.max_sessions = 8;
    s.max_sessions_per_address = 2;
    s.max_idle_ns = 0; // every session is idle at once
    const a = try parse("192.0.2.1", 1000);
    const b = try parse("192.0.2.2", 1000);
    const c = try parse("192.0.2.3", 1000);

    // The least recently used of all is another client's.
    const b1 = try s.createFor(false, b);
    const a1 = try s.createFor(false, a);
    const a2 = try s.createFor(false, a);
    // `a1` is used again, so `a2` is the address's least recently used.
    try testing.expectEqual(@as(?u64, a1.tag), s.tagOf(a1.id));
    const a3 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, a2.tag), a3.evicted);
    try testing.expect(s.hasTag(b1.tag) and s.hasTag(a1.tag) and !s.hasTag(a2.tag));
    try testing.expectEqual(@as(usize, 2), s.sessionsOf(a));
    try testing.expectEqual(@as(u64, 0), s.refusedForAddress());

    const a4 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, a1.tag), a4.evicted);
    try testing.expect(s.hasTag(b1.tag));

    // The server's peer table is full: an address at its share still gives up one of its own,
    const a5 = try s.createFor(true, a);
    try testing.expectEqual(@as(?u64, a3.tag), a5.evicted);
    try testing.expect(s.hasTag(b1.tag));
    // and one under its share the least recently used of all, as before.
    const c1 = try s.createFor(true, c);
    try testing.expectEqual(@as(?u64, b1.tag), c1.evicted);
    try testing.expectEqual(@as(usize, 0), s.sessionsOf(b));
    try testing.expectEqual(@as(usize, 2), s.sessionsOf(a));
    try testing.expectEqual(@as(usize, 1), s.sessionsOf(c));

    // Sessions that are in use are not given up: the address is refused.
    s.max_idle_ns = std.math.maxInt(u64);
    try testing.expectError(error.TooManySessions, s.createFor(false, a));
    try testing.expectError(error.TooManySessions, s.createFor(true, a));
    try testing.expectEqual(@as(u64, 2), s.refusedForAddress());
    try testing.expect(s.hasTag(a4.tag) and s.hasTag(a5.tag));
}

test "max_sessions_per_address: a session that ends anywhere in its address's order leaves the order of the rest" {
    const gpa = testing.allocator;
    var s = Sessions.init(gpa);
    defer s.deinit();
    s.max_sessions = 16;
    s.max_sessions_per_address = 3;
    s.max_idle_ns = 0;
    const a = try std.Io.net.IpAddress.parse("192.0.2.1", 1000);

    const x1 = try s.createFor(false, a);
    const x2 = try s.createFor(false, a);
    const x3 = try s.createFor(false, a);
    // The one in the middle ends, then the newer of the two that are left, and the address
    // still knows its oldest.
    try testing.expectEqual(@as(?u64, x2.tag), s.destroy(x2.id));
    try testing.expectEqual(@as(?u64, x3.tag), s.destroy(x3.id));
    const y2 = try s.createFor(false, a);
    const y3 = try s.createFor(false, a);
    const y4 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, x1.tag), y4.evicted);
    const y5 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, y2.tag), y5.evicted);
    // Again from three: `y3`, `y4`, `y5` stand for `x1`, `x2`, `x3` below.
    return orderOfTheRest(&s, a, y3, y4, y5);
}

fn orderOfTheRest(s: *Sessions, a: std.Io.net.IpAddress, x1: Sessions.Created, x2: Sessions.Created, x3: Sessions.Created) !void {
    try testing.expectEqual(@as(?u64, x2.tag), s.destroy(x2.id));
    const x4 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, null), x4.evicted);
    const x5 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, x1.tag), x5.evicted);
    // The newest ends.
    try testing.expectEqual(@as(?u64, x5.tag), s.destroy(x5.id));
    const x6 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, null), x6.evicted);
    const x7 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, x3.tag), x7.evicted);
    const x8 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, x4.tag), x8.evicted);
    // The newest is used again, which moves nothing; then the oldest, which makes it the newest.
    try testing.expectEqual(@as(?u64, x8.tag), s.tagOf(x8.id));
    try testing.expectEqual(@as(?u64, x6.tag), s.tagOf(x6.id));
    const x9 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, x7.tag), x9.evicted);
    const x10 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, x8.tag), x10.evicted);
    const x11 = try s.createFor(false, a);
    try testing.expectEqual(@as(?u64, x6.tag), x11.evicted);
    try testing.expectEqual(@as(usize, 3), s.sessionsOf(a));
    try testing.expectEqual(@as(usize, 3), s.map.count());
}

test "max_sessions_per_address: null is a quarter of `max_sessions` and at least 1; 0 counts nothing; a request without an address is counted for nobody; an IPv6 address is its /64" {
    const gpa = testing.allocator;
    const parse = std.Io.net.IpAddress.parse;
    for ([_]struct { max: usize, given: ?usize, share: usize }{
        .{ .max = 10_000, .given = null, .share = 2500 },
        .{ .max = 8, .given = null, .share = 2 },
        .{ .max = 7, .given = null, .share = 1 },
        .{ .max = 3, .given = null, .share = 1 },
        .{ .max = 0, .given = null, .share = 1 },
        .{ .max = 8, .given = 5, .share = 5 },
        .{ .max = 8, .given = 0, .share = 0 },
    }) |case| {
        var s = Sessions.init(gpa);
        defer s.deinit();
        s.max_sessions = case.max;
        s.max_sessions_per_address = case.given;
        try testing.expectEqual(case.share, s.perAddress());
    }

    const a = try parse("192.0.2.1", 1000);
    {
        var s = Sessions.init(gpa);
        defer s.deinit();
        s.max_sessions_per_address = 0;
        for (0..5) |_| _ = try s.createFor(false, a);
        try testing.expectEqual(@as(usize, 0), s.sessionsOf(a));
        try testing.expectEqual(@as(usize, 0), s.hosts.count());
    }
    {
        var s = Sessions.init(gpa);
        defer s.deinit();
        s.max_sessions_per_address = 1;
        for (0..3) |_| _ = try s.createFor(false, null);
        try testing.expectEqual(@as(usize, 0), s.hosts.count());
        // And the counted one beside them has its share.
        _ = try s.createFor(false, a);
        try testing.expectError(error.TooManySessions, s.createFor(false, a));
    }
    {
        var s = Sessions.init(gpa);
        defer s.deinit();
        s.max_sessions_per_address = 1;
        _ = try s.createFor(false, try parse("2001:db8:0:1::1", 1));
        try testing.expectError(error.TooManySessions, s.createFor(false, try parse("2001:db8:0:1:ffff::2", 2)));
        _ = try s.createFor(false, try parse("2001:db8:0:2::1", 1));
        // An IPv4 client written the IPv6 way is that IPv4 client.
        _ = try s.createFor(false, try parse("::ffff:192.0.2.9", 1));
        try testing.expectError(error.TooManySessions, s.createFor(false, try parse("192.0.2.9", 1)));
        // The same four octets at the front of an IPv6 address are another client.
        _ = try s.createFor(false, try parse("c000:209::", 1));
        try testing.expectEqual(@as(usize, 4), s.hosts.count());
    }
}

test "max_sessions_per_address over the transport: the address of the `initialize` is the one counted; its next is 429, another address is served, and after DELETE it is served again" {
    const gpa = testing.allocator;
    const parse = std.Io.net.IpAddress.parse;
    var server = try buildServer(gpa);
    defer server.deinit();
    var sessions = Sessions.init(gpa);
    defer sessions.deinit();
    sessions.max_sessions_per_address = 1;
    var transport = Transport{ .gpa = gpa, .server = &server, .lock = .none, .sessions = &sessions };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    const a = try parse("192.0.2.1", 40000);
    const b = try parse("192.0.2.2", 40000);

    var rbuf: [1024]u8 = undefined;
    var out1: [4096]u8 = undefined;
    const first = runWireFrom(&r, a, postWithSession(&rbuf, "", init_body), &out1);
    try testing.expect(std.mem.startsWith(u8, first, "HTTP/1.1 200"));
    const sid = headerValue(first, "mcp-session-id").?;
    try testing.expectEqual(@as(usize, 1), sessions.sessionsOf(a));

    var out2: [4096]u8 = undefined;
    const second = runWireFrom(&r, a, postWithSession(&rbuf, "", init_body), &out2);
    try testing.expect(std.mem.startsWith(u8, second, "HTTP/1.1 429"));
    try testing.expect(std.mem.endsWith(u8, second, "Too Many Sessions\n"));
    try testing.expectEqual(@as(u64, 1), sessions.refusedForAddress());

    var out3: [4096]u8 = undefined;
    const third = runWireFrom(&r, b, postWithSession(&rbuf, "", init_body), &out3);
    try testing.expect(std.mem.startsWith(u8, third, "HTTP/1.1 200"));

    var out4: [1024]u8 = undefined;
    const gone = runWireFrom(&r, a, deleteWithSession(&rbuf, sid), &out4);
    try testing.expect(std.mem.startsWith(u8, gone, "HTTP/1.1 204"));
    try testing.expectEqual(@as(usize, 0), sessions.sessionsOf(a));
    var out5: [4096]u8 = undefined;
    const again = runWireFrom(&r, a, postWithSession(&rbuf, "", init_body), &out5);
    try testing.expect(std.mem.startsWith(u8, again, "HTTP/1.1 200"));
    try testing.expectEqual(@as(u64, 1), sessions.refusedForAddress());
}

test "Listens.max_per_address: null is a quarter of `mcp.max_listens`; an address has so many and the next is full; a place given back is one more; nothing is counted without an address or a bound" {
    const gpa = testing.allocator;
    const parse = std.Io.net.IpAddress.parse;
    var l = Listens.init(gpa);
    defer l.deinit();
    try testing.expectEqual(@as(usize, mcp.max_listens / 4), l.perAddress());
    try testing.expectEqual(@as(usize, 1024), l.perAddress());
    l.max_per_address = 2;
    const a = try parse("2001:db8:0:1::1", 1);
    const b = try parse("2001:db8:0:2::1", 1);

    const first = l.enter(a);
    try testing.expect(first == .in and first.in != null);
    const second = l.enter(try parse("2001:db8:0:1:ffff::2", 9));
    try testing.expect(second == .in);
    try testing.expectEqual(first.in, second.in);
    try testing.expect(l.enter(a) == .full);
    try testing.expectEqual(@as(usize, 2), l.listensOf(a));
    try testing.expectEqual(@as(u64, 1), l.refusedForAddress());
    const other = l.enter(b);
    try testing.expect(other == .in and other.in != first.in);
    try testing.expectEqual(@as(usize, 2), l.hosts.count());

    l.leave(first.in);
    try testing.expectEqual(@as(usize, 1), l.listensOf(a));
    try testing.expect(l.enter(a) == .in);
    try testing.expect(l.enter(a) == .full);
    l.leave(first.in);
    l.leave(first.in);
    l.leave(other.in);
    try testing.expectEqual(@as(usize, 0), l.hosts.count());
    try testing.expectEqual(@as(u64, 2), l.refusedForAddress());

    // No address, or no bound: let in, and nothing to give back.
    const nobody = l.enter(null);
    try testing.expect(nobody == .in and nobody.in == null);
    l.leave(nobody.in);
    l.max_per_address = 0;
    for (0..5) |_| {
        const e = l.enter(a);
        try testing.expect(e == .in and e.in == null);
    }
    try testing.expectEqual(@as(usize, 0), l.hosts.count());

    // Without memory to count an address it is not let in.
    var none = testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    var dry = Listens.init(none.allocator());
    dry.max_per_address = 1;
    try testing.expect(dry.enter(a) == .no_memory);
    try testing.expectEqual(@as(usize, 0), dry.hosts.count());
}

const ListenShare = struct {
    l: *Listens,
    address: std.Io.net.IpAddress,

    fn none(p: ListenShare) bool {
        return p.l.listensOf(p.address) == 0;
    }
};

test "Listens.max_per_address over a socket: the second listen of an address is 429 and `mcp` is not asked; when the first has ended the next is held" {
    const gpa = testing.allocator;
    var server = try buildServer(gpa);
    defer server.deinit();
    server.push = true;
    var listens = Listens.init(gpa);
    defer listens.deinit();
    listens.max_per_address = 1;
    var mu: IoLock = .{ .io = testing.io };
    var transport = Transport{ .gpa = gpa, .server = &server, .listens = &listens, .lock = mu.lock() };
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(transport.middleware());
    var live: Live = undefined;
    if (!try live.start(&r)) return error.SkipZigTest;
    defer live.stop();
    const io = live.io();
    const local = try std.Io.net.IpAddress.parse("127.0.0.1", 1);

    const first = try live.connect();
    defer first.close(io);
    try sendAll(io, first, listen_wire);
    try waitFor(io, &listens, oneListen);
    try testing.expectEqual(@as(usize, 1), listens.listensOf(local));

    const second = try live.connect();
    defer second.close(io);
    try sendAll(io, second, listen_wire);
    var buf2: [2048]u8 = undefined;
    const refused = readToEnd(io, second, &buf2);
    try testing.expect(std.mem.startsWith(u8, refused, "HTTP/1.1 429"));
    try testing.expect(std.mem.find(u8, refused, "Too Many Listens") != null);
    try testing.expectEqual(@as(u64, 1), listens.refusedForAddress());
    try testing.expectEqual(@as(usize, 1), listens.count());
    // `mcp` has the one listen, and no second one to forget.
    transport.lock.acquire();
    const held_by_mcp = server.listens.items.len;
    transport.lock.release();
    try testing.expectEqual(@as(usize, 1), held_by_mcp);

    listens.finishAll();
    var buf1: [8192]u8 = undefined;
    const got = readToEnd(io, first, &buf1);
    try testing.expect(std.mem.find(u8, got, "\"id\":\"listen-1\",\"result\"") != null);
    try waitFor(io, ListenShare{ .l = &listens, .address = local }, ListenShare.none);

    const third = try live.connect();
    defer third.close(io);
    try sendAll(io, third, listen_wire);
    try waitFor(io, &listens, oneListen);
    try testing.expectEqual(@as(u64, 1), listens.refusedForAddress());
    listens.finishAll();
    var buf3: [8192]u8 = undefined;
    _ = readToEnd(io, third, &buf3);
    try waitFor(io, ListenShare{ .l = &listens, .address = local }, ListenShare.none);
}
