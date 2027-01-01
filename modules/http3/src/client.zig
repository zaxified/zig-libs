// SPDX-License-Identifier: MIT

//! A client for HTTP/3 behind `http.Client`: `Client.roundTripper` for its option of that name. Redirects,
//! cookies, decompression, interceptors and the filter of destinations are `http.Client`'s, as for the protocols over
//! TCP; what is here is one hop.
//!
//! The caller's thread builds the request, looks up names, feeds the body and reads the answer (this file,
//! `client_exchange.zig`). Connections are driven by a thread of their own (`client_pool.zig`), and who carries
//! their octets is the engine's; there is one, `client_engine.zig`. Nothing here knows how a connection comes to
//! be: an engine of the kernel's is one more member of `Options.Engine` and `Client.engine`.

const std = @import("std");
const http = @import("http");
const qpack = @import("qpack");
const tlsclient = @import("tlsclient");
const deadline = @import("deadline");
const session = @import("session.zig");
const datagram = @import("datagram.zig");
const alt_svc = @import("alt_svc.zig");
const exchange = @import("client_exchange.zig");
const addresses = @import("client_addresses.zig");
const client_history = @import("client_history.zig");
const History = client_history.History;
const https_records = @import("https_records.zig");
const Desk = @import("client_ask.zig").Desk;
const Question = @import("client_ask.zig").Question;
const UserEngine = @import("client_engine.zig").Engine;
const Watch = @import("client_watch.zig").Watch;

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Exchange = exchange.Exchange;
const Error = http.Client.Error;
const Response = http.Client.Response;
const Request = http.Client.RoundTripRequest;

pub const Options = struct {
    mode: Mode,
    tls: Tls = .{},
    connections: Connections = .{},
    /// Requests that may wait for a connection or for a free stream. The next one goes over TCP, or fails with
    /// `error.ConnectFailed` where there is no TCP.
    max_waiting: u32 = 1024,
    /// Octets of a request's body that wait for the connection, and of an answer's that wait for the reader. Behind
    /// them the windows of the connection (`Connections`) hold more.
    buffer: u32 = 64 << 10,
    discovery: Discovery = .{},
    /// What the server may cost. `stuck_reader` is not read here: how long a body lies unread is the caller's affair.
    limits: session.Limits = .{},
    /// HTTP datagrams (RFC 9297) for requests that upgrade (`RequestOptions.upgrade`, over HTTP/3, WebSocket
    /// excepted): the server is told that we take them, and `Client.datagrams` gives them of a response. Null: none,
    /// nothing is said of them.
    datagrams: ?datagram.Options = null,
    /// Threads that drive connections, 1 to 256. One is enough for most.
    workers: u16 = 1,
    engine: Engine = .{ .user = .{} },

    pub const Mode = union(enum) {
        /// HTTP/3 to every host. A server that takes no `http.Client.Upgrade` (RFC 9220) is
        /// `UnsupportedHttpVersion` to a request with one. `http://`, and a URL that `http.Client.Options.proxy` sends through a proxy,
        /// are errors (`UnsupportedScheme`, `BadProxy`): there is no way for them.
        http3_only,
        /// HTTP/3 where an origin has offered it (`Alt-Svc`, or its record in the DNS: `Discovery.https_records`), and this client, over TCP, for everything else:
        /// the first request to an origin, `http://`, what goes through a proxy, a request that asks for an upgrade in
        /// the fields of HTTP/1.1, and when HTTP/3 does not come about, or its server takes no `http.Client.Upgrade`. Borrowed until `deinit`, and used from every thread that asks.
        ///
        /// Its own options hold for what it carries: time limits, trust, proxy, HTTP/2, decompression. It must have
        /// neither a round tripper (this one would call itself) nor a cookie jar (the outer client has that):
        /// `InvalidOptions`. A `total_timeout_ms` of its own counts beside the outer one's.
        discover: *http.Client,
    };

    pub const Tls = struct {
        trust: Trust = .system,
        /// More roots, DER, beside a bundle.
        anchors: []const []const u8 = &.{},
        /// The client's certificate, for servers that ask for one.
        client_auth: ?tlsclient.Client.ClientAuth = null,
        client_auth_select: ?tlsclient.Client.ClientAuthSelect = null,
        /// Where tickets are kept, to come back without a full handshake. Null: `tickets` of the client's own. One that is shared
        /// with other threads needs its `lock`.
        sessions: ?*tlsclient.Client.SessionCache = null,
        /// 0: none are kept.
        tickets: u16 = 16,
        /// Requests of a safe method without a body may go before the handshake is done, to a server that was visited
        /// before. **Whoever records them can send them again** (RFC 8470), so it is off unless asked for.
        early_data: bool = false,
        /// Threads that check the chain of a server's certificate (its path to a root, with every signature on
        /// it) in place of the workers, 0 to 256: a worker goes on with its other connections meanwhile, and the
        /// handshake goes on when the verdict is back. For a client that opens many connections to many servers
        /// (a crawler, a proxy): such a check costs a worker as much as hundreds of packets. 0: the worker that
        /// has the connection checks, in the handshake. What is judged, and how, is the same either way, and a
        /// connection that comes back with a ticket has no chain to check. `Stats.chains_elsewhere` counts.
        chain_threads: u16 = 0,
    };

    pub const Trust = union(enum) {
        /// The roots of the system, read once.
        system,
        /// These, borrowed until `deinit`; `http.Client.Options.shared_ca` may name the same.
        bundle: *http.Client.CaBundle,
        /// Any certificate that signs itself. For tests.
        self_signed,
        /// Anybody. For tests.
        insecure,
    };

    pub const Connections = struct {
        /// Of each worker. One idle for longest makes room for a new one.
        max: u32 = 256,
        /// Connections to one server that take requests at once, 1 to 16. Beside one that has had no stream
        /// free for the requests that wait (the server's limit of requests at once is reached: long answers,
        /// tunnels) for `more_after_ms`, one more is made, at the same address and with a ticket of the first
        /// where there is one, and both take requests until they have been idle for `idle_ms`. Without room
        /// under `max` none is made: nothing is closed for it. 1: never more than one, as RFC 9114
        /// section 3.3 would have it (a SHOULD NOT); the requests wait, or go over TCP after
        /// `Discovery.full_ms`. `Stats.connections_beside` counts.
        per_server: u8 = 2,
        /// How long requests wait for a stream before a connection is made beside those that are full. While
        /// it is being made they wait on, and `Discovery.full_ms` counts from when the first one had none.
        more_after_ms: u32 = 100,
        /// How long a connection stays that has nothing to do.
        idle_ms: u32 = 30_000,
        /// Silence after which the server counts as gone (0: never). The server's own limit holds too.
        silence_ms: u32 = 30_000,
        /// A sign of life after so much silence of the server, also while an answer is under way. It keeps the way open
        /// through a NAT, and tells a server whose octets no longer arrive where the client is now. 0: none.
        keep_alive_ms: u32 = 10_000,
        /// A connection that could not come along when the client moved (`Moved.stayed`) is where it was, on a network
        /// that may be gone, with the requests it has under way. Its server is asked for a sign of life at once and has
        /// so long to give one, or three probe timeouts of the connection if that is more; without one the connection
        /// counts as lost, and those requests fail then and not after `silence_ms`. The sign is an acknowledgement of
        /// what was sent after the move: what the server sent before it, and what still waited in the socket, is none.
        /// A server that answers keeps it, and `silence_ms` is all that holds again. 0: nothing is asked.
        left_behind_ms: u32 = 3_000,
        /// Until the server has shown who it is.
        handshake_ms: u32 = 10_000,
        /// A name with several addresses: how long one of them has to answer before the next is tried beside it
        /// (RFC 8305 section 5, which recommends 250 ms and no less than 10). An address the network reports as
        /// unreachable (ICMP) does not use up its time: the next one is tried at once.
        attempt_delay_ms: u32 = 250,
        /// The client hears when the system's addresses or routes change (Linux: rtnetlink, as `ip monitor`), and
        /// calls `moveIfChanged` by itself, on a thread it keeps for that: a laptop that changes network, a tunnel
        /// that comes up. Off: the program calls `move` or `moveIfChanged` when it knows. `init` fails where the
        /// process may not open a netlink socket (a sandbox that allows no such family: `error.AccessDenied`, or
        /// `error.Unexpected`). While the client is on an address that `move` was given, the watch does nothing.
        watch_network: bool = false,
        /// How many octets a server may be ahead of who reads them: of one answer, and of a whole connection.
        max_stream_window: u32 = 6 << 20,
        max_connection_window: u64 = 16 << 20,
    };

    pub const Discovery = struct {
        /// How long a request waits for a new connection of HTTP/3 before it goes over TCP; the lookup of the name does
        /// not count. The connection goes on being made, for later requests.
        fallback_ms: u32 = 300,
        /// How long a new connection of HTTP/3 is alone. Then one over TCP is made ready beside it (`http.Client.warm`),
        /// and the request goes over whichever stands first: over TCP as after `fallback_ms`, which stays the longest
        /// that it waits, or over HTTP/3, and then what TCP had begun is given up. 0, or no less than `fallback_ms`:
        /// TCP begins when HTTP/3 is given up, not before. So it is for a request with
        /// `http.Client.RequestOptions.addresses`, with `inline_blocking` in either `http.Client`, and where the one
        /// for TCP has no pool, or a round tripper.
        ///
        /// This is the time for a server the client has had no connection to. Where it had one (in this
        /// process, to the address that answered last, from the network the machine is in now), the time is
        /// one and a half of the round trip that connection measured and 10 ms, whatever is set here but 0: a
        /// handshake of HTTP/3 is one round trip, so a fast path has TCP sooner when a packet is lost, and a
        /// slow one is spared a TCP handshake that is thrown away.
        race_ms: u32 = 100,
        /// How long a request waits for a stream of a connection that is up and has none free (long answers, tunnels)
        /// before it goes over TCP. Nothing is said against the alternative. 0: it waits as long as the request may
        /// take. With `Connections.per_server` above 1 a connection made beside the full one takes it first, if
        /// it is up in time.
        full_ms: u32 = 1000,
        /// How long an alternative that did not work is left alone. One whose connection only came late is used again
        /// as soon as it is there.
        broken_ms: u32 = 300_000,
        /// Origins whose offers are remembered.
        max_origins: u32 = 256,
        /// Asks the DNS where an origin serves HTTP/3 (RFC 9460), so that the first request can go there. Null: only what
        /// the origins themselves say, over TCP first. Only with `discover`, and for `http.Client`s without
        /// `inline_blocking`. What it costs an origin without HTTP/3: README, "Asking the DNS".
        https_records: ?HttpsRecords = null,
    };

    pub const HttpsRecords = https_records.HttpsRecords;

    pub const Engine = union(enum) {
        /// The transport runs in this process, over UDP sockets.
        user: struct {
            /// Asked of the system for each worker's socket; null keeps its default.
            receive_buffer: ?u31 = 4 << 20,
            send_buffer: ?u31 = null,
        },
    };
};

/// What `HttpsRecords.ask` fills in.
pub const HttpsAnswer = https_records.Answer;

/// What `Client.move` can say.
pub const MoveError = error{
    /// The client is being deinitialised, or an error of its socket has ended a worker.
    Closing,
    AccessDenied,
    AddressInUse,
    AddressUnavailable,
    AddressFamilyUnsupported,
    SystemResources,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    Unexpected,
};

/// What a `Client.move` did, over all workers.
pub const Moved = struct {
    /// Connections that are on their way to the new socket.
    moved: u32 = 0,
    /// Connections that could not move. They take no more requests, end what they have where they were, and are
    /// closed; the next request has a new connection from the new socket. One that was not up yet is begun again.
    /// The client keeps the socket it left for them until it moves once more: then they are closed with what they
    /// still had, which fails with `error.ConnectionClosed`.
    stayed: u32 = 0,
};

pub const InitError = error{
    /// What contradicts itself, or is out of range.
    InvalidOptions,
    OutOfMemory,
    EntropyUnavailable,
    AccessDenied,
    AddressUnavailable,
    AddressFamilyUnsupported,
    /// No socket, or no thread.
    SystemResources,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    Unexpected,
};

/// Figures of the transport, summed over the workers and all their connections, closed ones too; they only
/// grow. A worker writes them at its turns, so a sum read meanwhile may be a turn behind in some of them.
/// No round trip time: it is one connection's (RFC 9002), and a sum or a mean of them says nothing.
pub const Traffic = struct {
    /// Packets, and their octets of UDP payload. `lost` is by loss recovery's verdict.
    sent: u64 = 0,
    received: u64 = 0,
    lost: u64 = 0,
    octets_sent: u64 = 0,
    octets_received: u64 = 0,
    /// Datagrams lost before they were read, because a socket's buffer was full.
    kernel_drops: u64 = 0,
};

/// Counts since the start; `connections` and `waiting` are how it stands now.
pub const Stats = struct {
    connections: u64 = 0,
    connections_opened: u64 = 0,
    /// With the ticket of an earlier connection, and with early data the server took, also where no request was in it.
    resumed: u64 = 0,
    early: u64 = 0,
    waiting: u64 = 0,
    /// Answers over HTTP/3.
    answered: u64 = 0,
    /// Requests that were to go over HTTP/3 and went over TCP.
    fallbacks: u64 = 0,
    /// Sent once more over HTTP/3: the server had not begun with it, or wanted it after the handshake (425), or
    /// its connection ended before an answer began and it may be repeated (`http.Method.isRepeatable`).
    repeated: u64 = 0,
    /// Connections that came up beside one that had no stream free (`Connections.per_server`).
    connections_beside: u64 = 0,
    /// `moveIfChanged`, called by the program or by `connections.watch_network`: how often, and how often it
    /// returned with a connection moved or retired (a call that failed in one worker is not among them).
    network_checks: u64 = 0,
    network_moves: u64 = 0,
    /// With `tls.chain_threads`: chains of servers that one of those threads judged, trusted or not, for a
    /// connection that was still there to hear it.
    chains_elsewhere: u64 = 0,
    transport: Traffic = .{},
};

/// What an engine is given. Everything in it outlives the engine.
pub const Setup = struct {
    options: *const Options,
    ca: @FieldType(tlsclient.quic.Options, "ca"),
    sessions: ?*tlsclient.Client.SessionCache,
    limits: session.Limits,
    /// What a connection for this route has shown. Called on the engine's threads.
    sign_ctx: *anyopaque,
    sign: *const fn (ctx: *anyopaque, route: *const exchange.Route, what: exchange.Sign) void,
};

pub const Client = struct {
    gpa: Allocator,
    io: Io,
    options: Options,
    roots: http.Client.CaBundle = .{},
    tickets: []tlsclient.Client.ClientSession,
    tickets_lock: Io.Mutex = .init,
    sessions: tlsclient.Client.SessionCache,
    known: alt_svc.Cache,
    /// Where connections came up.
    history: History,
    /// Asks the DNS, if it is to be asked.
    desk: ?Desk = null,
    /// Calls that are in here.
    inside: std.atomic.Value(u32) = .init(0),
    closing: std.atomic.Value(bool) = .init(false),
    waiting: std.atomic.Value(u32) = .init(0),
    answered: std.atomic.Value(u64) = .init(0),
    fallbacks: std.atomic.Value(u64) = .init(0),
    repeated: std.atomic.Value(u64) = .init(0),
    network_checks: std.atomic.Value(u64) = .init(0),
    network_moves: std.atomic.Value(u64) = .init(0),
    /// With `connections.watch_network`.
    watch: ?Watch = null,
    engine: union(enum) { user: UserEngine },

    /// In place, and never moved: `c` is used by its threads, which are running when this returns. `gpa` has to be safe for
    /// threads. After an error nothing is left.
    pub fn init(c: *Client, gpa: Allocator, io: Io, options: Options) InitError!void {
        try check(&options);
        const tickets = try gpa.alloc(tlsclient.Client.ClientSession, if (options.tls.sessions == null) options.tls.tickets else 0);
        errdefer gpa.free(tickets);
        const known: alt_svc.Cache = try .init(gpa, io, options.discovery.max_origins, @as(u64, options.discovery.broken_ms) * std.time.ns_per_ms);
        c.* = .{
            .gpa = gpa,
            .io = io,
            .options = options,
            .tickets = tickets,
            .sessions = undefined,
            .known = known,
            .history = undefined,
            .engine = .{ .user = undefined },
        };
        errdefer c.known.deinit();
        c.history = try .init(gpa, io);
        errdefer c.history.deinit();
        if (options.discovery.https_records) |records| {
            c.known.asks_dns = true;
            c.desk = .{ .gpa = gpa, .io = io, .records = records, .known = &c.known };
        }
        c.sessions = .init(tickets, .{ .io = io, .mutex = &c.tickets_lock });
        var limits = options.limits;
        limits.stuck_reader = 0;
        limits.datagrams = options.datagrams != null;
        try c.engine.user.init(gpa, io, &.{
            .options = &c.options,
            .ca = switch (options.tls.trust) {
                .system => c.rootsOf(&c.roots),
                .bundle => |b| c.rootsOf(b),
                .self_signed => .self_signed,
                .insecure => .no_verification,
            },
            .sessions = options.tls.sessions orelse if (tickets.len != 0) &c.sessions else null,
            .limits = limits,
            .sign_ctx = c,
            .sign = onSign,
        });
        errdefer {
            c.engine.user.finish();
            c.engine.user.deinit();
        }
        try c.engine.user.start();
        if (options.connections.watch_network) {
            c.watch = @as(Watch, undefined);
            try c.watch.?.start(gpa, c, heard);
        }
    }

    /// `Watch.changed`.
    fn heard(ctx: *anyopaque) void {
        const c: *Client = @ptrCast(@alignCast(ctx));
        // Nobody is there to hear of an error: the next change asks again.
        _ = c.moveIfChanged() catch {};
    }

    /// The datagrams of the request behind `res`: an upgrade over HTTP/3, with `Options.datagrams`, that the server
    /// accepted. Null otherwise (over TCP there are none: a capsule on the stream is the way, `capsule`). Good until
    /// `res.deinit`.
    pub fn datagrams(c: *const Client, res: *const http.Client.Response) ?datagram.Datagrams {
        if (c.options.datagrams == null) return null;
        const tunnel = res.conn.synthetic_tunnel orelse return null;
        // A tunnel of this module, and not of another protocol's.
        if (tunnel.end != &exchange.Exchange.endUpload) return null;
        const x: *exchange.Exchange = @ptrCast(@alignCast(tunnel.ctx.?));
        return x.datagramHandle();
    }

    fn check(o: *const Options) error{InvalidOptions}!void {
        if (o.datagrams) |d| if (d.queue == 0) return error.InvalidOptions;
        const n = &o.connections;
        if (o.workers == 0 or o.workers > 256 or o.buffer == 0 or n.max == 0 or n.max_stream_window == 0 or
            n.max_connection_window == 0 or n.attempt_delay_ms < 10 or o.tls.chain_threads > 256 or
            n.per_server == 0 or n.per_server > 16) return error.InvalidOptions;
        if (o.mode == .discover) {
            const tcp = &o.mode.discover.options;
            if (tcp.round_tripper != null or tcp.cookie_jar != null) return error.InvalidOptions;
        }
        // What the DNS says has to be kept somewhere, and is of use only where TCP comes first.
        if (o.discovery.https_records != null and (o.mode != .discover or o.discovery.max_origins == 0)) return error.InvalidOptions;
    }

    fn rootsOf(c: *Client, b: *http.Client.CaBundle) @FieldType(tlsclient.quic.Options, "ca") {
        return .{ .bundle = .{ .gpa = c.gpa, .io = c.io, .lock = &b.lock, .bundle = &b.bundle } };
    }

    /// Requests under way fail, except for those over TCP, which are waited for. No new one may come. A `Response` over
    /// HTTP/3 that is still open gives what it has, then `error.ConnectionClosed`; it may be closed later. Cancels
    /// `HttpsRecords.ask` where one is under way, and waits for it.
    pub fn deinit(c: *Client) void {
        c.closing.store(true, .seq_cst);
        // Before the workers leave: a check under way waits for them.
        if (c.watch) |*w| w.stop();
        if (c.desk) |*d| d.close();
        c.engine.user.finish();
        while (true) {
            const n = c.inside.load(.acquire);
            if (n == 0) break;
            c.io.futexWaitUncancelable(u32, &c.inside.raw, n);
        }
        c.engine.user.deinit();
        c.known.deinit();
        c.history.deinit();
        c.sessions.deinit();
        c.gpa.free(c.tickets);
        c.roots.deinit(c.gpa);
        c.* = undefined;
    }

    /// For `http.Client.Options.round_tripper`. Any number of clients may have it.
    pub fn roundTripper(c: *Client) http.Client.RoundTripper {
        return .{ .ctx = c, .round_trip = roundTrip, .takes_addresses = true };
    }

    /// For a client whose network has changed: its HTTP/3 connections go on from another socket, bound to
    /// `address`, or where the system chooses (null), and requests under way go on with them. Give a port of 0 where
    /// `workers` is more than one. Nothing calls this by itself but `connections.watch_network`, through
    /// `moveIfChanged`. A connection that may not move (handshake not yet confirmed, the server has forbidden it, or
    /// it has no connection ID left for it) stays where it is: it ends what it has, takes no more requests, and is
    /// closed. Its server is asked for a sign of life (`connections.left_behind_ms`); the socket it is on is kept
    /// for it through later moves, until it has ended, while no more than four sockets of a worker are kept so (a
    /// fifth one that is given up closes who is there). One whose new way does not answer goes back. Connections made from now on use the new
    /// socket. With an `address`, the client stays on it: `moveIfChanged` and the watch do nothing until `move(null)`
    /// gives the choice back to the system. Connections over TCP are not touched. Any thread but the client's own;
    /// it waits until its workers have done it. An error is that of the first worker that could not; others may
    /// have moved. See `quicio.Worker.move`.
    pub fn move(c: *Client, address: ?std.Io.net.IpAddress) MoveError!Moved {
        if (!c.enter()) return error.Closing;
        defer c.leave();
        return c.engine.user.move(address);
    }

    /// For a program that is told that the network may have changed and not how (a message of the system, the wake
    /// from sleep); `connections.watch_network` calls it too. Each worker asks the system where it would send from now
    /// and through what to the servers it is connected to, and moves as by `move(null)` if for one of them that is
    /// another address than when the connection began or last moved, another interface or another router; or if the
    /// machine had no way to that server at a call in between (as when one network is left before the next is
    /// joined, which the watch sees), whatever the way is now. Else nothing happens, so it may be called often: an
    /// address that was added beside the one in use, or a route elsewhere, costs two questions for each connection.
    /// Not seen: another network in which the machine has the same address on the same interface and a router with
    /// the same address (two home networks alike), if no call came while it was between them: a connection there
    /// goes on if the server takes the new way by itself, and counts as lost after `silence_ms` if not. Nor a server
    /// at a link-local IPv6 address, whose way depends on an interface the question does not name. Nothing happens
    /// either while the client is on an address that `move` was given. Any thread but the client's own.
    pub fn moveIfChanged(c: *Client) MoveError!Moved {
        if (!c.enter()) return error.Closing;
        defer c.leave();
        _ = c.network_checks.fetchAdd(1, .monotonic);
        const m = try c.engine.user.follow();
        if (m.moved != 0 or m.stayed != 0) _ = c.network_moves.fetchAdd(1, .monotonic);
        return m;
    }

    /// What an origin says in `alt-svc`, for a caller that knows it from elsewhere, or remembers it from the last time.
    pub fn learn(c: *Client, origin: http.Url, value: []const u8) void {
        if (origin.scheme == .https) c.known.learn(origin.host, origin.port, value, 0, c.now());
    }

    pub fn stats(c: *const Client) Stats {
        var s = c.engine.user.counts();
        s.waiting = c.waiting.load(.monotonic);
        s.answered = c.answered.load(.monotonic);
        s.fallbacks = c.fallbacks.load(.monotonic);
        s.repeated = c.repeated.load(.monotonic);
        s.network_checks = c.network_checks.load(.monotonic);
        s.network_moves = c.network_moves.load(.monotonic);
        return s;
    }

    fn now(c: *const Client) u64 {
        return alt_svc.nanoseconds(c.io);
    }

    fn onSign(ctx: *anyopaque, r: *const exchange.Route, what: exchange.Sign) void {
        const c: *Client = @ptrCast(@alignCast(ctx));
        // Of a list that a caller gave the order is his.
        const looked_up = r.pin().len == 0;
        const at_most: alt_svc.Why = switch (what) {
            .up => |address| blk: {
                if (looked_up) if (address) |a| c.history.worked(r.key, a, c.now());
                break :blk .late;
            },
            .useless => |a| return if (looked_up) c.history.failed(r.key, a),
            .round_trip => |m| return if (looked_up) c.history.measured(r.key, m.address, m.ns),
            .answered => .failed,
        };
        if (!looked_up) return c.known.worksAt(r.name(), r.name_port, r.pin(), at_most);
        c.known.works(r.name(), r.name_port, r.host(), r.port, at_most);
    }

    fn enter(c: *Client) bool {
        _ = c.inside.fetchAdd(1, .seq_cst);
        if (!c.closing.load(.seq_cst)) return true;
        c.leave();
        return false;
    }

    fn leave(c: *Client) void {
        // The last access: whoever waits in `deinit` may go on from here.
        const io = c.io;
        const word = &c.inside.raw;
        if (c.inside.fetchSub(1, .acq_rel) == 1) io.futexWake(u32, word, 1);
    }

    fn roundTrip(ctx: ?*anyopaque, hc: *http.Client, req: Request) Error!Response {
        const c: *Client = @ptrCast(@alignCast(ctx.?));
        if (!c.enter()) return error.ConnectionClosed;
        defer c.leave();
        const proxied = try hc.options.proxy.forUrl(req.url) != null;
        const upgrade = has(req.headers, "upgrade");
        var trip: Trip = .{ .c = c, .hc = hc, .req = req, .total = exchange.after(c.io, hc.options.total_timeout_ms) };
        const tcp = switch (c.options.mode) {
            .http3_only => {
                if (req.url.scheme != .https) return error.UnsupportedScheme;
                if (proxied) return error.BadProxy;
                // Nothing of HTTP/3 corresponds to it (RFC 9114 section 4.5).
                if (upgrade) return error.InvalidHeader;
                return switch (try trip.run(req.url.host, req.url.port, false)) {
                    .answer => |r| r,
                    .elsewhere => |err| err,
                };
            },
            .discover => |tcp| tcp,
        };
        const tcp_proxied = try tcp.options.proxy.forUrl(req.url) != null;
        // The outer client's proxy would be passed by without a word.
        if (proxied and !tcp_proxied) return error.BadProxy;
        if (req.url.scheme != .https or tcp_proxied or upgrade) return c.overTcp(tcp, &req, &.{});
        defer if (trip.asked) |q| q.unref();
        const alt = try trip.find() orelse return c.overTcp(tcp, &req, try trip.whereabouts());
        const moved = alt.port != req.url.port or !std.ascii.eqlIgnoreCase(alt.host(), req.url.host);
        // The caller has said where the origin is. Only the origin itself may be there.
        if (moved and req.addresses.len != 0) return c.overTcp(tcp, &req, &.{});
        if (moved) if (req.redirect_filter) |f| {
            var to = req.url;
            to.host = alt.host();
            to.port = alt.port;
            // Before anything is known of it, its addresses included.
            if (!f.allow(f.ctx, req.url, to)) return c.overTcp(tcp, &req, try trip.whereabouts());
        };
        trip.by_dns = alt.by == .dns;
        // `alt-used` is a word about `Alt-Svc` (RFC 7838 section 5).
        switch (try trip.run(alt.host(), alt.port, moved and alt.by == .alt_svc)) {
            .answer => |r| return r,
            .elsewhere => {
                _ = c.fallbacks.fetchAdd(1, .monotonic);
                return c.overTcp(tcp, &req, try trip.whereabouts());
            },
        }
    }

    /// `hint`: where the origin is, if this request has seen its addresses looked up.
    fn overTcp(c: *Client, tcp: *http.Client, req: *const Request, hint: []const exchange.Address) Error!Response {
        const u = &req.url;
        const v6 = std.mem.findScalar(u8, u.host, ':') != null;
        const whole_server = std.mem.eql(u8, u.path, "*"); // `http.Client.RequestOptions.whole_server`
        const text = try c.gpa.print("{t}://{s}{s}{s}:{d}{s}{s}{s}", .{
            u.scheme,                          if (v6) "[" else "",               u.host,  if (v6) "]" else "", u.port,
            if (whole_server) "/" else u.path, if (u.query.len != 0) "?" else "", u.query,
        });
        defer c.gpa.free(text);
        const res = try tcp.request(req.method, text, .{
            .headers = req.headers,
            .body = req.body,
            .body_stream = req.stream,
            // The outer client follows it, and has asked the filter about this URL.
            .follow_redirects = false,
            .method_token = req.method_token,
            .body_read_timeout_ms = req.body_read_timeout_ms,
            .upgrade = req.upgrade,
            .interim = req.interim,
            .whole_server = whole_server,
            .addresses = req.addresses,
            // So that they are not looked up once more.
            .address_hint = hint,
        });
        // One of a 421 is not to be heard (RFC 7838 section 6).
        if (u.scheme == .https and res.status != 421) {
            var alt: alt_svc.Field = .{};
            var it = res.head.iterate();
            while (it.next()) |h| if (std.ascii.eqlIgnoreCase(h.name, "alt-svc")) alt.add(h.value);
            if (alt.said) |said| c.known.note(u.host, u.port, said, age(res.head.header("age")), c.now());
        }
        return res;
    }

    fn age(text: ?[]const u8) u64 {
        return std.fmt.parseInt(u32, text orelse return 0, 10) catch 0;
    }

    fn has(headers: []const http.Header, name: []const u8) bool {
        for (headers) |h| if (std.ascii.eqlIgnoreCase(h.name, name)) return true;
        return false;
    }
};

/// A connection over TCP that is made ready beside one of HTTP/3 which takes its time (`Options.Discovery.race_ms`).
/// It lives in the frame of the wait, which ends its task before it returns.
const Race = struct {
    x: *Exchange,
    tcp: *http.Client,
    /// When it begins. Null: not at all, or it has.
    at: ?Io.Timestamp = null,
    /// Once for a wait.
    begun: bool = false,
    task: ?Io.Future(void) = null,
    /// TCP stands. Under the lock of `x`.
    ready: bool = false,
    url_buf: [320]u8 = undefined,
    url_len: u16 = 0,
    /// A copy: the wait may look the addresses up again while the task reads them.
    hint: [exchange.max_addresses]exchange.Address = undefined,
    hint_len: u8 = 0,

    fn begin(r: *Race, io: Io, url: *const http.Url, hint: []const exchange.Address) void {
        r.at = null;
        r.begun = true;
        const v6 = std.mem.findScalar(u8, url.host, ':') != null;
        const text = std.mem.print(&r.url_buf, "https://{s}{s}{s}:{d}/", .{ if (v6) "[" else "", url.host, if (v6) "]" else "", url.port }) catch return;
        r.url_len = @intCast(text.len);
        r.hint_len = @intCast(hint.len);
        @memcpy(r.hint[0..hint.len], hint);
        // Without a task the request waits as it would without a race.
        r.task = io.concurrent(run, .{r}) catch null;
    }

    fn run(r: *Race) void {
        const stands = if (r.tcp.warm(r.url_buf[0..r.url_len], r.hint[0..r.hint_len])) |_| true else |_| false;
        r.x.acquire();
        defer r.x.release();
        r.ready = stands;
        r.x.ring();
    }

    /// Not under the lock of `x`. A connection that stands by now stays in the pool of `tcp`, for whoever comes.
    fn end(r: *Race, io: Io) void {
        if (r.task) |*task| task.cancel(io);
        r.task = null;
    }
};

/// One hop, on the caller's thread.
const Trip = struct {
    c: *Client,
    hc: *http.Client,
    req: Request,
    /// `http.Client` holds to it too, where its `Io` lets it.
    total: ?Io.Timestamp,
    /// The question this request waited at. The addresses it found are good for its first connection.
    asked: ?*Question = null,
    /// The place it goes to is one the DNS named.
    by_dns: bool = false,
    /// The addresses of the origin itself, as this request saw them looked up: a way over TCP need not ask again.
    seen: [exchange.max_addresses]exchange.Address = undefined,
    seen_len: u8 = 0,

    const Outcome = union(enum) {
        answer: Response,
        /// No way over HTTP/3, for this reason. Nothing was sent.
        elsewhere: Error,
    };

    /// What became of one attempt.
    const Attempt = union(enum) {
        /// There is an answer: `Exchange.head`.
        head,
        elsewhere: Error,
        /// The server did not begin with it.
        unprocessed: Error,
        /// Its connection ended with the request on it and no answer begun.
        cut: Error,
    };

    /// Where the origin serves HTTP/3, as far as anybody knows. If nobody does, the DNS is asked, and for a moment waited
    /// for: until the addresses of the origin are looked up, and a little longer (`HttpsRecords.wait_ms`), but never
    /// longer than a request waits for a connection.
    fn find(t: *Trip) Error!?alt_svc.Cache.Found {
        const c = t.c;
        const u = &t.req.url;
        // Who brings the addresses wants no question to the DNS.
        if (t.req.addresses.len != 0) {
            var buf: [addresses.Pin.max_key]u8 = undefined;
            // Of the only place he may go to, which is the origin's.
            return c.known.getAt(u.host, u.port, addresses.Pin.of(t.req.addresses, u.port).key(&buf), c.now());
        }
        const look = c.known.look(u.host, u.port, c.now());
        if (look.ask) if (c.desk) |*d| if (!t.hc.options.inline_blocking) {
            const q = d.ask(u.host, u.port, look.what == .unknown) orelse return offer(c.known.look(u.host, u.port, c.now()));
            if (look.what != .unknown) {
                // For the requests after this one.
                q.unref();
                return offer(look);
            }
            t.asked = q;
            const until = exchange.after(c.io, @max(1, c.options.discovery.fallback_ms));
            try q.wait(c.io, d.records.wait_ms, exchange.earlier(t.total, until));
            if (exchange.passed(c.io, t.total)) return error.Timeout;
            if (c.closing.load(.seq_cst)) return error.ConnectionClosed;
            return offer(c.known.look(u.host, u.port, c.now()));
        };
        return offer(look);
    }

    /// Where the origin is, for a way over TCP: what this request saw looked up, or nothing. If its question to the DNS
    /// still looks the addresses up (the record came first), that is waited for as the record was for them
    /// (`HttpsRecords.wait_ms`): the lookup began before any that TCP would begin now, but a connection may stand over
    /// TCP that needs none.
    fn whereabouts(t: *Trip) Io.Cancelable![]const exchange.Address {
        // A question that is still this request's has not been asked for them yet (`lookup` takes it away).
        if (t.asked) |q| {
            const c = t.c;
            const patience: i96 = if (c.desk) |*d| d.records.wait_ms else 0;
            const until: Io.Timestamp = .{ .nanoseconds = Io.Clock.awake.now(c.io).nanoseconds + patience * std.time.ns_per_ms };
            var found: [exchange.max_addresses]exchange.Address = undefined;
            const n = q.found(c.io, t.req.url.port, &found, exchange.earlier(t.total, until)) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                // TCP asks for itself, and says what it finds.
                else => 0,
            };
            t.keep(found[0..n]);
        }
        return t.seen[0..t.seen_len];
    }

    fn keep(t: *Trip, found: []const exchange.Address) void {
        t.seen_len = @intCast(found.len);
        // Without the port they were looked up for, which may be the alternative's: over TCP it is the URL's.
        for (t.seen[0..found.len], found) |*to, a| {
            to.* = a;
            to.setPort(0);
        }
    }

    fn offer(look: alt_svc.Cache.Look) ?alt_svc.Cache.Found {
        return switch (look.what) {
            .yes => |f| f,
            .no, .unknown => null,
        };
    }

    fn run(t: *Trip, host: []const u8, port: u16, alt_used: bool) Error!Outcome {
        const c = t.c;
        switch (c.options.tls.trust) {
            .system => try c.roots.load(c.gpa, c.io),
            .bundle => |b| try b.load(c.gpa, c.io),
            .self_signed, .insecure => {},
        }
        var early = c.options.tls.early_data and !t.req.no_early_data and t.req.upgrade == null and t.req.body == null and t.req.stream == null and safe(t.req.method);
        var again = true;
        while (true) {
            const asked_gzip = t.asksGzip();
            const x = try t.make(host, port, alt_used, early, asked_gzip);
            var mine = true;
            defer if (mine) x.drop();
            switch (try t.follow(x)) {
                .head => {},
                .elsewhere => |err| return .{ .elsewhere = err },
                .unprocessed => |err| {
                    if (again and t.repeatable()) {
                        again = false;
                        _ = c.repeated.fetchAdd(1, .monotonic);
                        continue;
                    }
                    if (c.options.mode != .discover) return err;
                    // A server that is about to go does that to every request.
                    t.broke(x, .failed);
                    return if (t.repeatable()) .{ .elsewhere = err } else err;
                },
                .cut => |err| {
                    // The server may have carried it out, and only a request that may be made twice is made again
                    // (RFC 9110 section 9.2.2), as `http.Client` does over TCP.
                    if (!t.repeatable() or t.req.upgrade != null or !t.req.method.isRepeatable(t.req.headers)) return err;
                    // A connection that answered nobody has the alternative left alone (`follow`): the other way.
                    if (x.barren and c.options.mode == .discover) return .{ .elsewhere = err };
                    // Under `http3_only` there is none, and `elsewhere` is the error.
                    if (!again) return .{ .elsewhere = err };
                    again = false;
                    _ = c.repeated.fetchAdd(1, .monotonic);
                    continue;
                },
            }
            if (x.status == 425 and x.was_early) {
                // RFC 8470 section 5.2.
                early = false;
                _ = c.repeated.fetchAdd(1, .monotonic);
                continue;
            }
            if (x.status == 421 and x.route.pin().len == 0) c.history.forget(x.route.key);
            if (x.status == 421 and c.options.mode == .discover) {
                // RFC 7838 section 6: whoever is there does not speak for this origin, though the origin's next answer
                // may well name him again.
                t.broke(x, .misdirected);
                if (t.repeatable()) return .{ .elsewhere = error.ConnectFailed };
            }
            _ = c.answered.fetchAdd(1, .monotonic);
            mine = false;
            return .{ .answer = try t.respond(x, asked_gzip) };
        }
    }

    /// RFC 9110 section 9.2.1, and QUERY.
    fn safe(m: http.Method) bool {
        return switch (m) {
            .get, .head, .options, .trace, .query => true,
            .post, .put, .delete, .patch, .connect, .other => false,
        };
    }

    /// Whether the body can be sent once more.
    fn repeatable(t: *const Trip) bool {
        return t.req.stream == null;
    }

    /// As the client does over TCP: only if the caller says nothing about it and wants no part of the body.
    fn asksGzip(t: *const Trip) bool {
        return t.hc.options.decompress != null and t.req.upgrade == null and t.req.method != .head and
            !Client.has(t.req.headers, "accept-encoding") and !Client.has(t.req.headers, "range");
    }

    /// The exchange with everything the owner needs. One reference is the owner's from `submit` on.
    fn make(t: *Trip, host: []const u8, port: u16, alt_used: bool, early: bool, asked_gzip: bool) Error!*Exchange {
        const c = t.c;
        const req = &t.req;
        const u = &req.url;
        const x = try c.gpa.create(Exchange);
        // The owner's reference is not given yet.
        x.* = .{
            .gpa = c.gpa,
            .io = c.io,
            .refs = .init(1),
            .early_ok = early,
            .wants_interims = req.interim != null,
            .wipe = t.hc.options.wipe_buffers,
            .buffer = c.options.buffer,
            .read_timeout_ms = req.body_read_timeout_ms,
        };
        errdefer x.unref();
        const length: ?u64 = if (req.stream) |s| s.length else if (req.body) |b| b.len else null;
        x.has_body = req.stream != null and length != 0 or req.body != null and req.body.?.len != 0;
        if (req.upgrade) |up| {
            x.tunnel = true;
            if (!std.ascii.eqlIgnoreCase(up.protocol, "websocket")) x.datagrams = c.options.datagrams;
            x.has_body = true;
            // Not one of a body: a tunnel may be silent for as long as it likes.
            x.read_timeout_ms = 0;
            const o = &t.hc.options;
            x.tunnel_buf = try c.gpa.alloc(u8, o.read_buffer_size + o.write_buffer_size);
            x.reader.buffer = x.tunnel_buf[0..o.read_buffer_size];
            x.upload = .{ .x = x, .until = null };
            x.upload.writer.buffer = x.tunnel_buf[o.read_buffer_size..];
        }
        if (x.has_body) x.up.buf = try c.gpa.alloc(u8, @intCast(@min(c.options.buffer, length orelse c.options.buffer)));

        const agent = t.hc.options.user_agent;
        var need: usize = 256 + 2 * u.host.len + 3 * host.len + u.path.len + u.query.len + agent.len + req.method_token.len;
        if (req.upgrade) |up| need += up.protocol.len;
        for (req.headers) |h| need += h.name.len + h.value.len;
        var pin_buf: [addresses.Pin.max_key]u8 = undefined;
        const pin = addresses.Pin.of(req.addresses, port).key(&pin_buf);
        need += pin.len;
        x.text = try c.gpa.alloc(u8, need);
        var text: Text = .{ .free = x.text };
        const fields = try c.gpa.alloc(qpack.Field, req.headers.len + 9);
        errdefer c.gpa.free(fields);
        var list: std.ArrayList(qpack.Field) = .initBuffer(fields);

        const name = text.lower(u.host);
        x.route = .{ .key = undefined, .name_len = @intCast(name.len), .name_port = u.port, .port = port, .pin_len = @intCast(pin.len) };
        _ = text.print(":{d}>", .{u.port});
        _ = text.lower(host);
        _ = text.print(":{d}", .{port});
        _ = text.copy(pin);
        x.route.key = x.text[0 .. x.text.len - text.free.len];

        var own_host: ?[]const u8 = null;
        for (req.headers) |h| if (std.ascii.eqlIgnoreCase(h.name, "host")) {
            own_host = trim(h.value);
        };
        list.appendAssumeCapacity(.{ .name = ":method", .value = if (req.upgrade != null) "CONNECT" else if (req.method == .other) text.copy(req.method_token) else req.method.token() });
        list.appendAssumeCapacity(.{ .name = ":scheme", .value = "https" });
        list.appendAssumeCapacity(.{ .name = ":authority", .value = if (own_host) |h| text.copy(h) else authority(&text, u.host, u.port, u.port == 443) });
        list.appendAssumeCapacity(.{ .name = ":path", .value = text.print("{s}{s}{s}", .{ u.path, if (u.query.len != 0) "?" else "", u.query }) });
        if (req.upgrade) |up| list.appendAssumeCapacity(.{ .name = ":protocol", .value = text.copy(up.protocol) });
        if (agent.len != 0 and !Client.has(req.headers, "user-agent"))
            list.appendAssumeCapacity(.{ .name = "user-agent", .value = text.copy(agent) });
        if (!Client.has(req.headers, "accept-encoding"))
            list.appendAssumeCapacity(.{ .name = "accept-encoding", .value = if (asked_gzip) "gzip" else "identity" });
        if (length) |n| list.appendAssumeCapacity(.{ .name = "content-length", .value = text.print("{d}", .{n}) });
        // RFC 7838 section 5.
        if (alt_used) list.appendAssumeCapacity(.{ .name = "alt-used", .value = authority(&text, host, port, false) });
        for (req.headers) |h| {
            if (managed(h)) continue;
            list.appendAssumeCapacity(.{ .name = text.lower(h.name), .value = text.copy(trim(h.value)) });
        }
        for (list.items) |*f| f.sensitive = qpack.isDefaultSensitive(f.*);
        x.fields = fields;
        // What is freed is `fields`; what is sent is as many as there are.
        if (list.items.len != fields.len) x.fields = c.gpa.realloc(fields, list.items.len) catch |err| {
            x.fields = &.{};
            return err;
        };
        return x;
    }

    fn trim(v: []const u8) []const u8 {
        return std.mem.trim(u8, v, " \t");
    }

    /// Fields that say how HTTP/1.1 carries a message have no place here (RFC 9114 section 4.2), and those that
    /// `make` writes itself.
    fn managed(h: http.Header) bool {
        const names = [_][]const u8{ "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "content-length", "host" };
        for (names) |n| if (std.ascii.eqlIgnoreCase(h.name, n)) return true;
        return std.ascii.eqlIgnoreCase(h.name, "te") and !std.ascii.eqlIgnoreCase(trim(h.value), "trailers");
    }

    fn authority(text: *Text, host: []const u8, port: u16, short: bool) []const u8 {
        const v6 = std.mem.findScalar(u8, host, ':') != null;
        const open = if (v6) "[" else "";
        const close = if (v6) "]" else "";
        return if (short) text.print("{s}{s}{s}", .{ open, host, close }) else text.print("{s}{s}{s}:{d}", .{ open, host, close, port });
    }

    /// Texts, one behind the other in a buffer that was measured before.
    const Text = struct {
        free: []u8,

        fn copy(t: *Text, s: []const u8) []const u8 {
            defer t.free = t.free[s.len..];
            @memcpy(t.free[0..s.len], s);
            return t.free[0..s.len];
        }

        fn lower(t: *Text, s: []const u8) []const u8 {
            defer t.free = t.free[s.len..];
            return std.ascii.lowerString(t.free, s);
        }

        fn print(t: *Text, comptime format: []const u8, args: anytype) []const u8 {
            const s = std.mem.print(t.free, format, args) catch unreachable;
            t.free = t.free[s.len..];
            return s;
        }
    };

    /// From the mailbox to the head of the answer. The caller drops `x` in every case.
    fn follow(t: *Trip, x: *Exchange) Error!Attempt {
        const c = t.c;
        if (c.waiting.fetchAdd(1, .monotonic) >= c.options.max_waiting) {
            _ = c.waiting.fetchSub(1, .monotonic);
            return .{ .elsewhere = error.ConnectFailed };
        }
        {
            defer _ = c.waiting.fetchSub(1, .monotonic);
            _ = x.refs.fetchAdd(1, .monotonic);
            if (!x.submit(c.engine.user.mailbox(x.route.key))) {
                if (c.closing.load(.seq_cst)) return error.ConnectionClosed;
                // An error has ended the client's workers: there is no HTTP/3 any more.
                if (c.options.mode == .discover) t.broke(x, .failed);
                return .{ .elsewhere = error.ConnectionClosed };
            }
            if (try t.toBeSent(x)) |a| return a;
        }
        if (x.has_body and !x.tunnel) try t.feed(x);
        while (true) {
            x.acquire();
            defer x.release();
            while (true) {
                // In the order in which they came, and before whatever came behind them.
                if (x.interims.items.len != 0) {
                    var list = x.interims.orderedRemove(0);
                    // The caller may take its time.
                    x.release();
                    defer x.acquire();
                    defer list.deinit(c.gpa);
                    try t.tellInterim(list.fields);
                    continue;
                }
                if (x.head != null) return .head;
                if (x.failure) |err| {
                    if (x.unprocessed) return .{ .unprocessed = err };
                    // The next ones go another way.
                    if (x.barren and c.options.mode == .discover) t.broke(x, .failed);
                    // It may have been carried out: `run` says whether it is asked again.
                    return if (x.cut) .{ .cut = err } else err;
                }
                // Taken back: it waits like any other, and the owner may need something of this thread.
                if (x.stage != .sent) break;
                if (exchange.passed(c.io, t.total)) return error.Timeout;
                try x.park(t.total);
            }
            x.release();
            defer x.acquire();
            if (try t.toBeSent(x)) |a| return a;
        }
    }

    /// `http.Client.RequestOptions.interim`, as over HTTP/2: the head as text of HTTP/1.1, without what only HTTP/3 has.
    fn tellInterim(t: *Trip, fields: []const qpack.Field) Error!void {
        const hook = t.req.interim.?;
        const gpa = t.c.gpa;
        var need: usize = 0;
        for (fields[1..]) |f| need += f.name.len + f.value.len + 4;
        const buf = try gpa.alloc(u8, need);
        defer {
            if (t.hc.options.wipe_buffers) std.crypto.secureZero(u8, buf);
            gpa.free(buf);
        }
        // The session has checked names, values and the status, so nothing in there ends a line.
        var text: Text = .{ .free = buf };
        for (fields[1..]) |f| _ = text.print("{s}: {s}\r\n", .{ f.name, f.value });
        const status = std.fmt.parseInt(u16, fields[0].value, 10) catch unreachable;
        hook.received(hook.ctx, &.{ .status = status, .reason = http.Server.reasonPhrase(status), .http1_0 = false, .header_block = buf });
    }

    /// Until the head of the request is out, over a connection that is up: null. Else nothing was sent, and nothing will
    /// be, but for an early request: that one may be repeated by anybody anyway.
    fn toBeSent(t: *Trip, x: *Exchange) Error!?Attempt {
        const c = t.c;
        const falls_back = c.options.mode == .discover;
        var connect_by = exchange.after(c.io, t.hc.options.connect_timeout_ms);
        var fall_at: ?Io.Timestamp = null;
        // The time to fall back began when no connection might be made: that says nothing about the alternative.
        var held = false;
        var connected = false;
        // When a connection that is up has had no stream for long enough.
        var full_at: ?Io.Timestamp = null;
        const racing = t.mayRace();
        var race: Race = .{ .x = x, .tcp = racing orelse undefined };
        // Behind the lock's: its task takes the lock to say what became of it.
        defer race.end(c.io);
        x.acquire();
        defer x.release();
        while (x.stage != .sent) {
            if (x.failure) |err| {
                // The alternative is as good as before.
                if (x.no_tunnel) return .{ .elsewhere = err };
                switch (err) {
                    error.OutOfMemory => return err,
                    // Of this request; the alternative is as good as before.
                    error.InvalidHeader, error.HeadTooLarge => {},
                    else => if (falls_back) t.broke(x, .failed),
                }
                return .{ .elsewhere = err };
            }
            if (x.wants_addresses) {
                x.wants_addresses = false;
                x.release();
                var found: [exchange.max_addresses]exchange.Address = undefined;
                const n = t.lookup(x.route.host(), x.route.port, &found, exchange.earlier(connect_by, t.total));
                const trial = if (n) |count|
                    t.req.addresses.len == 0 and c.history.arrange(x.route.key, found[0..count], c.now())
                else |_|
                    false;
                x.acquire();
                if (n) |count| {
                    x.address_count = count;
                    x.trial = trial;
                    @memcpy(x.addresses[0..count], found[0..count]);
                    x.lookup_error = null;
                } else |err| {
                    // How this caller's time ran out is no answer for the others who wait.
                    if (err == error.Canceled or err == error.Timeout) {
                        x.quit = true;
                        x.poke();
                        if (err == error.Canceled) return err;
                        return .{ .elsewhere = err };
                    }
                    x.address_count = 0;
                    x.lookup_error = err;
                }
                x.resolved = true;
                x.poke();
                continue;
            }
            if (x.stage == .connected) {
                connected = true;
                if (falls_back and full_at == null) full_at = exchange.after(c.io, c.options.discovery.full_ms);
            } else if (connected) {
                // That one is gone, and another one has the time a new one has. But a tunnel has waited for the whole.
                connected = false;
                if (!x.tunnel) connect_by = exchange.after(c.io, t.hc.options.connect_timeout_ms);
                fall_at = null;
                held = false;
                full_at = null;
            }
            if (falls_back and fall_at == null and (x.stage == .dialing or x.stage == .held)) {
                held = x.stage == .held;
                fall_at = exchange.after(c.io, @max(1, c.options.discovery.fallback_ms));
                if (racing != null and !race.begun) {
                    // Not under the lock: it asks the system where this machine sends from.
                    x.release();
                    const head_start = t.headStart(x.route.key);
                    x.acquire();
                    race.at = exchange.after(c.io, head_start);
                    // What the owner said meanwhile is looked at first.
                    continue;
                }
            }
            var until = t.total;
            // While there is a connection, it is for the server to let the request in, for as long as `full_ms` says. A
            // tunnel waits for its SETTINGS too, and those belong to the connecting.
            if (x.stage != .connected) {
                until = exchange.earlier(until, exchange.earlier(connect_by, fall_at));
            } else {
                if (x.tunnel) until = exchange.earlier(until, connect_by);
                until = exchange.earlier(until, full_at);
            }
            // TCP stands and HTTP/3 does not: as if the time to fall back had passed.
            const lost = race.ready and x.stage != .connected;
            if (lost or exchange.passed(c.io, until)) {
                x.quit = true;
                x.poke();
                if (exchange.passed(c.io, t.total)) return error.Timeout;
                // Before the lock is given up: a connection that comes up behind it says that it works after all.
                if (falls_back and x.stage != .connected and !held) t.broke(x, .late);
                return .{ .elsewhere = error.Timeout };
            }
            // TCP is begun only while a connection is being made, or may not be: not while one stands, and not between
            // one that went and the next, whose time begins anew above. One that was begun goes on, and counts if the
            // connection goes.
            if (x.stage == .dialing or x.stage == .held) if (race.at) |at| {
                if (exchange.passed(c.io, at)) race.begin(c.io, &t.req.url, t.seen[0..t.seen_len]) else until = exchange.earlier(until, at);
            };
            try x.park(until);
        }
        return null;
    }

    /// The client over TCP with which a new connection is raced (`Discovery.race_ms`), if this request may. Three
    /// more cases need no word here: a `race_ms` of 0 is a clock that never runs out, one that is not below
    /// `fallback_ms` runs out behind it, and a client without a pool is told so by `http.Client.warm`, which then
    /// makes nothing ready.
    fn mayRace(t: *const Trip) ?*http.Client {
        const tcp = switch (t.c.options.mode) {
            .discover => |tcp| tcp,
            .http3_only => return null,
        };
        // A connection made ready would not be the one this request takes.
        if (t.req.addresses.len != 0) return null;
        // Nothing may run beside the caller's thread.
        if (t.hc.options.inline_blocking or tcp.options.inline_blocking) return null;
        return tcp;
    }

    /// How long a new connection is alone before TCP is begun beside it, in milliseconds; 0: for ever.
    fn headStart(t: *const Trip, key: []const u8) u64 {
        const fixed = t.c.options.discovery.race_ms;
        return client_history.headStart(fixed, if (fixed == 0) null else t.c.history.roundTrip(key));
    }

    fn broke(t: *Trip, x: *Exchange, why: alt_svc.Why) void {
        const u = &t.req.url;
        if (x.route.pin().len != 0) return t.c.known.brokeAt(u.host, u.port, x.route.pin(), why, t.c.now());
        t.c.known.broke(u.host, u.port, x.route.host(), x.route.port, why, t.c.now());
    }

    fn lookup(t: *Trip, host: []const u8, port: u16, out: *[exchange.max_addresses]exchange.Address, until: ?Io.Timestamp) Error!u8 {
        // Everybody who waits for this connection has given the same ones.
        if (t.req.addresses.len != 0) {
            const pin: addresses.Pin = .of(t.req.addresses, port);
            @memcpy(out[0..pin.len], pin.list[0..pin.len]);
            return pin.len;
        }
        if (Io.net.IpAddress.parse(host, port)) |a| {
            out[0] = a;
            return 1;
        } else |_| {}
        const n = try t.lookupName(host, port, out, until);
        // The origin's own name: over TCP it is there too.
        if (std.ascii.eqlIgnoreCase(host, t.req.url.host)) t.keep(out[0..n]);
        return n;
    }

    fn lookupName(t: *Trip, host: []const u8, port: u16, out: *[exchange.max_addresses]exchange.Address, until: ?Io.Timestamp) Error!u8 {
        const name = if (t.by_dns)
            addresses.nameOfDns(host) orelse return error.UnknownHostName
        else
            Io.net.HostName.init(host) catch return error.UnknownHostName;
        const io = t.c.io;
        if (t.asked) |q| {
            // Once: the next connection is made later.
            t.asked = null;
            defer q.unref();
            if (std.ascii.eqlIgnoreCase(q.host(), host)) {
                const n = try q.found(io, port, out, until);
                if (n != 0) return n;
            }
        }
        // On this thread: it may be confined, and others are not.
        if (t.hc.options.inline_blocking) return addresses.lookup(io, name, port, out);
        const at: ?Io.Clock.Timestamp = if (until) |u| .{ .raw = u, .clock = .awake } else null;
        return deadline.run(io, at, addresses.lookup, .{ io, name, port, out }) catch |err| switch (err) {
            error.ConcurrencyUnavailable => addresses.lookup(io, name, port, out),
            else => |e| e,
        };
    }

    /// Sends the body. When the server wants no more of it, or has answered, that is no error.
    fn feed(t: *Trip, x: *Exchange) Error!void {
        var up: exchange.Upload = .{ .x = x, .until = t.total };
        const whole = blk: {
            if (t.req.stream) |s| {
                s.streamTo(&up.writer) catch |err| {
                    if (err == error.RequestBodyFailed) return error.RequestBodyFailed;
                    break :blk false;
                };
            } else up.writer.writeAll(t.req.body.?) catch break :blk false;
            break :blk true;
        };
        if (up.why) |err| return err;
        x.acquire();
        defer x.release();
        // Else what is left of it is given up; the answer stays.
        if (whole) x.up_end = true else x.quit = x.down_end;
        x.poke();
    }

    /// The answer as `http.Client` hands it on. `x` is its own from here on.
    fn respond(t: *Trip, x: *Exchange, asked_gzip: bool) Error!Response {
        const c = t.c;
        // Written once, before the caller was woken.
        const fields = x.head.?.fields[1..];
        const headers = c.gpa.alloc(http.Header, fields.len) catch |err| {
            x.drop();
            return err;
        };
        defer c.gpa.free(headers);
        var alt: alt_svc.Field = .{};
        var how_old: ?[]const u8 = null;
        for (headers, fields) |*h, f| {
            h.* = .{ .name = f.name, .value = f.value };
            if (std.mem.eql(u8, f.name, "alt-svc")) alt.add(f.value);
            if (std.mem.eql(u8, f.name, "age")) how_old = f.value;
        }
        if (alt.said) |said| if (c.options.mode == .discover and x.status != 421)
            c.known.note(t.req.url.host, t.req.url.port, said, Client.age(how_old), c.now());
        const accepted = x.tunnel and x.status < 300;
        // Refused: an ordinary answer, and nothing more to say to it.
        if (x.tunnel and !accepted) {
            x.read_timeout_ms = t.req.body_read_timeout_ms;
            Exchange.endUpload(x);
        }
        return t.hc.synthetic(.{
            .tunnel = if (accepted) x.tunnelEnds() else null,
            .status = x.status,
            .headers = headers,
            .stream = x.body(),
            .decompress = asked_gzip,
            .proto = .http3,
        }) catch |err| switch (err) {
            // That word is for what the caller of a request gives.
            error.InvalidHeader => error.MalformedResponse,
            else => err,
        };
    }
};
