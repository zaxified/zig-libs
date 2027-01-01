// SPDX-License-Identifier: MIT

//! The engine of a client whose transport runs in this process: `quicio` moves the datagrams, `quic` is the
//! connection. Of the client this file alone knows them. One App for each worker, with a pool of its own; which
//! worker has a request says the hash of its route, so all requests of one route meet.

const std = @import("std");
const quic = @import("quic");
const quicio = @import("quicio");
const tlsclient = @import("tlsclient");
const netaddr = @import("netaddr");
const addresses = @import("client_addresses.zig");
const client = @import("client.zig");
const pool = @import("client_pool.zig");
const exchange = @import("client_exchange.zig");
const code = @import("error_code.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Address = exchange.Address;

const Group = quicio.Group(App);
const Pool = pool.Pool(Driver);

/// How many sockets a worker keeps, beside the current one and the one before, for connections that stayed at a move:
/// so many changes of network such a connection outlives for certain, while new ones are made after each.
const kept_sockets = 4;

/// What `Pool` wants of an engine, for one worker.
const Driver = struct {
    engine: *Engine,
    /// Of the worker, on whose thread the pool calls.
    index: u16,

    pub const Carrier = @import("carrier.zig").Carrier;
    pub const Link = quicio.Link;

    pub fn connect(d: *Driver, place: *Pool.Place, address: Address) pool.ConnectError!void {
        const e = d.engine;
        if (!routed(e.io, &address)) return error.Unreachable;
        var tls = e.tls;
        // The origin, also when it is an alternative that is connected to (RFC 7838 section 2.1).
        const name = place.origin.route.name();
        if (tls.ca == .no_verification) {
            // Anybody will do, whatever name is in the certificate.
            tls.host = .no_verification;
            tls.server_name = name;
        } else tls.host = .{ .explicit = name };
        if (place.no_ticket) tls.session_cache = null;
        // For `follow`: a later answer to the same question says whether the machine is in another network.
        place.from = d.app().way(addresses.ipOf(&address));
        d.worker().connect(.{ .remote = address, .tls = &tls, .config = &e.config }, place) catch |err| return switch (err) {
            error.TooMany => error.TooMany,
            error.Closing => error.Closing,
            error.OutOfMemory => error.OutOfMemory,
            error.EntropyUnavailable => error.EntropyUnavailable,
            error.AddressFamilyUnsupported, error.InvalidConfig, error.AddressInUse => error.Unreachable,
        };
    }

    /// False: this machine has no way there, IPv6 addresses above all where it has none. A datagram to it would vanish
    /// without a word, and the next address would have to wait. Connecting a socket for datagrams sends nothing.
    fn routed(io: Io, address: *const Address) bool {
        const s = address.connect(io, .{ .mode = .dgram, .protocol = .udp }) catch |err| return switch (err) {
            error.NetworkUnreachable, error.HostUnreachable, error.NetworkDown, error.AddressUnavailable, error.AddressFamilyUnsupported, error.AccessDenied => false,
            // That is no word about the address.
            else => true,
        };
        s.close(io);
        return true;
    }

    pub fn now(d: *Driver) u64 {
        return d.engine.group.now();
    }

    pub fn roundTrip(_: *Driver, place: *const Pool.Place) ?u64 {
        return if (place.carrier.info().rtt) |rtt| rtt.smoothed else null;
    }

    fn worker(d: *Driver) *Group.Worker {
        return &d.engine.group.workers[d.index];
    }

    fn app(d: *Driver) *App {
        return @fieldParentPtr("driver", d);
    }
};

const App = struct {
    driver: Driver,
    pool: Pool,
    looker: Group.Task = .{ .func = look },
    /// `looker` is on its way.
    asked: std.atomic.Value(bool) = .init(false),
    /// The worker's socket is on an address `Client.move` was given, until it is given none. The worker's.
    pinned: bool = false,
    /// What the system says of the way to a server beside the address it sends from. The worker's.
    routes: addresses.Routes,

    pub const Conn = *Pool.Place;

    /// Where this worker's datagrams to an address leave from now, and through what. Null: the machine has no way there.
    fn way(a: *App, ip: netaddr.Ip) ?addresses.Way {
        const e = a.driver.engine;
        const from = e.source(ip) orelse return null;
        return .{ .from = from, .through = e.through(&a.routes, ip) };
    }

    /// After a move: every connection is asked about, at the next change, from where the machine sends now. Also
    /// those that stayed, which end, and what was begun in their place meanwhile. One the machine has no way to at
    /// this moment keeps what was known, and the way that comes counts as another.
    fn sent(a: *App) void {
        for (a.pool.places.items) |pl| {
            const is = a.way(addresses.ipOf(&pl.address)) orelse {
                pl.cut = true;
                continue;
            };
            pl.cut = false;
            // A question about the same address that has no answer this once (no memory for it) leaves what was known:
            // else the next router there would pass for the first that was ever heard of, and nothing would move.
            if (pl.from) |was| if (was.from.eql(is.from) and was.through.known() and !is.through.known()) continue;
            pl.from = is;
        }
    }

    pub fn incoming(_: *App, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .ignore;
    }

    pub fn open(_: *App, conn: *Conn, c: *quic.Connection, link: *quicio.Link, arg: ?*anyopaque) void {
        const place: *Pool.Place = @ptrCast(@alignCast(arg.?));
        place.carrier = .{ .c = c };
        place.link = link.*;
        conn.* = place;
    }

    pub fn notice(a: *App, conn: *Conn, _: *quic.Connection, n: quic.connection.Notice) void {
        if (n == .connected) a.pool.connected(conn.*, n.connected.resumed, n.connected.early);
    }

    pub fn drive(a: *App, conn: *Conn, _: *quic.Connection, now: quic.Instant) quicio.Turn {
        return switch (a.pool.drive(conn.*, now)) {
            .again => .again,
            .wait => |at| .{ .wait = at },
            .done => .done,
        };
    }

    pub fn gone(a: *App, conn: *Conn) void {
        a.pool.gone(conn.*);
    }

    /// `Worker.move` could not take it along, whatever the reason.
    pub fn stayed(a: *App, conn: *Conn, c: *quic.Connection, _: quicio.StayError) void {
        a.pool.stayed(conn.*);
        // What it has under way waits on a network that may be gone: the server is asked, and has `left_behind_ms`.
        const within = a.driver.engine.left_behind;
        if (within != 0) c.expectAnswer(a.driver.now(), within);
    }

    /// The worker leaves, also because of an error, and nobody looks into the mailbox any more: so it takes nothing from
    /// here on, and whoever is in it, or waits for a connection, is told.
    pub fn idle(a: *App) bool {
        a.pool.finish();
        return true;
    }

    /// `Mailbox.nudge`. Any thread. When the worker leaves, `idle` sees to it.
    fn nudge(ctx: *anyopaque) void {
        const a: *App = @ptrCast(@alignCast(ctx));
        if (!a.asked.swap(true, .acq_rel)) _ = a.driver.engine.group.post(a.driver.index, &a.looker);
    }

    fn look(task: *Group.Task, _: *Group.Worker) void {
        const a: *App = @fieldParentPtr("looker", task);
        // Before the mailbox is emptied: who comes behind this look asks for another one.
        _ = a.asked.swap(false, .acq_rel);
        a.pool.look();
    }
};

pub const Engine = struct {
    gpa: Allocator,
    io: Io,
    apps: []App,
    config: quic.connection.Config,
    /// `Connections.left_behind_ms`, in nanoseconds.
    left_behind: u64,
    /// What every connection starts with, but for the name.
    tls: tlsclient.quic.Options,
    /// Where this machine would send from to an address. Tests put a network of their own here.
    source: *const fn (netaddr.Ip) ?netaddr.Ip = addresses.sourceOf,
    /// Through which interface and router. Tests likewise.
    through: *const fn (*addresses.Routes, netaddr.Ip) addresses.Through = addresses.Routes.ask,
    group: Group,

    /// In place.
    pub fn init(e: *Engine, gpa: Allocator, io: Io, setup: *const client.Setup) client.InitError!void {
        const o = setup.options;
        const n = &o.connections;
        e.* = .{
            .gpa = gpa,
            .io = io,
            .apps = try gpa.alloc(App, o.workers),
            .config = .{
                .idle_timeout_ms = n.silence_ms,
                .handshake_timeout_ms = n.handshake_ms,
                .keep_alive_ms = n.keep_alive_ms,
            },
            .left_behind = @as(u64, n.left_behind_ms) * std.time.ns_per_ms,
            .tls = .{
                .host = undefined,
                .ca = setup.ca,
                .anchors = o.tls.anchors,
                .alpn_protocols = &.{"h3"},
                .transport_parameters = "",
                .client_auth = o.tls.client_auth,
                .client_auth_select = o.tls.client_auth_select,
                .session_cache = setup.sessions,
                .early_data = o.tls.early_data,
                // The group's threads answer it (`listen`), and the worker itself where they cannot.
                .chain_elsewhere = o.tls.chain_threads != 0,
                // The driver fills them in.
                .realtime_now = undefined,
                .entropy = undefined,
            },
            .group = undefined,
        };
        errdefer gpa.free(e.apps);
        const s = &e.config.streams;
        // As the server side allows a client by default: HTTP/3 takes three, and RFC 9114 section 6.2 asks for room
        // beside them for streams of types we do not know, which are refused.
        s.max_streams_uni = 8;
        s.max_stream_window = n.max_stream_window;
        s.stream_data_bidi_local = @min(s.stream_data_bidi_local, n.max_stream_window);
        s.max_data_window = n.max_connection_window;
        s.max_data = @min(s.max_data, n.max_connection_window);
        if (o.datagrams != null) e.config.datagrams.max_frame_size = std.math.maxInt(u16);

        for (e.apps, 0..) |*a, i| {
            a.* = .{ .driver = .{ .engine = e, .index = @intCast(i) }, .pool = undefined, .routes = .{ .gpa = gpa } };
            a.pool = .init(gpa, io, &a.driver, .{
                .connections = n.max,
                .idle = @as(u64, n.idle_ms) * std.time.ns_per_ms,
                .stagger = @as(u64, n.attempt_delay_ms) * std.time.ns_per_ms,
                .per_route = n.per_server,
                .more_after = @as(u64, n.more_after_ms) * std.time.ns_per_ms,
                .limits = setup.limits,
            }, App.nudge, a, setup.sign, setup.sign_ctx);
        }
        // One socket for both families where the system has IPv6.
        e.listen(io, .{ .ip6 = .unspecified(0) }, false, o) catch |err| switch (err) {
            error.AddressFamilyUnsupported, error.AddressUnavailable, error.OptionUnsupported => try narrow(e.listen(io, .{ .ip4 = .unspecified(0) }, null, o)),
            else => |x| try narrow(@as(quicio.InitError!void, x)),
        };
    }

    fn listen(e: *Engine, io: Io, address: Address, ip6_only: ?bool, o: *const client.Options) quicio.InitError!void {
        return e.group.init(e.gpa, io, e.apps, .{
            .address = address,
            .endpoint = .{
                .connection = &e.config,
                .server = false,
                // A connection that was closed keeps its place there for a moment, in which it answers what still comes.
                .max_connections = @min(2 *| o.connections.max +| 64, 1 << 24),
                .unix_at_zero = 0,
            },
            .shared_port = false,
            // A connection that stayed at a move, and has requests yet, is not closed by the moves after it.
            .kept_sockets = kept_sockets,
            .recv_buffer = o.engine.user.receive_buffer,
            .send_buffer = o.engine.user.send_buffer,
            .ip6_only = ip6_only,
            .close_code = code.no_error,
            // An address where nobody is says so, and the next one need not wait for `attempt_delay_ms`.
            .icmp = true,
            // `tls.chain_threads`. A connection has one chain out at the most, so the bound sends none back to
            // the worker. What these threads read (the trust, `tls.anchors`) lives longer than the group.
            .signers = .{ .threads = o.tls.chain_threads, .waiting = @max(1, o.connections.max) },
        });
    }

    fn narrow(r: quicio.InitError!void) client.InitError!void {
        return r catch |err| switch (err) {
            error.InvalidConfig => error.InvalidOptions,
            error.OptionUnsupported, error.AddressInUse => error.Unexpected,
            else => |x| x,
        };
    }

    pub fn start(e: *Engine) error{ OutOfMemory, SystemResources, Unexpected }!void {
        e.group.start() catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Unexpected, error.AlreadyStarted => error.Unexpected,
            else => error.SystemResources,
        };
    }

    /// Whose mailbox takes requests of this route.
    pub fn mailbox(e: *Engine, key: []const u8) *exchange.Mailbox {
        const i = if (e.apps.len == 1) 0 else std.hash.Wyhash.hash(0, key) % e.apps.len;
        return &e.apps[@intCast(i)].pool.mailbox;
    }

    /// `Client.move`, one worker after the other.
    pub fn move(e: *Engine, to: ?Address) client.MoveError!client.Moved {
        var result: client.MoveError!void = {};
        var sum: client.Moved = .{};
        for (e.apps) |*a| {
            var m: Mover = .{ .io = e.io, .app = a, .to = to };
            if (!e.group.post(a.driver.index, &m.task)) return error.Closing;
            // A task that was taken is run.
            m.done.waitUncancelable(e.io);
            sum.moved += m.moved.moved;
            sum.stayed += m.moved.stayed;
            m.result catch |err| {
                result = switch (err) {
                    error.OptionUnsupported, error.NotUdpSocket, error.NotBound, error.Connected, error.InvalidSocket, error.SharedPort => error.Unexpected,
                    else => |x| x,
                };
            };
        }
        try result;
        return sum;
    }

    /// `Client.moveIfChanged`: each worker that has a connection whose datagrams would leave from another address now
    /// than when it began, or last moved, or through another interface or router, moves as by `move(null)`. A
    /// connection the machine has no way to at this moment says nothing yet, and is a reason to move when there is a
    /// way again, whatever it is: the same address after a gap may be another network. A worker that `move` put on
    /// an address the caller chose stays there: the caller knows something the routes do not say.
    pub fn follow(e: *Engine) client.MoveError!client.Moved {
        var result: client.MoveError!void = {};
        var sum: client.Moved = .{};
        for (e.apps) |*a| {
            var f: Follower = .{ .io = e.io, .app = a };
            if (!e.group.post(a.driver.index, &f.task)) return error.Closing;
            f.done.waitUncancelable(e.io);
            sum.moved += f.moved.moved;
            sum.stayed += f.moved.stayed;
            f.result catch |err| {
                result = switch (err) {
                    error.OptionUnsupported, error.NotUdpSocket, error.NotBound, error.Connected, error.InvalidSocket, error.SharedPort => error.Unexpected,
                    else => |x| x,
                };
            };
        }
        try result;
        return sum;
    }

    const Follower = struct {
        task: Group.Task = .{ .func = run },
        io: Io,
        app: *App,
        result: quicio.MoveError!void = {},
        moved: quicio.Moved = .{},
        done: Io.Event = .unset,

        fn run(task: *Group.Task, w: *Group.Worker) void {
            const f: *Follower = @fieldParentPtr("task", task);
            defer f.done.set(f.io);
            if (f.app.pinned) return;
            const places = &f.app.pool.places;
            const elsewhere = for (places.items) |pl| {
                const was = pl.from orelse continue;
                const is = f.app.way(addresses.ipOf(&pl.address)) orelse {
                    // Whatever comes after it may be another network with the same addresses, for all the system says.
                    pl.cut = true;
                    continue;
                };
                if (pl.cut or is.other(was)) break true;
                // What the system did not say when the connection began is known from now on.
                if (!was.through.known()) pl.from = is;
            } else false;
            if (!elsewhere) return;
            f.moved = w.move(.{ .address = null }) catch |err| {
                // Asked again at the next change: what they began from is as it was.
                f.result = err;
                return;
            };
            f.app.sent();
        }
    };

    const Mover = struct {
        task: Group.Task = .{ .func = run },
        io: Io,
        app: *App,
        to: ?Address,
        result: quicio.MoveError!void = {},
        moved: quicio.Moved = .{},
        done: Io.Event = .unset,

        fn run(task: *Group.Task, w: *Group.Worker) void {
            const m: *Mover = @fieldParentPtr("task", task);
            defer m.done.set(m.io);
            m.moved = w.move(.{ .address = m.to }) catch |err| {
                m.result = err;
                return;
            };
            m.app.pinned = m.to != null;
            m.app.sent();
        }
    };

    /// Everything under way ends, and nothing begins any more. When it returns, no exchange is the engine's.
    pub fn finish(e: *Engine) void {
        e.group.stop(.{});
        // Its error is that of each request, too. Each worker has finished its pool; one that never ran has nothing in it.
        e.group.wait() catch {};
    }

    /// After `finish`, when no thread is in `Mailbox.put` any more.
    pub fn deinit(e: *Engine) void {
        e.group.deinit();
        // No worker asks any more.
        for (e.apps) |*a| a.routes.deinit();
        e.gpa.free(e.apps);
        e.* = undefined;
    }

    pub fn counts(e: *const Engine) client.Stats {
        var s: client.Stats = .{};
        for (e.apps) |*a| {
            const c = &a.pool.counts;
            s.connections += c.open.load(.monotonic);
            s.connections_opened += c.opened.load(.monotonic);
            s.resumed += c.resumed.load(.monotonic);
            s.early += c.early.load(.monotonic);
            s.connections_beside += c.beside.load(.monotonic);
        }
        for (0..e.apps.len) |i| {
            const w = e.group.stats(i);
            const t = &s.transport;
            t.sent += w.packets_sent;
            t.received += w.packets_received;
            t.lost += w.packets_lost;
            t.octets_sent += w.octets_sent;
            t.octets_received += w.octets_received;
            t.kernel_drops += w.kernel_drops;
            s.chains_elsewhere += w.chains;
        }
        return s;
    }
};
