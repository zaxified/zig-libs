// SPDX-License-Identifier: MIT

//! Hosts with endpoints, each driven the way a socket driver would: a server with one worker or
//! several behind one address, clients with one socket each and many connections on it. Between them a
//! network that delays, loses, repeats and reorders datagrams and hands over what arrives together as
//! one batch. The applications ask for a number of octets and compare every one that comes.
//!
//! Everything follows from the seed.

const std = @import("std");
const quic = @import("../root.zig");
const real = @import("real.zig");
const proof = @import("proof.zig");
const api = @import("api.zig");
const connection = @import("../connection.zig");
const endpoint = @import("../endpoint.zig");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const Row = @import("../endpoint_routes.zig").Row;
const paths = @import("../connection_paths.zig");
const Book = @import("book.zig").Book;
const Endpoint = endpoint.Endpoint;
const Connection = connection.Connection;
const Address = quic.Address;
const StreamId = quic.StreamId;

pub const ms = std.time.ns_per_ms;

pub fn octet(id: StreamId, at: usize) u8 {
    return @truncate(at *% 31 +% at / 256 +% @as(usize, @intCast(@backingInt(id))) *% 7);
}

/// `octet` of all of `out`, by rows of 256 with one step between their octets.
fn octets(out: []u8, id: StreamId, from: usize) void {
    const V = @Vector(16, u8);
    const steps: V = comptime blk: {
        var x: [16]u8 = undefined;
        for (&x, 0..) |*b, i| b.* = @truncate(i * 31);
        break :blk x;
    };
    var i: usize = 0;
    while (i < out.len) {
        const at = from + i;
        const first = octet(id, at);
        if (out.len - i >= 16 and at % 256 <= 240) {
            out[i..][0..16].* = steps +% @as(V, @splat(first));
            i += 16;
        } else {
            out[i] = first;
            i += 1;
        }
    }
}

/// Whether `bytes` are `octet` from `from` on. A run at once: most of what a town moves is read by this.
fn holds(bytes: []const u8, id: StreamId, from: usize) bool {
    var want: [1024]u8 = undefined;
    var i: usize = 0;
    while (i < bytes.len) {
        const n = @min(want.len, bytes.len - i);
        octets(want[0..n], id, from + i);
        if (!std.mem.eql(u8, bytes[i..][0..n], want[0..n])) return false;
        i += n;
    }
    return true;
}

/// What the workers of a town share, if a test gives them nothing else.
pub const token_key: [32]u8 = "the static key of all our tokens".*;
pub const other_token_key: [32]u8 = "a key nobody else has, for a day".*;

pub const Options = struct {
    seed: u64 = 1,
    /// Of the server, but for `connection`, `server` and `worker`.
    server: endpoint.Config = .{ .connection = undefined, .server = true, .max_connections = 400, .unix_at_zero = 1_797_984_000 },
    client: endpoint.Config = .{ .connection = undefined, .server = false, .max_connections = 400, .unix_at_zero = 1_797_984_000 },
    server_connection: connection.Config = .{},
    client_connection: connection.Config = .{},
    workers: u8 = 1,
    clients: u8 = 1,
    delay: u64 = 10 * ms,
    jitter: u64 = 0,
    /// In a thousand.
    loss: u16 = 0,
    dup: u16 = 0,
    /// A datagram takes so much longer, in a thousand.
    late: u16 = 0,
    /// How often, in a thousand, a socket takes no more for a while.
    full: u16 = 0,
    /// Longer datagrams vanish.
    mtu: usize = 65535,
    /// Sockets are chosen by connection ID where there is one, or always by the peer's address.
    steered: bool = true,
    /// Tickets, resumption and 0-RTT.
    early: bool = false,
    /// About so often the NAT of one client gets another port or host. A client needs a `keep_alive_ms` then.
    rebind: u64 = 0,
    /// How many clients, in a thousand, offer a post-quantum key share: their ClientHello takes two
    /// datagrams, and what comes between them waits for its keys.
    wide: u16 = 0,
    /// What a driver does with a full socket. It finds out by `transmit` and keeps that batch until the
    /// socket takes datagrams again; or it asks the socket first.
    keeps_batch: bool = false,
    /// It follows the timers of connections that are not held; or it sleeps until the socket is ready.
    minds_timers: bool = false,
    /// The town keeps a book of what goes to addresses that proved nothing, by the factor of the server. Only where
    /// every datagram for the server goes through `receive`.
    book: bool = false,
    /// The server's limit for such addresses is taken away: the book has to find it out.
    unlimited: bool = false,
    allocators: [2]?std.mem.Allocator = .{ null, null },
};

/// What a client wants of one connection.
pub const Job = struct {
    streams: u8 = 1,
    octets: u32 = 1000,
    /// Rounds of requests, `pause` apart, with another connection ID of the peer's for each.
    rounds: u8 = 1,
    pause: u64 = 100 * ms,
    version: quic.Version = .v1,
    given_up: ?quic.Version = null,
    /// Stays after its last round.
    stay: bool = false,
    /// Uses the token of an earlier connection, if there is one.
    token: bool = false,
    /// A key share that makes the ClientHello longer than one datagram.
    wide: bool = false,
    /// Not 0: it takes so many octets a second of all it asked for, and no more, in one round.
    rate: u32 = 0,
    /// Once it has taken so many octets of its answers it takes no more, and so gives no more credit.
    stops_after: ?u32 = null,
    /// Once it has taken so many octets of its answers the network brings it nothing any more, and what it says still arrives: it
    /// acknowledges nothing, and stays.
    deaf_after: ?u32 = null,
    /// Not that of the town.
    config: ?*const connection.Config = null,
};

pub const End = enum { running, done, refused, bad_token, reset, idle, no_handshake, version, peer, local, no_memory };

/// What the town knows about a client that its end does not say.
pub const Story = struct {
    original: quic.Cid,
    /// Its key share is a post-quantum one.
    wide: bool,
    /// By `Job.deaf_after`.
    deaf: bool = false,
    /// Handshake datagrams the network lost, on the way from the client and to it.
    lost: [2]u16 = .{ 0, 0 },
    /// So many times, at moments of their own, all that the server said in 1-RTT went to an address the client had before.
    nowhere: u16 = 0,
    nowhere_at: u64 = 0,
    /// Datagrams the server gave no answer to because of a limit or a rate.
    limited: u16 = 0,
    /// Where it was when a worker made its connection. Its first connection ID counts only with that address, so
    /// elsewhere its Initials are those of somebody new, whom a limit may refuse.
    accepted: ?Address = null,
};

const Stream = struct { id: StreamId = @fromBackingInt(0), open: bool = false, want: u32 = 0, asked: u8 = 0, moved: u32 = 0, over: bool = false, stuck: bool = false };

/// The application at one end of a connection.
pub const App = struct {
    used: bool = false,
    server: bool,
    handle: endpoint.Handle = undefined,
    job: Job = .{},
    number: u32 = 0,
    connected: bool = false,
    round: u8 = 0,
    again_at: ?u64 = null,
    streams: [100]Stream = @splat(.{}),
    count: u8 = 0,
    /// By `Job.stops_after`.
    stopped: bool = false,
    /// With `Job.rate`.
    sip_at: u64 = 0,
    held: ?*Held = null,

    /// When it wants a turn, for `rearm`.
    pub fn due(a: *const App, c: *const Connection) ?u64 {
        if (a.job.rate != 0 and a.connected and !c.isOver()) return a.sip_at;
        const at = a.again_at orelse return null;
        return if (c.isOver() or at == std.math.maxInt(u64)) null else at;
    }
};

const Held = struct { entropy: [tlsclient.Client.Options.entropy_len]u8, options: tlsclient.quic.Options };

pub const Worker = struct {
    town: *Town,
    host: *Host,
    e: *Endpoint,
    cfg: endpoint.Config,
    apps: []App,
    full_until: u64 = 0,
    /// With `endpoint.Config.ceiling`: the most that was held after any call that may add to it.
    peak: usize = 0,
    out: [12 * 1200]u8 = undefined,
    /// The batch the socket did not take.
    unsent: ?connection.Transmit = null,
    unsent_octets: [12 * 1200]u8 = undefined,

    pub fn open(w: *Worker, t: *Town, h: *Host, cfg: endpoint.Config) !void {
        const gpa = t.o.allocators[@intFromBool(!cfg.server)] orelse t.gpa;
        w.* = .{ .town = t, .host = h, .e = undefined, .cfg = cfg, .apps = undefined };
        w.apps = try t.gpa.alloc(App, cfg.max_connections);
        errdefer t.gpa.free(w.apps);
        @memset(w.apps, .{ .server = cfg.server });
        w.e = try t.gpa.create(Endpoint);
        errdefer t.gpa.destroy(w.e);
        var seed: [32]u8 = undefined;
        t.random.bytes(&seed);
        try w.e.init(gpa, &w.cfg, &seed);
    }

    /// The endpoint goes without a word, as when a process dies.
    pub fn close(w: *Worker) void {
        for (w.apps) |*a| if (a.held) |x| w.town.gpa.destroy(x);
        w.e.deinit();
        w.town.gpa.destroy(w.e);
        w.town.gpa.free(w.apps);
    }

    /// Accepts a client that waits.
    pub fn admit(w: *Worker, id: endpoint.WaitingId) !void {
        const original = w.e.incoming(id).?.original_dcid;
        const from = w.e.incoming(id).?.remote;
        const story: ?*Story, const number: u32 = for (w.town.stories.items, 0..) |*s, i| {
            if (s.original.eql(original.slice())) break .{ s, @intCast(i) };
        } else .{ null, std.math.maxInt(u32) };
        const h = w.e.accept(w.town.now, id, .{ .tls = &w.town.tls }) catch |err| switch (err) {
            error.TooMany => {
                if (story) |s| s.limited += 1;
                return w.e.ignore(id);
            },
            error.Junk => return,
            // It still waits.
            error.OutOfMemory => if (w.town.starving) return else return err,
            else => return err,
        };
        w.apps[h.index] = .{ .used = true, .server = true, .handle = h, .number = number };
        if (w.town.o.unlimited) w.e.slots[h.index].c.?.path.trusted = true;
        if (story) |s| s.accepted = from;
    }

    /// The loop of a driver: turns until nobody wants one.
    pub fn turns(w: *Worker) !void {
        const t = w.town;
        if (w.e.blocked and t.now >= w.full_until) {
            // Before `writable`, or it would be overtaken.
            if (w.unsent) |x| try t.send(&x, w.unsent_octets[0..x.len]);
            w.unsent = null;
            w.e.writable();
        }
        var n: usize = 0;
        while (w.e.next(t.now)) |h| {
            try w.turn(h);
            n += 1;
            if (n > 200_000) return error.NeverQuiet;
        }
        // Every turn did what was due, or this driver would be back at once, for ever. That holds for an
        // endpoint whose time to close is over as well, though its owner should have asked `closed`.
        if (w.e.nextTimeout()) |at| if (at <= t.now) return error.TimerNotInFuture;
    }

    fn measure(w: *Worker) void {
        if (w.cfg.ceiling != null) w.peak = @max(w.peak, w.e.inUse());
    }

    fn turn(w: *Worker, h: endpoint.Handle) !void {
        const t = w.town;
        defer w.measure();
        const c = w.e.get(h) orelse return error.TurnOfNobody;
        const a = &w.apps[h.index];
        if (!a.used or a.handle != h) return error.TurnOfNobody;
        while (c.notice()) |n| switch (n) {
            .connected => a.connected = true,
            .new_token => |x| {
                if (w.host.token_len != 0 and t.random.boolean()) continue;
                @memcpy(w.host.token[0..x.len], x);
                w.host.token_len = x.len;
            },
            .handshake_confirmed, .path_changed, .datagram_room, .migrated, .probed => {},
            .signature_needed, .chain_needed => return error.Unexpected,
        };
        while (c.event()) |x| switch (x) {
            .early_data_rejected => for (&a.streams) |*s| {
                s.* = .{};
            },
            .closed => |y| try w.ended(a, y),
            .writable => |id| for (&a.streams) |*s| {
                if (s.open and s.id == id) s.stuck = false;
            },
            else => {},
        };
        if (!c.isOver()) if (a.server) try serve(a, c) else try w.ask(a, c);
        const known = w.e.blocked;
        if (w.full()) {
            if (t.o.keeps_batch and !known and w.unsent == null) if (try proof.transmit(c, t.now, &w.unsent_octets, 12)) |x| {
                w.unsent = x;
                t.batches_kept += 1;
            };
            return w.e.hold(h);
        }
        if (try proof.transmit(c, t.now, &w.out, 12)) |x| {
            if (t.follow == a.number) std.debug.print("{d:>7} us {s} says {d} of {d} to port {d} of {d}: {t}, address proved {}\n", .{ t.now / 1000 - 1_000_000, if (a.server) "server" else "client", x.len, x.segment_size, x.remote.getPort(), x.remote.ip4.bytes[2], c.state, c.path.validated });
            try t.send(&x, w.out[0..x.len]);
            w.e.wake(h);
        }
        w.e.rearm(h, a.due(c));
        if (c.finished()) w.let(h);
    }

    /// The connection goes.
    pub fn let(w: *Worker, h: endpoint.Handle) void {
        const a = &w.apps[h.index];
        w.e.release(h);
        if (a.held) |x| w.town.gpa.destroy(x);
        a.* = .{ .server = a.server };
    }

    fn full(w: *Worker) bool {
        const t = w.town;
        if (t.now < w.full_until) return true;
        if (!t.chance(t.o.full)) return false;
        w.full_until = t.now + t.random.uintLessThan(u64, 20 * ms) + 1;
        t.sockets_full += 1;
        return true;
    }

    fn ended(w: *Worker, a: *App, why: connection.Closed) !void {
        const t = w.town;
        if (a.server) {
            if (t.follow == a.number) std.debug.print("{d:>7} us server ended: {any}\n", .{ t.now / 1000 - 1_000_000, why });
            switch (why) {
                .local => |x| if (x.space == .transport and !t.excused(x.code)) return error.ServerFoundFault,
                else => {},
            }
            return;
        }
        if (t.follow == a.number) std.debug.print("{d:>7} us client ended: {any}, {}\n", .{ t.now / 1000 - 1_000_000, why, w.e.get(a.handle).?.stats });
        const end: End = switch (why) {
            .idle_timeout => .idle,
            .handshake_timeout => .no_handshake,
            // Only a server follows anybody, and the town has no ICMP.
            .path_lost, .peer_unreachable => return error.Unexpected,
            .stateless_reset => .reset,
            .version_mismatch => .version,
            .local => |x| if (x.space == .transport) {
                if (!t.excused(x.code)) {
                    t.fault = x.code;
                    return error.ClientFoundFault;
                }
                t.ends.items[a.number] = .no_memory;
                return;
            } else if (t.ends.items[a.number] == .done) .done else .local,
            .peer => |x| if (x.space == .transport) switch (x.code) {
                0x02 => .refused,
                0x0b => .bad_token,
                // Closed by its application, before there were keys to say so (RFC 9000 §10.2.3).
                0x0c => .peer,
                else => if (t.excused(x.code)) .no_memory else {
                    std.debug.print("the peer closed with {x}\n", .{x.code});
                    return error.PeerFoundFault;
                },
            } else .peer,
        };
        t.ends.items[a.number] = end;
    }

    fn serve(a: *App, c: *Connection) !void {
        while (try c.acceptStream(.bidi)) |id| {
            // Ended ones make place.
            const s = for (&a.streams) |*s| {
                if (!s.open) break s;
            } else return error.TooManyStreams;
            s.* = .{ .id = id, .open = true };
        }
        for (&a.streams) |*s| if (s.open) {
            while (s.asked < 4) {
                const r = c.peek(s.id) catch break;
                if (r.bytes.len == 0) break;
                s.want = s.want << 8 | r.bytes[0];
                s.asked += 1;
                c.consume(s.id, 1);
                if (s.asked == 4) c.consume(s.id, 0);
            }
            if (s.asked < 4) continue;
            // It waits to be told: a wake-up that is lost ends the transfer.
            if (s.stuck) continue;
            var buf: [1500]u8 = undefined;
            while (s.moved < s.want) {
                const n = @min(buf.len, s.want - s.moved);
                octets(buf[0..n], s.id, s.moved);
                const k = c.write(s.id, buf[0..n]) catch break;
                if (k == 0) {
                    s.stuck = true;
                    break;
                }
                s.moved += @intCast(k);
            }
            if (s.moved == s.want) {
                c.finish(s.id) catch {};
                s.open = false;
            }
        };
    }

    fn ask(w: *Worker, a: *App, c: *Connection) !void {
        const t = w.town;
        if (!a.connected and !c.earlyData()) return;
        if (a.again_at) |at| {
            if (t.now < at) return;
            a.again_at = null;
            a.streams = @splat(.{});
            rotate(c);
        }
        var over: u8 = 0;
        var moved: u64 = 0;
        for (a.streams[0..a.job.streams]) |*s| {
            defer moved += s.moved;
            if (!s.open) {
                s.* = .{ .id = c.openStream(.bidi) catch continue, .open = true, .want = a.job.octets };
                var want: [4]u8 = undefined;
                std.mem.writeInt(u32, &want, s.want, .big);
                const n = c.write(s.id, &want) catch |e| {
                    if (!t.starving or e != error.OutOfMemory) return e;
                    return c.close(1, "no memory");
                };
                if (n != 4) return error.ShortWrite;
                try c.finish(s.id);
            }
            while (!s.over and a.job.rate == 0 and !a.stopped) {
                const r = c.peek(s.id) catch break;
                if (!holds(r.bytes, s.id, s.moved)) return error.WrongOctet;
                const n = r.bytes.len;
                const fin = r.fin;
                if (n == 0 and !fin) break;
                c.consume(s.id, n);
                s.moved += @intCast(n);
                if (fin) {
                    if (s.moved != s.want) return error.WrongLength;
                    s.over = true;
                }
            }
            over += @intFromBool(s.over);
        }
        if (a.job.stops_after) |n| a.stopped = a.stopped or moved >= n;
        if (a.job.deaf_after) |n| if (a.connected and moved >= n) {
            t.stories.items[a.number].deaf = true;
            t.some_deaf = true;
        };
        if (a.job.rate != 0 and t.now >= a.sip_at) {
            a.sip_at = t.now + 1000 * ms;
            var left: usize = a.job.rate;
            for (a.streams[0..a.job.streams]) |*s| if (s.open and left != 0) {
                const r = c.peek(s.id) catch continue;
                const n = @min(left, r.bytes.len);
                c.consume(s.id, n);
                left -= n;
            };
        }
        if (over < a.job.streams or !a.connected) return;
        a.round += 1;
        if (a.round < a.job.rounds) {
            a.again_at = t.now + a.job.pause;
        } else {
            t.ends.items[a.number] = .done;
            if (a.job.stay) {
                a.again_at = std.math.maxInt(u64);
            } else c.close(0, "done");
        }
    }

    /// What a client that changes paths does: goes over to a connection ID of the peer that nothing went
    /// to yet, and retires the one before, in whatever order they came.
    fn rotate(c: *Connection) void {
        const r = &c.remote_ids;
        const before = r.slots[r.current].seq;
        const next = r.spare() orelse return;
        if (!r.use(next) or !r.giveUp(before)) unreachable;
    }
};

pub const Host = struct {
    address: Address,
    /// What others see of `address`.
    outside: Address,
    workers: []Worker,
    /// Of the last connection, for the next one.
    token: [connection.max_token]u8 = undefined,
    token_len: usize = 0,
};

const Flight = struct {
    at: u64,
    seq: u64,
    from: Address,
    to: Address,
    ecn: quic.Ecn,
    /// From a client that had heard the server at this address.
    proves: bool = false,
    /// The host it is of, wherever it seems to come from. With a book only.
    by: ?u8 = null,
    bytes: []u8,

    fn order(_: void, a: Flight, b: Flight) std.math.Order {
        return if (a.at != b.at) std.math.order(a.at, b.at) else std.math.order(a.seq, b.seq);
    }
};

/// What the owner of the server does with a client, null: `accept`.
pub const Policy = *const fn (ctx: ?*anyopaque, w: *Worker, id: endpoint.WaitingId) anyerror!void;

pub const Town = struct {
    gpa: std.mem.Allocator,
    o: Options,
    world: *real.World,
    prng: std.Random.DefaultPrng,
    random: std.Random,
    now: u64 = 1000 * ms,
    /// The server first.
    hosts: []Host,
    workers: []Worker,
    air: std.PriorityQueue(Flight, void, Flight.order) = .empty,
    seq: u64 = 0,
    ends: std.ArrayList(End) = .empty,
    /// Of the same clients.
    stories: std.ArrayList(Story) = .empty,
    /// Prints the long headers of this one.
    follow: ?u32 = null,
    shift: u8 = 0,
    policy: ?Policy = null,
    policy_ctx: ?*anyopaque = null,
    reply: [endpoint.max_reply]u8 = undefined,
    /// An allocator gives out now and then: INTERNAL_ERROR is nobody's fault.
    starving: bool = false,

    quic_cfg: tlsserver.server.Quic = undefined,
    tls: tlsserver.Config = undefined,

    /// What a client found wrong.
    fault: ?u62 = null,

    /// For the tests to see that something happened.
    mixed_batches: usize = 0,
    batches: usize = 0,
    hops: usize = 0,
    sockets_full: usize = 0,
    rebinds: usize = 0,
    rebind_at: ?u64 = null,
    batches_kept: usize = 0,
    /// Clients with a post-quantum key share.
    wide: usize = 0,
    lost: usize = 0,
    /// Octets that went to an address nobody has.
    into_nothing: usize = 0,
    /// With `Options.book`.
    book: ?Book = null,
    /// Some client is `Story.deaf`.
    some_deaf: bool = false,
    /// Called for each datagram that leaves.
    tap: ?*const fn (t: *Town, from: Address, to: Address, bytes: []const u8) void = null,

    /// In place: endpoints and configurations are pointed at.
    pub fn init(t: *Town, gpa: std.mem.Allocator, world: *real.World, o: Options) !void {
        const hosts = try gpa.alloc(Host, 1 + @as(usize, o.clients));
        errdefer gpa.free(hosts);
        const workers = try gpa.alloc(Worker, @as(usize, o.workers) + o.clients);
        errdefer gpa.free(workers);
        t.* = .{ .gpa = gpa, .o = o, .world = world, .prng = .init(o.seed *% 0x9e3779b97f4a7c15), .random = undefined, .hosts = hosts, .workers = workers };
        t.random = t.prng.random();
        if (o.book) t.book = .{ .gpa = gpa, .factor = if (o.server.address_check) |x| x.load(.monotonic).unproved_factor else o.server.unproved_factor };
        errdefer if (t.book) |*b| b.deinit();
        if (o.rebind != 0) t.rebind_at = t.now + t.random.uintLessThan(u64, 2 * o.rebind);
        hosts[0] = .{ .address = api.address(1, 443), .outside = api.address(1, 443), .workers = workers[0..o.workers] };
        for (hosts[1..], 0..) |*h, i| {
            const a = api.address(@intCast(100 + i), 50_000);
            h.* = .{ .address = a, .outside = a, .workers = workers[o.workers + i ..][0..1] };
        }
        var made: usize = 0;
        errdefer for (workers[0..made]) |*w| w.close();
        const mask = t.random.int(u8);
        for (hosts, 0..) |*h, k| for (h.workers, 0..) |*w, i| {
            var cfg = if (k == 0) o.server else o.client;
            cfg.connection = if (k == 0) &t.o.server_connection else &t.o.client_connection;
            cfg.server = k == 0;
            cfg.worker = @intCast(i);
            cfg.workers = @intCast(h.workers.len);
            cfg.cid_mask = mask;
            if (cfg.keys.token == null) cfg.keys.token = &token_key;
            try w.open(t, h, cfg);
            made += 1;
        };
        world.csprng = .init(@splat(@truncate(o.seed)));
        t.quic_cfg = .{ .transport_parameters = "", .accept_early = t.o.server_connection.acceptEarly() };
        t.tls = .{
            .certificate = .{ .fixed = &world.ck },
            .alpn_protocols = &.{"sim"},
            .random = world.csprng.random(),
            .quic = &t.quic_cfg,
            .tickets = if (o.early) &world.tickets else null,
            .early_data = if (o.early) &world.early else null,
        };
        world.since = &t.now;
    }

    pub fn deinit(t: *Town) void {
        t.world.now_ms = t.world.wallClock();
        t.world.since = null;
        for (t.workers) |*w| w.close();
        while (t.air.pop()) |f| t.gpa.free(f.bytes);
        t.air.deinit(t.gpa);
        t.ends.deinit(t.gpa);
        t.stories.deinit(t.gpa);
        if (t.book) |*b| b.deinit();
        t.gpa.free(t.workers);
        t.gpa.free(t.hosts);
    }

    fn excused(t: *const Town, code: u62) bool {
        return t.starving and code == @backingInt(quic.TransportError.internal_error);
    }

    pub fn chance(t: *Town, pm: u16) bool {
        return pm != 0 and t.random.uintLessThan(u16, 1000) < pm;
    }

    pub fn server(t: *Town) *Worker {
        return &t.hosts[0].workers[0];
    }

    // ── the air ─────────────────────────────────────────────────────────

    pub fn send(t: *Town, x: *const connection.Transmit, bytes: []const u8) !void {
        const from = for (t.hosts) |*h| {
            if (h.address.eql(&x.local)) break h.outside;
        } else x.local;
        var at: usize = 0;
        while (at < bytes.len) : (at += x.segment_size) {
            const part = bytes[at..@min(bytes.len, at + x.segment_size)];
            if (t.tap) |f| f(t, from, x.remote, part);
            if (t.book) |*b| if (from.eql(&t.hosts[0].address)) b.sent(&x.remote, part.len) catch |e| {
                if (!t.o.unlimited) (try b.page(&x.remote)).print();
                return e;
            };
            if (part.len > t.o.mtu) continue;
            if (t.some_deaf and from.eql(&t.hosts[0].address)) if (t.whoseShort(x.remote, part)) |k| if (t.stories.items[k].deaf) continue;
            const lost = t.chance(t.o.loss);
            if (t.o.loss != 0 or t.o.rebind != 0 or t.follow != null) if (t.clientOf(from, x.remote, part)) |k| {
                const back = from.eql(&t.hosts[0].address);
                if (lost) t.stories.items[k].lost[@intFromBool(back)] += 1;
                if (t.follow == k) t.tell(if (back) "server" else "client", if (lost) "lost" else "sent", part);
            };
            if (lost) {
                t.lost += 1;
                continue;
            }
            try t.put(from, x.remote, x.ecn, part);
            if (t.chance(t.o.dup)) try t.put(from, x.remote, x.ecn, part);
        }
    }

    /// The client one of whose long headers this is.
    fn clientOf(t: *Town, from: Address, to: Address, bytes: []const u8) ?u32 {
        const p = quic.packet.parse(@constCast(bytes), .{ .short_dcid_len = 0, .grease_bit = true }) catch return null;
        const long = switch (p) {
            inline .initial, .zero_rtt, .handshake, .retry => |x| [2][]const u8{ x.dcid, x.scid },
            else => return null,
        };
        const back = from.eql(&t.hosts[0].address);
        const w = &(t.hostOnce(if (back) to else from) orelse return null).workers[0];
        const a = &w.apps[w.e.findCid(long[@intFromBool(!back)]) orelse return null];
        return if (a.used and !a.server) a.number else null;
    }

    fn tell(t: *const Town, who: []const u8, what: []const u8, bytes: []const u8) void {
        std.debug.print("{d:>7} us {s} {s} {d}:", .{ t.now / 1000 - 1_000_000, who, what, bytes.len });
        var w: quic.packet.Walker = .init(@constCast(bytes), .{ .short_dcid_len = 0, .grease_bit = true });
        while (w.next()) |p| std.debug.print(" {t} {d}", .{ p, p.bytes().len });
        std.debug.print("\n", .{});
    }

    /// Which client a packet with a short header was for, by the connection ID in it.
    fn whoseShort(t: *Town, to: Address, bytes: []const u8) ?u32 {
        const w = &(t.hostOnce(to) orelse return null).workers[0];
        const n = w.cfg.cid_len;
        if (w.cfg.server or bytes.len <= n or bytes[0] & 0x80 != 0) return null;
        const a = &w.apps[w.e.findCid(bytes[1..][0..n]) orelse return null];
        return if (a.used and !a.server) a.number else null;
    }

    fn silent(w: *const Worker) u64 {
        const s = &w.e.counters;
        return s.dropped_full + s.dropped_waiting + s.unsaid;
    }

    fn put(t: *Town, from: Address, to: Address, ecn: quic.Ecn, bytes: []const u8) !void {
        var at = t.now + t.o.delay;
        if (t.o.jitter != 0) at += t.random.uintLessThan(u64, t.o.jitter);
        if (t.chance(t.o.late)) at += t.random.uintLessThan(u64, 60 * ms);
        // What comes within 0.2 ms comes at once, or nothing would ever be a batch.
        try t.throw(at - at % (ms / 5), from, to, ecn, bytes);
    }

    /// Any octets from any address, at `at`.
    pub fn throw(t: *Town, at: u64, from: Address, to: Address, ecn: quic.Ecn, bytes: []const u8) !void {
        const own = try t.gpa.dupe(u8, bytes);
        errdefer t.gpa.free(own);
        t.seq += 1;
        const h = if (t.book != null) t.hostAt(from) else null;
        const proves = if (h != null) (try t.book.?.page(&from)).heard else false;
        try t.air.push(t.gpa, .{ .at = at, .seq = t.seq, .from = from, .to = to, .ecn = ecn, .proves = proves, .by = if (h) |x| @intCast(x - t.hosts.ptr) else null, .bytes = own });
    }

    fn hostAt(t: *Town, a: Address) ?*Host {
        for (t.hosts) |*h| if (h.outside.eql(&a)) return h;
        return null;
    }

    /// Whose it is, or was before a NAT gave another one: `rebind` leaves the last octet.
    fn hostOnce(t: *Town, a: Address) ?*Host {
        if (a != .ip4) return null;
        for (t.hosts) |*h| if (h.outside.ip4.bytes[3] == a.ip4.bytes[3]) return h;
        return null;
    }

    /// The NAT of client `k` forgets it. What was on the way to the address before goes into nothing.
    pub fn rebind(t: *Town, k: usize, kind: enum { port, host }) void {
        const a = &t.hosts[1 + k].outside;
        switch (kind) {
            .port => a.ip4.port +%= 7,
            .host => a.ip4.bytes[2] +%= 1,
        }
        t.rebinds += 1;
        if (t.follow) |n| if (n < t.stories.items.len) std.debug.print("{d:>7} us the NAT of host {d}: port {d} of {d}\n", .{ t.now / 1000 - 1_000_000, k, a.getPort(), a.ip4.bytes[2] });
    }

    /// As the kernel chooses among sockets that share a port: by the first octet of the connection ID,
    /// or for a long header by the peer's address.
    /// `shift` is another hash, as when a socket joins or leaves the group.
    fn steer(t: *const Town, h: *Host, from: Address, bytes: []const u8) *Worker {
        const n = h.workers.len;
        if (t.o.steered and bytes.len > 1 and bytes[0] & 0x80 == 0) {
            const w = bytes[1] ^ h.workers[0].cfg.cid_mask;
            if (w < n) return &h.workers[w];
        }
        const last = switch (from) {
            .ip4 => |x| x.bytes[3],
            .ip6 => |x| x.bytes[15],
        };
        return &h.workers[(last +% from.getPort() +% t.shift) % n];
    }

    /// What has arrived by now, in batches, then every worker's turns.
    pub fn settle(t: *Town) !void {
        if (t.rebind_at) |at| if (at <= t.now) {
            t.rebind(t.random.uintLessThan(usize, t.hosts.len - 1), if (t.random.uintLessThan(u8, 3) == 0) .host else .port);
            t.rebind_at = t.now + 1 + t.random.uintLessThan(u64, 2 * t.o.rebind);
        };
        while (t.air.peek()) |f| {
            if (f.at > t.now) break;
            const first = t.air.pop().?;
            defer t.gpa.free(first.bytes);
            const h = t.hostAt(first.to) orelse {
                t.into_nothing += first.bytes.len;
                if (t.clientOf(first.from, first.to, first.bytes)) |k| {
                    t.stories.items[k].lost[1] += 1;
                    if (t.follow == k) t.tell("server", "sent to nobody", first.bytes);
                } else if (t.whoseShort(first.to, first.bytes)) |k| {
                    const s = &t.stories.items[k];
                    if (s.nowhere_at != t.now) s.nowhere +|= 1;
                    s.nowhere_at = t.now;
                }
                continue;
            };
            try t.arrived(&first);
            var buf: [16 * 1500]u8 = undefined;
            var len = first.bytes.len;
            @memcpy(buf[0..len], first.bytes);
            var n: usize = 1;
            while (n < 16) : (n += 1) {
                const g = t.air.peek() orelse break;
                if (g.at > t.now or !g.from.eql(&first.from) or !g.to.eql(&first.to) or g.bytes.len > first.bytes.len or g.ecn != first.ecn or g.bytes.len == 0) break;
                const x = t.air.pop().?;
                defer t.gpa.free(x.bytes);
                try t.arrived(&x);
                if (!std.mem.eql(u8, x.bytes[0..@min(9, x.bytes.len)], first.bytes[0..@min(9, x.bytes.len)])) t.mixed_batches += 1;
                @memcpy(buf[len..][0..x.bytes.len], x.bytes);
                len += x.bytes.len;
                if (x.bytes.len < first.bytes.len) {
                    n += 1;
                    break;
                }
            }
            t.batches += @intFromBool(n > 1);
            var batch: endpoint.Batch = .{ .local = h.address, .remote = first.from, .ecn = first.ecn, .bytes = buf[0..len], .segment_size = if (n == 1) 0 else first.bytes.len };
            try t.receive(t.steer(h, first.from, first.bytes), &batch, false);
        }
        for (t.workers) |*w| try w.turns();
    }

    /// For the book, who is known to be where by it.
    fn arrived(t: *Town, f: *const Flight) !void {
        const b = if (t.book) |*x| x else return;
        if (f.to.eql(&t.hosts[0].address)) {
            if (f.proves) (try b.page(&f.from)).proved = true;
            if (f.by) |k| t.answered(k, f.seq);
        } else if (f.from.eql(&t.hosts[0].address)) (try b.page(&f.to)).hears(t.seq);
    }

    /// Number `seq`, which host `k` sent, is there: it may answer whatever came to it before, at any address it had.
    pub fn answered(t: *Town, k: u8, seq: u64) void {
        if (k == 0) return;
        for (t.book.?.pages.items) |*p| if (p.heard and p.heard_at < seq and t.hostOnce(p.addr) == &t.hosts[k]) {
            p.proved = true;
        };
    }

    pub fn receive(t: *Town, w: *Worker, batch: *endpoint.Batch, handed: bool) anyerror!void {
        const whole = batch.*;
        if (t.book) |*b| if (!handed and w.host == &t.hosts[0]) {
            const p = try b.page(&whole.remote);
            var at: usize = 0;
            const each = if (whole.segment_size == 0) whole.bytes.len else whole.segment_size;
            while (at < whole.bytes.len) : (at += each) p.received(@min(each, whole.bytes.len - at));
        };
        const before = silent(w);
        defer w.measure();
        defer if (silent(w) != before) {
            var at: usize = 0;
            const each = if (whole.segment_size == 0) whole.bytes.len else whole.segment_size;
            while (at < whole.bytes.len) : (at += each) {
                const part = whole.bytes[at..@min(at + each, whole.bytes.len)];
                const k = t.clientOf(whole.remote, whole.local, part) orelse continue;
                const s = &t.stories.items[k];
                if (t.follow == k) t.tell("server", "ignored", part);
                if (s.accepted) |*a| if (a.eql(&whole.remote)) continue;
                s.limited += 1;
            }
        };
        while (w.e.receive(t.now, batch, &t.reply)) |o| switch (o) {
            .reply => |x| try t.send(&x, t.reply[0..x.len]),
            .other_worker => |x| {
                if (handed) return error.HandedOverTwice;
                t.hops += 1;
                var one = x.batch;
                try t.receive(&w.host.workers[x.worker], &one, true);
            },
            .incoming => |id| if (t.policy) |f| try f(t.policy_ctx, w, id) else try w.admit(id),
        };
    }

    // ── time ────────────────────────────────────────────────────────────

    fn nextTime(t: *Town) ?u64 {
        var at: ?u64 = if (t.air.peek()) |f| f.at else null;
        for (t.workers) |*w| {
            const due = w.e.nextTimeout();
            const x = if (!w.e.blocked) due orelse continue else if (t.o.minds_timers) @min(w.full_until, due orelse w.full_until) else w.full_until;
            at = @min(x, at orelse x);
        }
        if (t.rebind_at) |x| at = @min(x, at orelse return null);
        return at;
    }

    pub fn run(t: *Town, ns: u64) !void {
        const end = t.now + ns;
        while (true) {
            try t.settle();
            const at = @min(end, t.nextTime() orelse end);
            if (t.now >= end) return;
            t.now = @max(t.now + 1, at);
        }
    }

    /// Until every client has come to an end, and every connection is released.
    pub fn finish(t: *Town, most: u64) !void {
        const end = t.now + most;
        while (t.now < end) {
            try t.settle();
            const alive = for (t.workers) |*w| {
                if (w.e.used != 0) break true;
            } else false;
            if (!alive) return;
            t.now = @max(t.now + 1, @min(end, t.nextTime() orelse return error.NothingWaitedFor));
        }
        return error.NeverOver;
    }

    // ── clients ─────────────────────────────────────────────────────────

    /// A connection of client host `k` (from 0). Its number, for `ends`.
    pub fn connect(t: *Town, k: usize, job: Job) !u32 {
        const h = &t.hosts[1 + k];
        const w = &h.workers[0];
        const held = try t.gpa.create(Held);
        errdefer t.gpa.destroy(held);
        t.random.bytes(&held.entropy);
        const wide = t.chance(t.o.wide) or job.wide;
        t.wide += @intFromBool(wide);
        held.options = .{
            .host = .{ .explicit = "localhost" },
            .ca = .self_signed,
            .alpn_protocols = &.{"sim"},
            .transport_parameters = "",
            .realtime_now = .{ .nanoseconds = @as(i96, t.world.wallClock()) * std.time.ns_per_ms },
            .entropy = &held.entropy,
            .session_cache = if (t.o.early) &t.world.cache else null,
            .early_data = t.o.early,
            .key_share_groups = if (wide) &.{.x25519_ml_kem768} else &.{.x25519},
            .groups = if (wide) &.{ .x25519_ml_kem768, .x25519 } else &.{ .x25519, .secp256r1 },
        };
        const number: u32 = @intCast(t.ends.items.len);
        try t.ends.append(t.gpa, .running);
        errdefer _ = t.ends.pop();
        try t.stories.append(t.gpa, undefined);
        errdefer _ = t.stories.pop();
        const handle = try w.e.connect(t.now, .{
            .local = h.address,
            .remote = t.hosts[0].address,
            .tls = &held.options,
            .config = job.config,
            .version = job.version,
            .given_up = job.given_up,
            .token = if (job.token) h.token[0..h.token_len] else "",
        });
        w.apps[handle.index] = .{ .used = true, .server = false, .handle = handle, .job = job, .number = number, .held = held };
        t.stories.items[number] = .{ .original = w.e.slots[handle.index].c.?.original_dcid, .wide = wide };
        return number;
    }

    pub fn print(t: *const Town, what: []const u8) void {
        std.debug.print("{s}: {d} batches, {d} mixed, {d} hops, {d} times full, {d} lost\n", .{ what, t.batches, t.mixed_batches, t.hops, t.sockets_full, t.lost });
    }

    pub fn count(t: *const Town, end: End) usize {
        var n: usize = 0;
        for (t.ends.items) |x| n += @intFromBool(x == end);
        return n;
    }
};

/// Every table of an endpoint against every other. For tests: it looks at all there is.
pub fn audit(e: *Endpoint) !void {
    const s = e.stats();
    var rows: usize = 0;
    var used: u32 = 0;
    var listed = [2]usize{ 0, 0 };
    var load: endpoint.Load = .{ .handshakes = 0, .octets = 0 };
    for (e.slots, 0..) |*x, i| {
        const c = x.c orelse {
            if (x.rows != 0 or x.half_open or x.list != .none) return error.FreeSlotHasSomething;
            continue;
        };
        used += 1;
        rows += @popCount(x.rows);
        switch (x.list) {
            .none => {},
            .ready => listed[0] += 1,
            .held => listed[1] += 1,
        }
        if (x.half_open) {
            if (c.side != .server) return error.ClientIsHalfOpen;
            load.handshakes += 1;
            load.octets += @intCast(@max(0, x.octets));
        } else if (c.side == .server and c.state == .handshaking) return error.NotCounted;
        // What the peer may address it with, and nothing else.
        if (e.cfg.cid_len != 0) {
            var own: usize = 0;
            for (&c.local_ids.slots) |*l| if (l.state == .active) {
                own += 1;
                if (e.findCid(l.cid.slice()) != @as(u32, @intCast(i))) return error.LostConnectionId;
            };
            // One that was retired in the packet that ended the connection stays until `release`.
            const rows_own = @popCount(x.rows & 0xf);
            if (rows_own < own or (rows_own != own and !c.isOver())) return error.ConnectionIdTooMany;
        }
        // A reset of the peer finds this connection, or one that has the same token and address.
        for ([_]bool{ false, true }) |before| {
            const has = x.rows >> @as(u3, if (before) @backingInt(Row.reset_before) else @backingInt(Row.reset)) & 1 != 0;
            const from = paths.resetSource(c, before) orelse {
                if (has) return error.ResetOfNobody;
                continue;
            };
            if (e.findReset(e.routes.ofReset(from.token, from.remote), from.token, from.remote) == null) return error.LostReset;
        }
    }
    // What single hosts have of the handshakes: the counted ones, each in its two places, and nothing else.
    var hosts: [2][Endpoint.host_loads_len]endpoint.Load = @splat(@splat(.{ .handshakes = 0, .octets = 0 }));
    for (e.slots) |*x| {
        if (!x.counted) continue;
        if (!x.half_open) return error.CountedAndNoHandshake;
        for (&hosts, x.places) |*row, k| {
            row[k].handshakes += 1;
            row[k].octets += @intCast(@max(0, x.octets));
        }
    }
    for (e.waiting) |*w| {
        if (!w.counted) continue;
        if (!w.used) return error.CountedAndNobodyWaits;
        for (&hosts, w.places) |*row, k| row[k].handshakes += 1;
    }
    for (&hosts, &e.host_loads) |*want, *has| for (want, has) |x, y| {
        if (x.handshakes != y.handshakes or x.octets != y.octets) return error.WrongHostLoad;
    };
    var going: u64 = 0;
    for (e.slots) |*x| {
        going += x.going;
        if (x.going != 0 and (x.c == null or !x.c.?.isOver())) return error.GoingAndNotClosed;
    }
    if (going != e.going) return error.WrongGoing;
    var aside: u64 = 0;
    for (e.slots) |*x| {
        aside += x.aside;
        if (x.aside > endpoint.Ceiling.aside or (x.c == null and x.aside != 0)) return error.WrongAside;
        var past: usize = 0;
        var unsent: u64 = 0;
        var beyond: u64 = 0;
        var out: u64 = 0;
        if (x.c) |c| for (c.streams.kinds) |k| for (k.list.items) |st| {
            past += @intFromBool(st.flags.past);
            unsent += st.send.end - st.send.sent;
            out += st.send.sent - st.send.base;
            beyond += st.send.end -| @max(st.send_max, st.send.sent);
        };
        if (x.c) |c| if (unsent != c.streams.unsent or beyond != c.streams.beyond or out != c.streams.out) return error.WrongUnsent;
        if (x.c) |c| if (past != c.streams.past or past > quic.connection.Streams.past_most) return error.WrongPast;
    }
    if (aside != e.aside) return error.WrongAside;
    if (e.cfg.ceiling == null and (e.crowded or aside != 0 or e.pool.pressed or e.pool.allowance != std.math.maxInt(u64))) return error.CeilingOfNobody;
    if (used != e.used or used != s.connections) return error.WrongUsed;
    var waiting: u32 = 0;
    for (e.waiting) |*w| waiting += @intFromBool(w.used);
    if (waiting != s.waiting or rows + waiting != e.routes.len) return error.WrongRows;
    if (load.handshakes != s.half_open.handshakes or load.octets != s.half_open.octets) return error.WrongLoad;
    inline for (.{ "ready", "held" }, listed) |name, n| {
        var k: usize = 0;
        var before: u32 = std.math.maxInt(u32);
        var at = @field(e, name).first;
        while (at != std.math.maxInt(u32)) : (at = e.slots[at].next) {
            if (e.slots[at].prev != before or k > n) return error.BrokenList;
            before = at;
            k += 1;
        }
        if (k != n or @field(e, name).last != before) return error.BrokenList;
    }
    // Everybody that could be forgotten has a turn, a place in the timers, or is held.
    for (e.slots, 0..) |*x, i| if (x.c) |c| {
        const timed = e.timers.places[i] != std.math.maxInt(u32);
        if (x.list == .none and !timed and c.nextTimeout() != null) return error.Forgotten;
    };
    if (used == 0 and waiting == 0 and e.inUse() != 0) return error.MemoryOfNobody;
}
