// SPDX-License-Identifier: MIT

//! HTTP/0.9 over QUIC ("hq-interop"), what the QUIC interop runner speaks: a stream for each file,
//! `GET /name` and FIN one way, the octets and FIN the other. Both sides as Apps of `quicio.Group`.
//! Files are read before the group starts and written after it: an App never blocks.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const tlsresume = @import("tlsresume");
const Connection = quic.Connection;

pub const alpn = "hq-interop";
pub const File = struct { name: []const u8, bytes: []const u8 };

/// The octets of a file, from its name: `size` or `size-k`, where k tells files of the same size apart.
pub fn content(arena: Allocator, name: []const u8) ![]u8 {
    const cut = std.mem.findScalar(u8, name, '-') orelse name.len;
    const size = try std.fmt.parseInt(usize, name[0..cut], 10);
    const k: usize = if (cut == name.len) 0 else try std.fmt.parseInt(usize, name[cut + 1 ..], 10);
    const b = try arena.alloc(u8, size);
    for (b, 0..) |*x, i| x.* = @truncate((i +% k) *% 31 +% (i >> 8) *% 7);
    return b;
}

/// Whether a key update has happened that can only be ours: quic-go begins one by itself, but after 100
/// packets, ngtcp2 none unless it is asked. So who is to show an update sends little until it is there.
fn ownUpdate(c: *const Connection) bool {
    return c.stats.key_updates != 0 and c.stats.packets_sent < 100 and c.stats.packets_received < 100;
}

/// What the connections of a server were like, all workers together.
pub const Tally = struct {
    connections: Count = .init(0),
    requests: Count = .init(0),
    resumed: Count = .init(0),
    early: Count = .init(0),
    retried: Count = .init(0),
    second_version: Count = .init(0),
    /// Key updates, whoever began them.
    updates: Count = .init(0),
    /// Connections whose first one was ours.
    own_updates: Count = .init(0),

    const Count = std.atomic.Value(u64);
};

/// What all workers of a server share: the keys of tickets, or a client that comes back to another
/// worker could not resume, and the register that takes each 0-RTT once.
pub const Shared = struct {
    io: Io,
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    strikes: tlsresume.replay.StrikeRegister,
    lock: Io.Mutex = .init,

    pub fn init(s: *Shared, gpa: Allocator, io: Io) !void {
        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        try io.randomSecure(&secret);
        s.* = .{ .io = io, .ring = .init(), .stek = undefined, .strikes = .init(gpa, 4096, 3600 * 1000) };
        s.ring.rotate(1, &secret, Io.Clock.real.now(io).toSeconds());
    }

    pub fn deinit(s: *Shared) void {
        s.strikes.deinit();
    }

    fn milliseconds(ctx: ?*anyopaque) i64 {
        const s: *Shared = @ptrCast(@alignCast(ctx.?));
        return Io.Clock.real.now(s.io).toMilliseconds();
    }

    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const s: *Shared = @ptrCast(@alignCast(ctx.?));
        // Held for a few hundred nanoseconds.
        s.lock.lockUncancelable(s.io);
        defer s.lock.unlock(s.io);
        return s.strikes.checkAndMark(ticket, now_ms) catch false;
    }
};

pub const Server = struct {
    gpa: Allocator,
    files: []const File,
    tally: *Tally,
    /// Change our key once in every connection, before much is sent.
    update: bool,
    retry: bool,
    closed: ?*const fn (c: *const Connection) void,
    csprng: std.Random.DefaultCsprng,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: tlsserver.Tickets,
    early: tlsserver.server.EarlyData,
    mode: tlsserver.server.Quic,
    tls: tlsserver.Config,

    pub const Setup = struct {
        files: []const File,
        tally: *Tally,
        shared: *Shared,
        certificate: *const tlsserver.CertifiedKey,
        config: *const quic.connection.Config,
        early: bool = true,
        update: bool = false,
        retry: bool = false,
        chacha20: bool = false,
        /// Called on the worker's thread with each connection that has ended.
        closed: ?*const fn (c: *const Connection) void = null,
    };

    /// In place.
    pub fn init(a: *Server, gpa: Allocator, io: Io, s: Setup) !void {
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        try io.randomSecure(&seed);
        a.* = .{
            .gpa = gpa,
            .files = s.files,
            .tally = s.tally,
            .update = s.update,
            .retry = s.retry,
            .closed = s.closed,
            .csprng = .init(seed),
            .stek = .{ .ring = &s.shared.ring },
            .tickets = undefined,
            .early = .{ .max_size = 0xffffffff, .replay = .{ .ctx = s.shared, .admit = Shared.admit } },
            .mode = .{ .transport_parameters = "", .accept_early = s.config.acceptEarly() },
            .tls = undefined,
        };
        a.tickets = .{ .ticketer = a.stek.ticketer(), .clock = .{ .ctx = s.shared, .now_ms = Shared.milliseconds } };
        a.tls = .{
            .certificate = .{ .fixed = s.certificate },
            .alpn_protocols = &.{alpn},
            .random = a.csprng.random(),
            .quic = &a.mode,
            .tickets = &a.tickets,
            .early_data = if (s.early) &a.early else null,
        };
        if (s.chacha20) a.tls.cipher_suites = &.{.chacha20_poly1305_sha256};
    }

    const Exchange = struct {
        line: [1024]u8 = undefined,
        len: usize = 0,
        body: ?[]const u8 = null,
        at: usize = 0,
        finished: bool = false,
    };

    pub const Conn = struct {
        exchanges: std.AutoHashMapUnmanaged(quic.StreamId, *Exchange) = .empty,
        /// The stream that waits for our key update, and how often a little of it was sent meanwhile.
        held: ?quic.StreamId = null,
        slices: usize = 0,
    };

    pub fn incoming(a: *Server, in: *const quic.endpoint.Incoming) quicio.Decision {
        if (a.retry and in.validated == .no) return .retry;
        return .{ .accept = .{ .tls = &a.tls } };
    }

    pub fn open(_: *Server, s: *Conn, _: *Connection, _: *quicio.Link, _: ?*anyopaque) void {
        s.* = .{};
    }

    pub fn notice(a: *Server, _: *Conn, c: *Connection, n: quic.connection.Notice) void {
        const x = switch (n) {
            .connected => |x| x,
            else => return,
        };
        const t = a.tally;
        _ = t.connections.fetchAdd(1, .monotonic);
        if (x.resumed) _ = t.resumed.fetchAdd(1, .monotonic);
        if (x.early) _ = t.early.fetchAdd(1, .monotonic);
        if (c.retry_scid != null) _ = t.retried.fetchAdd(1, .monotonic);
        if (c.version == .v2) _ = t.second_version.fetchAdd(1, .monotonic);
    }

    pub fn drive(a: *Server, s: *Conn, c: *Connection, _: quic.Instant) quicio.Turn {
        while (c.event()) |e| switch (e) {
            .stream_opened => |dir| while (c.acceptStream(dir) catch return a.broken(c)) |id| {
                if (dir == .uni) continue;
                const x = a.gpa.create(Exchange) catch return a.broken(c);
                x.* = .{};
                s.exchanges.put(a.gpa, id, x) catch {
                    a.gpa.destroy(x);
                    return a.broken(c);
                };
            },
            .readable, .writable => |id| if (s.exchanges.get(id)) |x| a.serve(s, c, id, x),
            .stream_done => |id| a.forget(s, id),
            .stream_reset => |x| {
                c.reset(x.id, 0);
                a.forget(s, x.id);
            },
            .stop_sending => |x| a.forget(s, x.id),
            .closed => {
                _ = a.tally.updates.fetchAdd(c.stats.key_updates, .monotonic);
                if (a.closed) |f| f(c);
                return .done;
            },
            else => {},
        };
        if (s.held) |id| if (s.exchanges.get(id)) |x| a.serve(s, c, id, x);
        return .{ .wait = null };
    }

    pub fn gone(a: *Server, s: *Conn) void {
        var it = s.exchanges.valueIterator();
        while (it.next()) |x| a.gpa.destroy(x.*);
        s.exchanges.deinit(a.gpa);
    }

    fn broken(_: *Server, c: *Connection) quicio.Turn {
        c.close(1, "no memory");
        return .again;
    }

    fn forget(a: *Server, s: *Conn, id: quic.StreamId) void {
        if (s.exchanges.fetchRemove(id)) |x| a.gpa.destroy(x.value);
    }

    fn serve(a: *Server, s: *Conn, c: *Connection, id: quic.StreamId, x: *Exchange) void {
        while (x.body == null) {
            const r = c.peek(id) catch return;
            const n = @min(r.bytes.len, x.line.len - x.len);
            @memcpy(x.line[x.len..][0..n], r.bytes[0..n]);
            x.len += n;
            c.consume(id, r.bytes.len);
            const line = x.line[0..x.len];
            if (r.fin or std.mem.findScalar(u8, line, '\n') != null) {
                _ = a.tally.requests.fetchAdd(1, .monotonic);
                // A name nobody has: nothing but the end.
                x.body = a.find(std.mem.trimEnd(u8, line, "\r\n"));
            } else if (r.bytes.len == 0) return;
        }
        // What may follow the line.
        while (c.peek(id)) |r| {
            if (r.bytes.len == 0) break;
            c.consume(id, r.bytes.len);
        } else |_| {}
        const body = x.body.?;
        if (a.update and s.slices < 60) {
            if (c.stats.key_updates == 0) {
                // Each turn a packet: there has to be one that is acknowledged, and one that carries the new key.
                s.held = id;
                s.slices += 1;
                c.updateKeys();
                x.at += c.write(id, body[x.at..@min(body.len, x.at + 1000)]) catch return;
                return;
            }
            s.held = null;
            s.slices = 60;
            if (ownUpdate(c)) _ = a.tally.own_updates.fetchAdd(1, .monotonic);
        }
        while (x.at < body.len) {
            const n = c.write(id, body[x.at..]) catch return;
            if (n == 0) break;
            x.at += n;
        }
        if (x.at < body.len or x.finished) return;
        x.finished = true;
        c.finish(id) catch {};
    }

    fn find(a: *const Server, line: []const u8) []const u8 {
        const get = "GET /";
        if (!std.mem.startsWith(u8, line, get)) return "";
        for (a.files) |f| if (std.mem.eql(u8, f.name, line[get.len..])) return f.bytes;
        return "";
    }
};

/// One connection of a client: what it asks for, and what became of it.
pub const Fetch = struct {
    task: Client.Task = .{ .func = begin },
    remote: quic.Address,
    tls: *const tlsclient.quic.Options,
    config: *const quic.connection.Config,
    version: quic.Version = .v1,
    token: []const u8 = "",
    names: []const []const u8,
    /// As many as `names`.
    got: []std.ArrayList(u8),
    /// Change our key; until that has happened, one file after the other.
    update: bool = false,

    state: std.atomic.Value(enum(u8) { waiting, fetched, over, failed }) = .init(.waiting),
    /// From `.fetched` on: `leave` and `link.wake` end it.
    link: quicio.Link = undefined,
    leave: std.atomic.Value(bool) = .init(false),
    resumed: bool = false,
    early: bool = false,
    early_refused: bool = false,
    retried: bool = false,
    negotiated: quic.Version = .v1,
    updates: u64 = 0,
    own_update: bool = false,
    lost: u64 = 0,
    closed: ?quic.connection.Closed = null,
    /// From NEW_TOKEN.
    new_token: [quic.connection.max_token]u8 = undefined,
    new_token_len: usize = 0,

    fn begin(t: *Client.Task, w: *Client.Worker) void {
        const f: *Fetch = @fieldParentPtr("task", t);
        w.connect(.{ .remote = f.remote, .tls = f.tls, .config = f.config, .version = f.version, .token = f.token }, f) catch f.state.store(.failed, .release);
    }
};

pub const Client = quicio.Group(ClientApp);

pub const ClientApp = struct {
    gpa: Allocator,

    pub const Conn = struct {
        f: *Fetch,
        ids: []quic.StreamId,
        opened: usize = 0,
        ended: usize = 0,
        updated: bool = false,
    };

    pub fn incoming(_: *ClientApp, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .ignore;
    }

    pub fn open(a: *ClientApp, s: *Conn, _: *Connection, l: *quicio.Link, arg: ?*anyopaque) error{OutOfMemory}!void {
        const f: *Fetch = @ptrCast(@alignCast(arg.?));
        errdefer f.state.store(.failed, .release);
        s.* = .{ .f = f, .ids = try a.gpa.alloc(quic.StreamId, f.names.len) };
        f.link = l.*;
    }

    pub fn notice(_: *ClientApp, s: *Conn, c: *Connection, n: quic.connection.Notice) void {
        switch (n) {
            .connected => |x| {
                s.f.resumed = x.resumed;
                s.f.early = x.early;
                s.f.retried = c.retry_scid != null;
                s.f.negotiated = c.version;
            },
            .new_token => |t| {
                @memcpy(s.f.new_token[0..t.len], t);
                s.f.new_token_len = t.len;
            },
            else => {},
        }
    }

    pub fn drive(a: *ClientApp, s: *Conn, c: *Connection, _: quic.Instant) quicio.Turn {
        const f = s.f;
        while (c.event()) |e| switch (e) {
            .early_data_rejected => {
                f.early_refused = true;
                s.opened = 0;
                s.ended = 0;
                for (f.got) |*g| g.clearRetainingCapacity();
            },
            .readable => |id| a.take(s, c, id) catch c.close(1, "no memory"),
            .closed => |why| {
                f.closed = why;
                f.updates = c.stats.key_updates;
                f.lost = c.stats.packets_lost;
                return .done;
            },
            else => {},
        };
        if (c.isOver()) return .again;
        if (f.update and !s.updated) {
            s.updated = c.stats.key_updates != 0;
            f.own_update = ownUpdate(c);
            if (!s.updated) c.updateKeys();
        }
        if (c.state != .handshaking or c.earlyData()) while (s.opened < f.names.len and (!f.update or s.updated or s.opened == s.ended)) {
            const id = c.openStream(.bidi) catch break;
            s.ids[s.opened] = id;
            var line: [1024]u8 = undefined;
            const text = std.mem.print(&line, "GET /{s}\r\n", .{f.names[s.opened]}) catch unreachable;
            _ = c.write(id, text) catch break;
            c.finish(id) catch break;
            s.opened += 1;
        };
        // Confirmed: the server has what it needs, and tickets are on their way.
        if (s.ended == f.names.len and c.state == .confirmed) {
            if (f.state.load(.monotonic) == .waiting) f.state.store(.fetched, .release);
            if (f.leave.load(.acquire)) c.close(0, "");
        }
        return .{ .wait = null };
    }

    pub fn gone(a: *ClientApp, s: *Conn) void {
        a.gpa.free(s.ids);
        s.f.state.store(.over, .release);
    }

    fn take(a: *ClientApp, s: *Conn, c: *Connection, id: quic.StreamId) !void {
        const i = std.mem.findScalar(quic.StreamId, s.ids[0..s.opened], id) orelse return;
        while (true) {
            const r = c.peek(id) catch return;
            try s.f.got[i].appendSlice(a.gpa, r.bytes);
            c.consume(id, r.bytes.len);
            if (r.fin) {
                s.ended += 1;
                return;
            }
            if (r.bytes.len == 0) return;
        }
    }
};
