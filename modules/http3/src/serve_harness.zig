// SPDX-License-Identifier: MIT

//! Test only: a `Server` over loopback, and clients for it: `Session` over `quic`, on a worker of its own.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const quicio = @import("quicio");
const qpack = @import("qpack");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const tlsresume = @import("tlsresume");
const testkit = @import("testkit");
const serve = @import("serve.zig");
const server = @import("server.zig");
const session = @import("session.zig");
const transport = @import("transport.zig");
const code = @import("error_code.zig");
const Carrier = @import("carrier.zig").Carrier;

const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const io = testing.io;
pub const ms = std.time.ns_per_ms;
pub const StreamId = transport.StreamId;
pub const Field = qpack.Field;

const chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
const key: std.crypto.sign.Ed25519.SecretKey = std.crypto.sign.Ed25519.SecretKey.fromBytes(tlsserver.test_fixtures.ed25519_secret) catch unreachable;
const certificate: tlsserver.CertifiedKey = .{ .chain = &chain, .key = .{ .ed25519 = &key } };

/// Never asked: the server brings its own for each worker.
const no_random: std.Random = .{ .ptr = undefined, .fillFn = struct {
    fn fill(_: *anyopaque, _: []u8) void {
        unreachable;
    }
}.fill };

pub const server_tls: tlsserver.Config = .{ .certificate = .{ .fixed = &certificate }, .random = no_random };

pub const client_tls: tlsclient.quic.Options = .{
    .host = .{ .explicit = "localhost" },
    .ca = .self_signed,
    .alpn_protocols = &.{"h3"},
    .transport_parameters = "",
    // The driver fills them in.
    .realtime_now = undefined,
    .entropy = undefined,
};

/// The keys of tickets, as somebody who runs a server has them.
pub const Tickets = struct {
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: tlsserver.Tickets,
    tls: tlsserver.Config,

    pub fn init(t: *Tickets) !void {
        var secret: [32]u8 = undefined;
        try io.randomSecure(&secret);
        t.* = .{ .ring = .init(), .stek = .{ .ring = &t.ring }, .tickets = undefined, .tls = server_tls };
        t.ring.rotate(1, &secret, std.Io.Clock.real.now(io).toSeconds());
        t.tickets = .{ .ticketer = t.stek.ticketer(), .clock = .{ .now_ms = milliseconds } };
        t.tls.tickets = &t.tickets;
    }

    fn milliseconds(_: ?*anyopaque) i64 {
        return std.Io.Clock.real.now(io).toMilliseconds();
    }
};

/// `testing.allocator` for tests that measure what a server holds: as `std.heap.smp_allocator`, which servers run with, it makes no
/// small block a large one in place. `testing.allocator` does so when it is the last in its bucket, and its buckets are 64 KiB on
/// aarch64 and 8 KiB on x86: an arena that grew that way takes twice as much for its next block, now and then.
pub const steady: Allocator = .{ .ptr = undefined, .vtable = &.{
    .alloc = struct {
        fn f(_: *anyopaque, n: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
            return testing.allocator.rawAlloc(n, a, ra);
        }
    }.f,
    .resize = struct {
        fn f(_: *anyopaque, mem: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
            return !grows(mem.len, n) and testing.allocator.rawResize(mem, a, n, ra);
        }
    }.f,
    .remap = struct {
        fn f(_: *anyopaque, mem: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
            return if (grows(mem.len, n)) null else testing.allocator.rawRemap(mem, a, n, ra);
        }
    }.f,
    .free = struct {
        fn f(_: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
            testing.allocator.rawFree(mem, a, ra);
        }
    }.f,
} };

fn grows(from: usize, to: usize) bool {
    return from <= 4096 and to > 4096;
}

/// What a connection has more than with AES of the CPU: std's portable AES keeps some 3 KiB for each key. Ceilings in tests are for
/// so many connections of the small kind, and get this for each beside.
pub const extra = @max(@sizeOf(quic.Connection), 8 << 10) - (8 << 10);

/// `init`, `start` and the address; a skip where there is no loopback.
pub fn begin(s: *serve.Server, gpa: Allocator, options: serve.Options) !void {
    // A crash of a test with workers and handler threads names its place in every build mode.
    testkit.crashTraces();
    s.init(gpa, io, options) catch |err| return switch (err) {
        error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no such loopback here: {t}", .{err}),
        else => err,
    };
    errdefer s.deinit();
    try s.start();
}

/// The options most tests change something of. A drain does not take two seconds here. All clients of a test are one
/// host, the loopback address, so a host has no share here: `serve_hosts_test.zig` has the tests of that.
pub fn plain(handler: http.Server.Handler, context: ?*anyopaque) serve.Options {
    return .{
        .http = .{ .handler = handler, .context = context, .goaway_grace = 20 * ms },
        .tls = &server_tls,
        .address = .{ .ip4 = .loopback(0) },
        .handlers = .{ .threads = 8, .per_address = 0 },
        .connections = .{ .max = 256, .per_address = 0 },
    };
}

pub fn request(comptime method: []const u8, comptime path: []const u8) []const Field {
    const fields = [_]Field{
        .{ .name = ":method", .value = method },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = path },
    };
    return &fields;
}

/// Asks for a WebSocket (RFC 9220).
pub fn webSocket(comptime path: []const u8) []const Field {
    const fields = [_]Field{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = path },
    };
    return &fields;
}

/// The octet at `i` of a body: none looks like its neighbours or like one packet further.
pub fn octet(i: usize) u8 {
    const x = @as(u32, @truncate(i)) *% 2654435761;
    return @truncate(x >> 13);
}

/// One request. What a test reads or changes after the visit began it does under `Client.lock`.
pub const Call = struct {
    fields: []const Field,
    /// Octets of body, as `octet` has them.
    upload: usize = 0,
    trailers: []const Field = &.{},
    /// Not sent before this is true.
    go: bool = true,
    /// Not the request, but so many octets of a head of 15,800, and nothing more.
    half: usize = 0,
    /// Datagrams of 1000 octets, once the head of the answer is there.
    datagrams: usize = 0,
    /// The end of the request is held back.
    hold_end: bool = false,
    /// How many octets of the answer it takes; the rest stays where it is.
    appetite: usize = std.math.maxInt(usize),
    /// Gives the request up when so many have come.
    reset_at: usize = std.math.maxInt(usize),

    id: ?StreamId = null,
    sent: usize = 0,
    sent_end: bool = false,
    /// "name: value\n" of every head, "\n" behind each, and of the trailers.
    text: std.ArrayList(u8) = .empty,
    body: std.ArrayList(u8) = .empty,
    readable: bool = false,
    early: bool = false,
    end: End = .open,
    code: u62 = 0,

    pub const End = enum { open, whole, reset, failed, dropped };

    pub fn has(c: *const Call, text: []const u8) bool {
        return std.mem.find(u8, c.text.items, text) != null;
    }

    pub fn status(c: *const Call, comptime n: []const u8) !void {
        if (!c.has(":status: " ++ n ++ "\n")) {
            std.debug.print("not {s}: {t} {x}\n{s}\n", .{ n, c.end, c.code, c.text.items });
            return error.WrongStatus;
        }
    }
};

/// One connection of a client.
pub const Visit = struct {
    task: Group.Task = .{ .func = start },
    client: *Client,
    remote: quic.Address,
    calls: []Call,
    tls: *const tlsclient.quic.Options = &client_tls,
    config: ?*const quic.connection.Config = null,
    limits: session.Limits = .{},
    /// Of NEW_TOKEN from an earlier connection (`Client.token`).
    token: []const u8 = "",
    /// Stays when all calls are over, until `Client.leave`.
    stay: bool = false,
    /// Closes the connection now, whatever is open. Under the lock.
    quits: bool = false,
    /// Unidirectional streams of a reserved type to open once the first call is over, as many as the server
    /// gives credit for at a time.
    grease: u32 = 0,
    /// `.ends`: type, a few octets and the FIN. `.goes_on`: the same without the FIN. `.no_type`: the first octet
    /// of a type of eight, so that the server waits for the rest and can refuse nothing. `.second_control`: not of a reserved
    /// type, but another control stream, for which the server closes (RFC 9114 section 6.2.1).
    grease_kind: enum { ends, goes_on, no_type, second_control } = .ends,
    /// How many are open or were. Under the lock.
    greased: u32 = 0,
    /// Octets of all streams that are out, at its last turn. Under the lock.
    on_wire: u64 = 0,
    /// Stays until the ticket for the next visit has come.
    kept: ?*const tlsclient.Client.ClientSession = null,

    // Under the lock, too.
    link: ?quicio.Link = null,
    go_away: ?u62 = null,
    resumed: bool = false,
    early: bool = false,
    closed: ?transport.Closed = null,
    /// How its connection stood at its last turn: what `Client.stuck` says of a visit that does not come to
    /// where a test waits for it.
    seen: Seen = .{},

    state: std.atomic.Value(State) = .init(.waiting),

    pub const State = enum(u8) { waiting, open, over, refused };

    pub const Seen = struct {
        turns: u64 = 0,
        /// The clock of the last turn, and the time it asked to be woken at, if it asked for one.
        at: ?quic.Instant = null,
        wait: ?quic.Instant = null,
        stats: quic.connection.Stats = .{},
    };

    fn start(t: *Group.Task, w: *Group.Worker) void {
        const v: *Visit = @fieldParentPtr("task", t);
        w.connect(.{ .remote = v.remote, .tls = v.tls, .config = v.config, .token = v.token }, v) catch v.state.store(.refused, .release);
    }

    pub fn over(v: *const Visit) bool {
        return switch (v.state.load(.acquire)) {
            .over, .refused => true,
            else => false,
        };
    }

    pub fn deinit(v: *Visit) void {
        for (v.calls) |*c| {
            c.text.deinit(testing.allocator);
            c.body.deinit(testing.allocator);
        }
    }
};

pub const Group = quicio.Group(App);

const App = struct {
    client: *Client,

    pub const Conn = struct {
        v: *Visit,
        carrier: Carrier,
        h3: session.Session(Carrier),
    };

    pub fn incoming(_: *App, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .refuse;
    }

    pub fn notice(a: *App, s: *Conn, _: *quic.Connection, n: quic.connection.Notice) void {
        if (n == .new_token) {
            @memcpy(a.client.token[0..n.new_token.len], n.new_token);
            a.client.token_len.store(@intCast(n.new_token.len), .release);
        }
        if (n != .connected) return;
        a.client.lock.lockUncancelable(io);
        defer a.client.lock.unlock(io);
        s.v.resumed = n.connected.resumed;
        s.v.early = n.connected.early;
    }

    pub fn open(a: *App, s: *Conn, c: *quic.Connection, l: *quicio.Link, arg: ?*anyopaque) void {
        const v: *Visit = @ptrCast(@alignCast(arg.?));
        s.* = .{ .v = v, .carrier = .{ .c = c }, .h3 = .init(testing.allocator, .client, v.limits) };
        a.client.lock.lockUncancelable(io);
        v.link = l.*;
        a.client.lock.unlock(io);
        v.state.store(.open, .release);
    }

    pub fn drive(a: *App, s: *Conn, _: *quic.Connection, now: quic.Instant) quicio.Turn {
        if (a.client.frozen.load(.acquire)) _ = a.client.stood.fetchAdd(1, .release);
        while (a.client.frozen.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
        a.client.lock.lockUncancelable(io);
        defer a.client.lock.unlock(io);
        const v = s.v;
        v.seen.turns += 1;
        v.seen.at = now;
        v.seen.wait = null;
        defer v.seen.stats = s.carrier.c.stats;
        while (true) {
            var any = false;
            while (s.carrier.event()) |e| {
                any = true;
                s.h3.handle(&s.carrier, e, now);
            }
            while (s.h3.next(&s.carrier, now)) |e| {
                any = true;
                took(s, e, now);
            }
            if (v.closed != null) return .done;
            for (v.calls) |*c| any = step(s, c, now) catch |err| std.debug.panic("client: {t}", .{err}) or any;
            any = grease(s) or any;
            if (!any) break;
        }
        v.on_wire = s.carrier.c.streams.send_sent;
        const done = for (v.calls) |*c| {
            if (c.end == .open) break false;
        } else true;
        if (v.quits) {
            s.h3.close(&s.carrier, code.no_error);
            return .again;
        }
        if (done and !v.stay) if (v.kept == null or v.kept.?.ticket_len != 0) {
            s.h3.close(&s.carrier, code.no_error);
            return .again;
        };
        v.seen.wait = s.h3.nextDeadline(now);
        return .{ .wait = v.seen.wait };
    }

    pub fn gone(a: *App, s: *Conn) void {
        s.h3.deinit();
        a.client.lock.lockUncancelable(io);
        s.v.link = null;
        for (s.v.calls) |*c| if (c.end == .open) {
            c.end = .dropped;
        };
        a.client.lock.unlock(io);
        s.v.state.store(.over, .release);
    }

    fn find(v: *Visit, id: StreamId) ?*Call {
        for (v.calls) |*c| if (c.id == id) return c;
        return null;
    }

    fn took(s: *Conn, event: session.Session(Carrier).Event, now: u64) void {
        _ = now;
        const v = s.v;
        switch (event) {
            .head => |h| note(v, h.id, h.fields),
            .trailers => |t| note(v, t.id, t.fields),
            .body => |id| if (find(v, id)) |c| {
                c.readable = true;
            },
            .end => |id| finish(v, id, .whole, 0),
            .reset => |x| finish(v, x.id, .reset, x.code),
            .failed => |x| finish(v, x.id, .failed, x.code),
            .early_data_rejected => for (v.calls) |*c| {
                c.id = null;
                c.sent = 0;
                c.sent_end = false;
            },
            .goaway => |id| v.go_away = id,
            .closed => |x| v.closed = x.cause,
            else => {},
        }
    }

    fn note(v: *Visit, id: StreamId, fields: qpack.HeaderList) void {
        var list = fields;
        defer list.deinit(testing.allocator);
        const c = find(v, id) orelse return;
        for (list.fields) |f| {
            for ([_][]const u8{ f.name, ": ", f.value, "\n" }) |x| c.text.appendSlice(testing.allocator, x) catch @panic("OOM");
        }
        c.text.append(testing.allocator, '\n') catch @panic("OOM");
    }

    fn finish(v: *Visit, id: StreamId, end: Call.End, why: u62) void {
        const c = find(v, id) orelse return;
        if (c.end != .open) return;
        c.end = end;
        c.code = why;
    }

    fn grease(s: *Conn) bool {
        const v = s.v;
        // Our own come first: a request answered says they are open.
        if (v.greased == v.grease or v.calls[0].end == .open) return false;
        const id = s.carrier.openStream(.uni) catch return false;
        // 0x21 is the first reserved type (RFC 9114 section 6.2.3).
        const octets: []const u8 = switch (v.grease_kind) {
            .no_type => "\xc0",
            .second_control => "\x00",
            .ends, .goes_on => "\x21grease",
        };
        const n = s.carrier.write(id, octets) catch |err| std.debug.panic("client: {t}", .{err});
        std.debug.assert(n == octets.len);
        if (v.grease_kind == .ends) s.carrier.finish(id) catch |err| std.debug.panic("client: {t}", .{err});
        v.greased += 1;
        return true;
    }

    /// True: something moved.
    fn step(s: *Conn, c: *Call, now: u64) !bool {
        if (c.end != .open and c.sent_end) return false;
        const q = &s.carrier;
        const bare = c.upload == 0 and c.trailers.len == 0 and !c.hold_end;
        var any = false;
        const id = c.id orelse blk: {
            if (!c.go or c.end != .open) return false;
            // A tunnel is asked for when the server has said that it has them.
            if (std.mem.eql(u8, c.fields[1].name, ":protocol") and s.h3.offersConnect() == null) return false;
            if (c.half != 0) {
                const id = q.openStream(.bidi) catch return false;
                // HEADERS, and its length.
                const head = "\x01\x7d\xb8" ++ comptime &@as([15_800:0]u8, @splat(0));
                _ = q.write(id, head[0..c.half]) catch |err| std.debug.panic("client: {t}", .{err});
                c.id = id;
                c.sent_end = true;
                return true;
            }
            c.early = q.earlyData();
            c.id = s.h3.request(q, c.fields, bare, now) catch |err| switch (err) {
                error.StreamLimit => return false,
                error.GoingAway, error.Closed => {
                    c.end = .dropped;
                    return false;
                },
                else => return err,
            };
            c.sent_end = bare;
            any = true;
            break :blk c.id.?;
        };
        while (c.readable and c.body.items.len < c.appetite) {
            var buf: [8192]u8 = undefined;
            const n = s.h3.readBody(q, id, buf[0..@min(buf.len, c.appetite - c.body.items.len)], now) catch 0;
            any = true;
            if (n == 0) {
                c.readable = false;
                break;
            }
            try c.body.appendSlice(testing.allocator, buf[0..n]);
            if (c.body.items.len < c.reset_at) continue;
            s.h3.abort(q, id, code.request_cancelled);
            c.end = .reset;
            c.sent_end = true;
            return true;
        }
        while (c.datagrams != 0 and c.text.items.len != 0) {
            s.h3.sendDatagram(q, id, &@as([1000]u8, @splat('d'))) catch break;
            c.datagrams -= 1;
            any = true;
        }
        while (!c.sent_end) {
            var buf: [8192]u8 = undefined;
            const part = buf[0..@min(buf.len, c.upload - c.sent)];
            for (part, c.sent..) |*b, i| b.* = octet(i);
            const last = c.sent + part.len == c.upload and c.trailers.len == 0 and !c.hold_end;
            if (part.len == 0 and !last) {
                if (c.hold_end) break;
                s.h3.sendTrailers(q, id, c.trailers, now) catch |err| if (err == error.OutOfMemory) return err;
                c.sent_end = true;
                return true;
            }
            const n = s.h3.sendData(q, id, part, last, now) catch |err| switch (err) {
                error.OutOfMemory => return err,
                // The server has heard enough.
                else => {
                    c.sent_end = true;
                    return true;
                },
            };
            c.sent += n;
            any = any or n != 0;
            if (n < part.len) break;
            c.sent_end = last;
            if (last) any = true;
        }
        return any;
    }
};

pub const Client = struct {
    lock: Io.Mutex = .init,
    /// Its worker stands still: nothing is sent and nothing read.
    frozen: std.atomic.Value(bool) = .init(false),
    /// How often it has come to a stand.
    stood: std.atomic.Value(u32) = .init(0),
    /// The last one a server gave for the next visit. Once: nobody reads it while another comes.
    token: [128]u8 = undefined,
    token_len: std.atomic.Value(u32) = .init(0),
    /// See `watch`.
    server: ?*const serve.Server = null,
    apps: [1]App = undefined,
    group: Group = undefined,

    const config: quic.connection.Config = .{};

    /// In place.
    pub fn init(c: *Client, address: quic.Address) !void {
        c.* = .{};
        c.apps[0] = .{ .client = c };
        var local = address;
        local.setPort(0);
        try c.group.init(testing.allocator, io, &c.apps, .{
            .address = local,
            .endpoint = .{ .connection = &config, .server = false, .max_connections = 256, .unix_at_zero = 0 },
            .close_code = code.no_error,
        });
        errdefer c.group.deinit();
        try c.group.start();
    }

    pub fn deinit(c: *Client) void {
        c.frozen.store(false, .release);
        c.group.deinit();
    }

    pub fn send(c: *Client, v: *Visit) !void {
        try testing.expect(c.group.post(0, &v.task));
    }

    /// Changes something of a visit under the lock, and gives it a turn.
    pub fn change(c: *Client, v: *Visit, ctx: anytype, comptime f: fn (@TypeOf(ctx), *Visit) void) void {
        c.lock.lockUncancelable(io);
        defer c.lock.unlock(io);
        f(ctx, v);
        if (v.link) |*l| l.wake();
    }

    /// Lets it close.
    pub fn leave(c: *Client, v: *Visit) void {
        c.change(v, {}, struct {
            fn f(_: void, x: *Visit) void {
                x.stay = false;
            }
        }.f);
    }

    pub fn quit(c: *Client, v: *Visit) void {
        c.change(v, {}, struct {
            fn f(_: void, x: *Visit) void {
                x.quits = true;
            }
        }.f);
    }

    /// Whether `done(ctx, v)`, asked under the lock, in 20 seconds (`HTTP3_PATIENCE`). If not, `stuck` says how
    /// the visit stands.
    pub fn until(c: *Client, v: *Visit, ctx: anytype, comptime done: fn (@TypeOf(ctx), *Visit) bool) !void {
        const Both = struct { c: *Client, v: *Visit, ctx: @TypeOf(ctx) };
        wait(Both{ .c = c, .v = v, .ctx = ctx }, struct {
            fn f(b: Both) bool {
                b.c.lock.lockUncancelable(io);
                defer b.c.lock.unlock(io);
                return done(b.ctx, b.v);
            }
        }.f) catch |err| {
            if (err == error.Stuck) c.stuck(v);
            return err;
        };
    }

    /// To its end. If it does not come, `stuck` says how the visit stands.
    pub fn join(c: *Client, v: *Visit) !void {
        wait(v, struct {
            fn f(x: *Visit) bool {
                return x.over();
            }
        }.f) catch |err| {
            if (err == error.Stuck) c.stuck(v);
            return err;
        };
        try testing.expectEqual(Visit.State.over, v.state.load(.acquire));
    }

    /// The server whose counts `stuck` adds to its own. It has to live as long as this client waits for visits.
    pub fn watch(c: *Client, s: *const serve.Server) void {
        c.server = s;
    }

    /// Of a visit that did not come to where a test waited for it, on stderr (the test fails): its state and
    /// calls, how its connection stood at its last turn and how long ago that was, what the client's worker has
    /// counted, and with `watch` the server's counts. A visit that stood still once on a loaded machine
    /// (2026-12-29) left nothing of this, so nobody could say whether packets were lost, a deadline was never
    /// asked for, or the server had forgotten the connection.
    pub fn stuck(c: *Client, v: *Visit) void {
        var text: [4096]u8 = undefined;
        var w: Io.Writer = .fixed(&text);
        c.report(v, &w) catch {};
        std.debug.print("{s}", .{w.buffered()});
    }

    /// What `stuck` prints, into `out`.
    pub fn report(c: *Client, v: *Visit, out: *Io.Writer) Io.Writer.Error!void {
        const now = c.group.now();
        const w = c.group.stats(0);
        // A worker that stands with the lock held is one of the answers: say so instead of waiting for it.
        const locked = c.lock.tryLock();
        defer if (locked) c.lock.unlock(io);
        if (!locked) try out.writeAll("stuck: the client's lock is held; the visit is read without it\n");
        try out.print("stuck: visit {t}, its link {s}, closed {s}, {d} octets of streams out, frozen {}, calls:", .{
            v.state.load(.acquire),
            if (v.link != null) "there" else "none",
            if (v.closed != null) "yes" else "no",
            v.on_wire,
            c.frozen.load(.acquire),
        });
        for (v.calls) |*call| try out.print(" {t}", .{call.end});
        try out.writeAll("\n");
        const n = &v.seen;
        if (n.at) |at| {
            try out.print("stuck: its connection after {d} turns, the last {d} ms ago: packets {d} sent, {d} received, {d} lost; datagrams {d} sent, {d} received; ", .{
                n.turns,                    (now -| at) / std.time.ns_per_ms, n.stats.packets_sent,
                n.stats.packets_received,   n.stats.packets_lost,             n.stats.datagrams_sent,
                n.stats.datagrams_received,
            });
            if (n.wait) |t| {
                if (t >= at) {
                    try out.print("it asked to be woken {d} ms after that turn\n", .{(t - at) / std.time.ns_per_ms});
                } else {
                    try out.print("it asked to be woken {d} ms before that turn\n", .{(at - t) / std.time.ns_per_ms});
                }
            } else try out.writeAll("it asked for no time\n");
        } else try out.writeAll("stuck: its connection had no turn\n");
        try out.print("stuck: the client's worker: {d} turns, {d} sleeps, {d} receives of {d} messages, {d} sends, {d} full, {d} lost, {d} receive errors, {d} dropped by the kernel; packets {d} sent, {d} received, {d} lost\n", .{
            w.turns,          w.sleeps,       w.receives,     w.messages,         w.sends,        w.full, w.lost,
            w.receive_errors, w.kernel_drops, w.packets_sent, w.packets_received, w.packets_lost,
        });
        const s = c.server orelse return;
        const all = s.stats();
        const t = all.transport;
        try out.print("stuck: the server: {d} connections now of {d} opened, {d} requests, {d} rejected, {d} handlers run, {d} wait; packets {d} sent, {d} received, {d} lost; handshakes {d} begun, {d} done, {d} refused; {d} retries, {d} resets, {d} dropped by the kernel\n", .{
            all.connections, all.connections_opened, all.requests,   all.rejected, all.running,       all.waiting,
            t.sent,          t.received,             t.lost,         t.handshakes, t.handshakes_done, t.handshakes_refused,
            t.retries,       t.resets,               t.kernel_drops,
        });
    }

    /// A visit from its beginning to its end.
    pub fn run(c: *Client, v: *Visit) !void {
        try c.send(v);
        try c.join(v);
    }
};

pub fn wait(ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !void {
    const began = Io.Clock.awake.now(io);
    const patience = try std.fmt.parseInt(i64, testkit.getEnv("HTTP3_PATIENCE") orelse "20", 10);
    while (!done(ctx)) {
        if (began.durationTo(Io.Clock.awake.now(io)).toSeconds() >= patience) return error.Stuck;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
}
