// SPDX-License-Identifier: MIT

//! Test only: `Client` behind `http.Client` over loopback, against `Server`, and against `Script`: a server that does
//! what no good one does.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const testkit = @import("testkit");
const serve = @import("serve.zig");
const client = @import("client.zig");
const session = @import("session.zig");
const transport = @import("transport.zig");
const code = @import("error_code.zig");
const h = @import("serve_harness.zig");
const Carrier = @import("carrier.zig").Carrier;

const io = testing.io;
const gpa = testing.allocator;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

/// The server's certificate signs itself.
pub const plain: client.Options = .{ .mode = .http3_only, .tls = .{ .trust = .self_signed } };

/// `testing.io` for a client, whose names have addresses of IPv4 alone. The servers of these tests listen there, and
/// "localhost" has "::1" in front: the first connection would wait a quarter of a second for that one. What several addresses
/// do is in `client_pool_test`, and once in `client_life_test`.
pub fn v4() std.Io {
    const S = struct {
        var vtable: std.Io.VTable = undefined;
        var made: std.atomic.Value(u8) = .init(0);

        fn lookup(ctx: ?*anyopaque, name: std.Io.net.HostName, results: *std.Io.Queue(std.Io.net.HostName.LookupResult), o: std.Io.net.HostName.LookupOptions) std.Io.net.HostName.LookupError!void {
            var only = o;
            only.family = .ip4;
            return io.vtable.netLookup(ctx, name, results, only);
        }
    };
    // Tests run one after another, and it is the same each time.
    if (S.made.swap(1, .acq_rel) == 0) {
        S.vtable = io.vtable.*;
        S.vtable.netLookup = S.lookup;
    }
    return .{ .userdata = io.userdata, .vtable = &S.vtable };
}

/// What a handler and its test tell each other.
pub const Site = struct {
    /// Handlers that wait go on.
    open: std.atomic.Value(bool) = .init(false),
    entered: std.atomic.Value(u32) = .init(0),
    failed: std.atomic.Value(u32) = .init(0),
    /// Octets handed to the response, and taken from the request.
    wrote: std.atomic.Value(usize) = .init(0),
    read: std.atomic.Value(usize) = .init(0),
    /// DNS questions that came as a POST with the media type of RFC 8484, and as a GET.
    dns_posts: std.atomic.Value(u32) = .init(0),
    dns_gets: std.atomic.Value(u32) = .init(0),

    pub const big = 3 << 20;

    fn wait(s: *Site) void {
        while (!s.open.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
    }

    pub fn streams(_: ?*anyopaque, _: http.mux.RequestPreview) bool {
        return true;
    }

    pub fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const s: *Site = @ptrCast(@alignCast(req.context.?));
        _ = s.entered.fetchAdd(1, .acq_rel);
        errdefer _ = s.failed.fetchAdd(1, .acq_rel);
        const path = std.mem.sliceTo(req.path, '?');
        const is = struct {
            fn f(a: []const u8, b: []const u8) bool {
                return std.mem.eql(u8, a, b);
            }
        }.f;
        if (is(path, "/hello")) return rw.writeAll("Hello over HTTP/3\n");
        if (is(path, "/early")) return rw.writer().print("{}", .{req.early_data});
        if (is(path, "/slow")) {
            s.wait();
            return rw.writeAll("late");
        }
        if (is(path, "/echo-head")) {
            try rw.setHeader("content-type", "text/plain");
            const w = rw.writer();
            try w.print("{s} {s} {s}\n", .{ req.method_token, req.target, @tagName(req.protocol) });
            var it = req.iterateHeaders();
            while (it.next()) |f| try w.print("{s}: {s}\n", .{ f.name, f.value });
            return;
        }
        if (is(path, "/count")) {
            var n: usize = 0;
            var right = true;
            while (true) {
                var buf: [3000]u8 = undefined;
                const got = try req.reader().readSliceShort(&buf);
                for (buf[0..got], n..) |b, i| right = right and b == h.octet(i);
                n += got;
                s.read.store(n, .release);
                if (got < buf.len) break;
            }
            return rw.writer().print("{d} {}", .{ n, right });
        }
        if (is(path, "/big") or is(path, "/endless")) {
            var i: usize = 0;
            while (i < big or is(path, "/endless")) {
                var part: [4096]u8 = undefined;
                for (&part, i..) |*b, at| b.* = h.octet(at);
                try rw.writeAll(&part);
                i += part.len;
                s.wrote.store(i, .release);
            }
            return;
        }
        if (is(path, "/halves")) {
            try rw.sendInterim(103, &.{.{ .name = "link", .value = "</style.css>; rel=preload" }});
            try rw.declareTrailer("x-sum");
            try rw.writeAll("first,");
            try rw.flush();
            s.wait();
            try rw.writeAll("second");
            return rw.setTrailer("x-sum", "12");
        }
        if (is(path, "/hints")) {
            try rw.sendInterim(103, &.{ .{ .name = "link", .value = "</a.css>" }, .{ .name = "link", .value = "</b.css>" } });
            try rw.sendInterim(102, &.{});
            s.wait();
            return rw.writeAll("done");
        }
        if (is(path, "/refuse")) {
            // No body before a tunnel is taken, as over HTTP/1.1, and no waiting for one.
            var buf: [8]u8 = undefined;
            const n = try req.reader().readSliceShort(&buf);
            rw.setStatus(403);
            try rw.writer().print("{d}", .{n});
            try rw.flush();
            // The rest does not come, for long enough.
            for (0..3000) |_| if (!s.open.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
            return;
        }
        if (is(path, "/too-large")) {
            rw.setStatus(413);
            return rw.writeAll("enough");
        }
        if (is(path, "/dns-query")) {
            // RFC 8484: the message in the body of a POST, or in `dns` of a GET. The answer: its question, and for
            // one of type A the address 192.0.2.1.
            var q_buf: [512]u8 = undefined;
            const q = if (req.method == .post) q_buf[0..try req.reader().readSliceShort(&q_buf)] else blk: {
                const at = std.mem.find(u8, req.target, "dns=") orelse return rw.setStatus(400);
                const text = req.target[at + 4 ..];
                const decoder = std.base64.url_safe_no_pad.Decoder;
                const n = decoder.calcSizeForSlice(text) catch return rw.setStatus(400);
                if (n > q_buf.len) return rw.setStatus(400);
                decoder.decode(q_buf[0..n], text) catch return rw.setStatus(400);
                break :blk q_buf[0..n];
            };
            if (req.method == .post) {
                const ct = req.header("content-type") orelse return rw.setStatus(415);
                if (!is(ct, "application/dns-message")) return rw.setStatus(415);
                _ = s.dns_posts.fetchAdd(1, .acq_rel);
            } else _ = s.dns_gets.fetchAdd(1, .acq_rel);
            if (q.len < 12 + 5) return rw.setStatus(400);
            var end: usize = 12;
            while (end < q.len and q[end] != 0) end += 1 + @as(usize, q[end]);
            end += 5;
            if (end > q.len) return rw.setStatus(400);
            const is_a = std.mem.readInt(u16, q[end - 4 ..][0..2], .big) == 1;
            try rw.setHeader("content-type", "application/dns-message");
            const w = rw.writer();
            try w.writeAll(q[0..2]);
            try w.writeAll(&.{ 0x81, 0x80, 0, 1, 0, @intFromBool(is_a), 0, 0, 0, 0 });
            try w.writeAll(q[12..end]);
            if (is_a) try w.writeAll("\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc0\x00\x02\x01");
            return;
        }
        if (is(path, "/move")) {
            rw.setStatus(302);
            try rw.setHeader("set-cookie", "seen=1");
            return rw.setHeader("location", "/echo-head?moved");
        }
        rw.setStatus(404);
    }
};

/// A server, and `http.Client` over HTTP/3 to it.
pub const Rig = struct {
    site: Site = .{},
    server: serve.Server = undefined,
    h3: client.Client = undefined,
    http: http.Client = undefined,
    url_buf: [96]u8 = undefined,

    /// In place. `tweak(*serve.Options)` may change the server.
    pub fn init(r: *Rig, options: client.Options, outer: http.Client.Options, comptime tweak: ?fn (*serve.Options) void) !void {
        return r.initOver(v4(), options, outer, tweak);
    }

    /// `names`: the client's `Io`.
    pub fn initOver(r: *Rig, names: std.Io, options: client.Options, outer: http.Client.Options, comptime tweak: ?fn (*serve.Options) void) !void {
        r.* = .{};
        var o = h.plain(Site.handler, &r.site);
        o.http.stream_request = Site.streams;
        o.http.max_body_bytes = null;
        if (tweak) |f| f(&o);
        try h.begin(&r.server, gpa, o);
        errdefer r.server.deinit();
        try r.h3.init(gpa, names, options);
        r.http = .init(io, gpa, with(outer, &r.h3));
    }

    pub fn with(outer: http.Client.Options, h3: *client.Client) http.Client.Options {
        var o = outer;
        o.round_tripper = h3.roundTripper();
        return o;
    }

    pub fn deinit(r: *Rig) void {
        r.site.open.store(true, .release);
        r.http.deinit();
        r.h3.deinit();
        r.server.deinit();
    }

    /// Of a path at the server. Good until the next one.
    pub fn url(r: *Rig, path: []const u8) []const u8 {
        return urlOf(&r.url_buf, r.server.address().getPort(), path);
    }

    /// The whole answer to a GET.
    pub fn get(r: *Rig, path: []const u8) ![]u8 {
        var buf: [96]u8 = undefined;
        var res = try r.http.request(.get, urlOf(&buf, r.server.address().getPort(), path), .{});
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        try testing.expectEqual(.http3, res.proto());
        return res.readAllAlloc(gpa, 16 << 20);
    }

    pub fn expect(r: *Rig, path: []const u8, body: []const u8) !void {
        const got = try r.get(path);
        defer gpa.free(got);
        try testing.expectEqualStrings(body, got);
    }

    pub fn entered(r: *Rig, n: u32) !void {
        try reached(&r.site.entered, n);
    }

    /// The server has no connection any more.
    pub fn quiet(r: *Rig) !void {
        try h.wait(r, struct {
            fn f(x: *Rig) bool {
                return x.server.stats().connections == 0;
            }
        }.f);
    }
};

pub fn urlOf(buf: []u8, port: u16, path: []const u8) []const u8 {
    return std.mem.print(buf, "https://localhost:{d}{s}", .{ port, path }) catch unreachable;
}

/// Until a counter is there.
pub fn reached(word: anytype, n: anytype) !void {
    const Ctx = struct { word: @TypeOf(word), n: @TypeOf(word.raw) };
    try h.wait(Ctx{ .word = word, .n = n }, struct {
        fn f(c: Ctx) bool {
            return c.word.load(.acquire) >= c.n;
        }
    }.f);
}

/// The socket of the client's first worker is none any more.
pub fn breakSocket(h3: *client.Client) void {
    const linux = std.os.linux;
    const other: linux.fd_t = @intCast(linux.eventfd(1, linux.EFD.CLOEXEC));
    defer _ = linux.close(other);
    const w = &h3.engine.user.group.workers[0];
    _ = linux.dup2(other, w.socket.net.handle);
    w.signal.ring();
}

/// Until none of the client's workers runs any more.
pub fn workersLeft(h3: *client.Client) !void {
    try h.wait(h3, struct {
        fn f(c: *client.Client) bool {
            for (c.engine.user.group.workers) |*w| if (@atomicLoad(@TypeOf(w.phase), &w.phase, .acquire) != .left) return false;
            return true;
        }
    }.f);
}

/// The body is as `octet` has it, `n` of them.
pub fn expectOctets(r: *std.Io.Reader, n: usize) !void {
    var i: usize = 0;
    while (i < n) {
        var buf: [5000]u8 = undefined;
        const got = try r.readSliceShort(buf[0..@min(buf.len, n - i)]);
        try testing.expect(got != 0);
        for (buf[0..got], i..) |b, at| if (b != h.octet(at)) return error.WrongOctet;
        i += got;
    }
}

/// `n` octets as `octet` has them, for a body.
pub const Octets = struct {
    left: usize,
    at: usize = 0,
    /// It breaks after so many.
    fails_at: usize = std.math.maxInt(usize),
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const o: *Octets = @alignCast(@fieldParentPtr("reader", r));
        if (o.at >= o.fails_at) return error.ReadFailed;
        if (o.left == 0) return error.EndOfStream;
        var buf: [1000]u8 = undefined;
        const part = limit.slice(buf[0..@min(buf.len, o.left)]);
        for (part, o.at..) |*b, i| b.* = h.octet(i);
        const n = try w.write(part);
        o.at += n;
        o.left -= n;
        return n;
    }
};

/// Tickets that allow early data, and a word at each connection that brings some.
pub const Early = struct {
    tickets: h.Tickets,
    data: tlsserver.server.EarlyData,
    tls: tlsserver.Config,
    take: std.atomic.Value(bool) = .init(true),
    asked: std.atomic.Value(u32) = .init(0),

    /// In place.
    pub fn init(e: *Early) !void {
        e.* = .{ .tickets = undefined, .data = .{ .max_size = 0xffff_ffff, .replay = .{ .ctx = e, .admit = admit } }, .tls = undefined };
        try e.tickets.init();
        e.tls = e.tickets.tls;
        e.tls.early_data = &e.data;
    }

    fn admit(ctx: ?*anyopaque, _: []const u8, _: i64) bool {
        const e: *Early = @ptrCast(@alignCast(ctx.?));
        _ = e.asked.fetchAdd(1, .acq_rel);
        return e.take.load(.acquire);
    }
};

/// The one worker of a client stands still, so what callers put into its mailbox is not seen until `release`.
pub const Hold = struct {
    task: Group.Task = .{ .func = run },
    state: std.atomic.Value(u32) = .init(0),

    const Group = @FieldType(@import("client_engine.zig").Engine, "group");

    /// In place.
    pub fn begin(o: *Hold, h3: *client.Client) !void {
        o.* = .{};
        try testing.expect(h3.engine.user.group.post(0, &o.task));
        try reached(&o.state, @as(u32, 1));
    }

    pub fn release(o: *Hold) !void {
        o.state.store(2, .release);
        try reached(&o.state, @as(u32, 3));
    }

    fn run(task: *Group.Task, _: *Group.Worker) void {
        const o: *Hold = @fieldParentPtr("task", task);
        o.state.store(1, .release);
        while (o.state.load(.acquire) != 2) io.sleep(.fromMilliseconds(1), .awake) catch {};
        o.state.store(3, .release);
    }
};

/// A client's connections have all ended. A ticket has come by then, if there is one.
pub fn alone(h3: *client.Client) !void {
    try h.wait(h3, struct {
        fn f(c: *client.Client) bool {
            return c.stats().connections == 0;
        }
    }.f);
}

/// A server that answers each request as a function says, on the thread that drives it.
pub const Script = struct {
    on: *const fn (p: *Peer, id: transport.StreamId, n: u32) void,
    requests: std.atomic.Value(u32) = .init(0),
    connections: std.atomic.Value(u32) = .init(0),
    /// Of those, the ones it has forgotten: nothing drives them any more.
    forgotten: std.atomic.Value(u32) = .init(0),
    /// PINGs and the like: what came at all.
    came: std.atomic.Value(u32) = .init(0),
    /// Requests the client let go of, and the last code.
    resets: std.atomic.Value(u32) = .init(0),
    reset_code: std.atomic.Value(u64) = .init(0),
    /// Answers the client has whole.
    delivered: std.atomic.Value(u32) = .init(0),
    /// The next connection may send no request, and is closed when the client's SETTINGS are here; those after it are
    /// like any other. Before that connection is made.
    turn_away: std.atomic.Value(bool) = .init(false),
    /// So many of the next connections may send no request, and end as `ending` has it. Before they are made: see `spoil`.
    spoiled: std.atomic.Value(u32) = .init(0),
    ending: Ending = .none,
    /// It stands still: it neither reads nor answers.
    frozen: std.atomic.Value(bool) = .init(false),
    tls: tlsserver.Config = undefined,
    random: std.Random.DefaultCsprng = undefined,
    config: quic.connection.Config = .{},
    /// Of the session of every connection made from here on.
    limits: session.Limits = .{},
    apps: [1]App = undefined,
    group: Group = undefined,

    const Group = quicio.Group(App);

    /// What the server does with a connection that takes no request, once the client's SETTINGS are here.
    pub const Ending = enum {
        /// Nothing: the client ends it.
        none,
        goaway,
        close,
        /// As `none`, and stands still from then on.
        freeze,
    };

    pub const Peer = struct {
        s: *Script,
        spoiled: bool = false,
        /// For what is said on this connection while another one is driven.
        link: quicio.Link,
        carrier: Carrier,
        h3: session.Session(Carrier),
        closed: bool = false,

        pub fn head(p: *Peer, id: transport.StreamId, comptime status: []const u8, end: bool) void {
            p.h3.sendHead(&p.carrier, id, &.{.{ .name = ":status", .value = status }}, end, p.s.group.now()) catch |err| std.debug.panic("script: {t}", .{err});
        }

        pub fn data(p: *Peer, id: transport.StreamId, bytes: []const u8, end: bool) void {
            const n = p.h3.sendData(&p.carrier, id, bytes, end, p.s.group.now()) catch |err| std.debug.panic("script: {t}", .{err});
            std.debug.assert(n == bytes.len);
        }

        pub fn say(p: *Peer, id: transport.StreamId, comptime status: []const u8, body: []const u8) void {
            p.head(id, status, false);
            p.data(id, body, true);
        }

        pub fn reset(p: *Peer, id: transport.StreamId, why: u62) void {
            p.h3.abort(&p.carrier, id, why);
        }
    };

    const App = struct {
        s: *Script,

        pub const Conn = Peer;

        pub fn incoming(a: *App, _: *const quic.endpoint.Incoming) quicio.Decision {
            return .{ .accept = .{ .tls = &a.s.tls } };
        }

        pub fn open(a: *App, p: *Peer, c: *quic.Connection, link: *quicio.Link, _: ?*anyopaque) void {
            const s = a.s;
            const left = s.spoiled.load(.acquire);
            p.* = .{ .s = s, .link = link.*, .carrier = .{ .c = c }, .h3 = .init(gpa, .server, s.limits), .spoiled = left != 0 };
            if (left != 0) {
                s.spoiled.store(left - 1, .release);
                if (left == 1) s.config.streams.max_streams_bidi = streams;
            }
            _ = s.connections.fetchAdd(1, .acq_rel);
        }

        pub fn drive(a: *App, p: *Peer, _: *quic.Connection, now: quic.Instant) quicio.Turn {
            const s = a.s;
            _ = s.came.fetchAdd(1, .acq_rel);
            while (s.frozen.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
            while (true) {
                var any = false;
                while (p.carrier.event()) |e| {
                    any = true;
                    p.h3.handle(&p.carrier, e, now);
                }
                while (p.h3.next(&p.carrier, now)) |e| {
                    any = true;
                    switch (e) {
                        .head => |x| {
                            var fields = x.fields;
                            fields.deinit(gpa);
                            s.on(p, x.id, s.requests.fetchAdd(1, .acq_rel));
                        },
                        .reset, .stopped => |x| {
                            s.reset_code.store(x.code, .release);
                            _ = s.resets.fetchAdd(1, .acq_rel);
                        },
                        .body => |id| {
                            var buf: [4096]u8 = undefined;
                            while (p.h3.readBody(&p.carrier, id, &buf, now) catch 0 != 0) {}
                        },
                        .trailers => |x| {
                            var fields = x.fields;
                            fields.deinit(gpa);
                        },
                        .settings => if (s.turn_away.swap(false, .acq_rel)) {
                            s.config.streams.max_streams_bidi = streams;
                            p.h3.close(&p.carrier, code.no_error);
                        } else if (p.spoiled) switch (s.ending) {
                            .none => {},
                            .goaway => p.h3.shutdown(&p.carrier, .final),
                            .close => p.h3.close(&p.carrier, code.no_error),
                            .freeze => s.frozen.store(true, .release),
                        },
                        .delivered => _ = s.delivered.fetchAdd(1, .acq_rel),
                        .closed => p.closed = true,
                        else => {},
                    }
                }
                if (p.closed) return .done;
                if (!any) return .{ .wait = p.h3.nextDeadline(now) };
            }
        }

        pub fn gone(a: *App, p: *Peer) void {
            p.h3.deinit();
            _ = a.s.forgotten.fetchAdd(1, .acq_rel);
        }
    };

    /// In place.
    pub fn init(s: *Script, on: *const fn (p: *Peer, id: transport.StreamId, n: u32) void) !void {
        return s.initTls(on, h.server_tls);
    }

    const streams = (quic.connection.Config{}).streams.max_streams_bidi;

    /// The next `n` connections take no request. Before the first of them is made.
    pub fn spoil(s: *Script, n: u32, ending: Ending) void {
        s.config.streams.max_streams_bidi = 0;
        s.ending = ending;
        s.spoiled.store(n, .release);
    }

    pub fn turnAway(s: *Script) void {
        s.config.streams.max_streams_bidi = 0;
        s.turn_away.store(true, .release);
    }

    pub fn initTls(s: *Script, on: *const fn (p: *Peer, id: transport.StreamId, n: u32) void, tls: tlsserver.Config) !void {
        return s.initAt(on, tls, 0);
    }

    /// At a port of the test's.
    pub fn initAt(s: *Script, on: *const fn (p: *Peer, id: transport.StreamId, n: u32) void, tls: tlsserver.Config, at: u16) !void {
        s.* = .{ .on = on };
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        try io.randomSecure(&seed);
        s.random = .init(seed);
        s.tls = tls;
        s.tls.random = s.random.random();
        s.tls.alpn_protocols = &.{"h3"};
        s.tls.quic = &quic_tls;
        s.apps[0] = .{ .s = s };
        s.group.init(gpa, io, &s.apps, .{
            .address = .{ .ip4 = .loopback(at) },
            .endpoint = .{ .connection = &s.config, .server = true, .max_connections = 64, .unix_at_zero = 0 },
            .close_code = code.no_error,
        }) catch |err| return switch (err) {
            error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no loopback: {t}", .{err}),
            else => err,
        };
        errdefer s.group.deinit();
        try s.group.start();
    }

    const quic_tls: tlsserver.server.Quic = .{ .transport_parameters = "" };

    pub fn deinit(s: *Script) void {
        s.frozen.store(false, .release);
        s.group.deinit();
    }

    pub fn port(s: *const Script) u16 {
        return s.group.address().getPort();
    }
};
