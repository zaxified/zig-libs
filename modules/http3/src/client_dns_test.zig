// SPDX-License-Identifier: MIT

//! `Client` that asks the DNS who has HTTP/3 (`Discovery.https_records`), over loopback, with an answer that comes when
//! the test wants it.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const dns = @import("dns");
const transport = @import("transport.zig");
const serve = @import("serve.zig");
const client = @import("client.zig");
const alt_svc = @import("alt_svc.zig");
const https_records = @import("https_records.zig");
const h = @import("serve_harness.zig");
const ch = @import("client_harness.zig");
const find = @import("client_find_test.zig");
const Origin = find.Origin;
const Watched = find.Watched;
const Script = ch.Script;

const io = testing.io;
const gpa = testing.allocator;
const Io = std.Io;

/// The hook.
const Dns = struct {
    /// What it says once `open`.
    says: enum { offer, nothing, broken, failed } = .offer,
    target: []const u8 = "localhost",
    port: u16 = 0,
    open: std.atomic.Value(bool) = .init(true),
    asked: std.atomic.Value(u32) = .init(0),
    canceled: std.atomic.Value(u32) = .init(0),
    name_buf: [64]u8 = undefined,
    name: []const u8 = "",

    fn hook(d: *Dns) client.Options.HttpsRecords {
        return .{ .ctx = d, .ask = ask };
    }

    fn ask(ctx: ?*anyopaque, on: Io, name: []const u8, answer: *client.HttpsAnswer) error{ Canceled, Failed }!void {
        const d: *Dns = @ptrCast(@alignCast(ctx.?));
        if (name.len <= d.name_buf.len) {
            @memcpy(d.name_buf[0..name.len], name);
            d.name = d.name_buf[0..name.len];
        }
        _ = d.asked.fetchAdd(1, .acq_rel);
        while (!d.open.load(.acquire)) on.sleep(.fromMilliseconds(1), .awake) catch |err| {
            _ = d.canceled.fetchAdd(1, .acq_rel);
            return err;
        };
        var buf: [100]u8 = undefined;
        var params = (https_records.test_h3 ++ "\x00\x03\x00\x02..").*;
        std.mem.writeInt(u16, params[params.len - 2 ..][0..2], d.port, .big);
        switch (d.says) {
            .offer => answer.add(name, 60, https_records.testRdata(&buf, 1, d.target, &params)),
            .nothing => {},
            .broken => answer.add(name, 60, "\x00"),
            .failed => return error.Failed,
        }
    }
};

/// The client asks `d`, and looks up addresses only once `Watched.open`.
const Bench = struct {
    d: Dns = .{},
    watched: Watched = undefined,
    o: Origin = undefined,

    /// In place.
    fn init(b: *Bench, outer: http.Client.Options) !void {
        return b.initWith(outer, false);
    }

    /// `tcp_too`: the lookups of the client for TCP are counted, and wait, with the others.
    fn initWith(b: *Bench, outer: http.Client.Options, tcp_too: bool) !void {
        b.* = .{};
        Origin.options_io = b.watched.init();
        errdefer Origin.options_io = null;
        if (tcp_too) Origin.tcp_io = Origin.options_io;
        errdefer Origin.tcp_io = null;
        var options = find.patient;
        options.discovery.https_records = b.d.hook();
        try b.o.init(options, .{}, outer);
    }

    fn deinit(b: *Bench) void {
        b.o.deinit();
        Origin.options_io = null;
        Origin.tcp_io = null;
    }

    /// The answer of the DNS is in, so whoever asks for the addresses now has waited long enough: that takes the clock
    /// out of the test.
    fn answered(b: *Bench) !void {
        try h.wait(b, struct {
            fn f(x: *Bench) bool {
                return x.o.h3.known.count() != 0;
            }
        }.f);
    }

    fn port(b: *Bench) u16 {
        return b.o.server.boundAddress().getPort();
    }

    /// Requests that wait at the one question there is.
    fn waiting(b: *Bench) u32 {
        const d = &b.o.h3.desk.?;
        d.lock.lockUncancelable(io);
        defer d.lock.unlock(io);
        const q = d.first orelse return 0;
        // One reference is the record's, one that of the addresses.
        return q.refs.load(.acquire) - 2;
    }
};

/// One request on a thread of its own.
const Caller = struct {
    o: *Origin,
    url: []const u8,
    thread: std.Thread = undefined,
    got: http.Client.Error!http.Client.Proto = error.ConnectFailed,

    fn start(c: *Caller) !void {
        c.thread = try std.Thread.spawn(.{}, run, .{c});
    }

    fn run(c: *Caller) void {
        c.got = c.ask();
    }

    fn ask(c: *Caller) http.Client.Error!http.Client.Proto {
        var res = try c.o.http.request(.get, c.url, .{});
        defer res.deinit();
        return res.proto();
    }
};

test "the DNS says where HTTP/3 is: six first requests at once go there, after one question and one lookup" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    b.d.port = s.address().getPort();
    b.d.open.store(false, .release);
    Watched.open.store(false, .release);
    var callers: [6]Caller = @splat(.{ .o = &b.o, .url = b.o.url("localhost") });
    for (&callers) |*c| try c.start();
    try h.wait(&b, struct {
        fn f(x: *Bench) bool {
            return x.waiting() == 6;
        }
    }.f);
    b.d.open.store(true, .release);
    try b.answered();
    Watched.open.store(true, .release);
    for (&callers) |*c| c.thread.join();
    for (callers) |c| try testing.expectEqual(.http3, try c.got);
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings(try std.mem.print(&buf, "_{d}._https.localhost", .{b.port()}), b.d.name);
    // `alt-used` belongs to `Alt-Svc`.
    try b.o.expect("h3  -");
    try testing.expectEqual(1, b.d.asked.load(.acquire));
    try testing.expectEqual(1, Watched.asked.load(.acquire));
    try testing.expectEqual(1, b.o.h3.stats().connections_opened);
    try testing.expectEqual(0, b.o.h3.stats().fallbacks);
}

test "names that no host has, and the DNS does: the owner of a record at another port than 443, and targets with _" {
    for ([_][]const u8{ "", "svc_1.localhost", "x-.localhost" }) |target| {
        var b: Bench = undefined;
        try b.init(.{});
        defer b.deinit();
        // Below `init`: a skip (no TLS in the build) is an error too, and would print.
        errdefer std.debug.print("target '{s}'\n", .{target});
        var s: serve.Server = undefined;
        try h.begin(&s, gpa, h.plain(Origin.answer, null));
        defer s.deinit();
        b.d.port = s.address().getPort();
        b.d.target = target;
        Watched.open.store(false, .release);
        var c: Caller = .{ .o = &b.o, .url = b.o.url("localhost") };
        try c.start();
        b.answered() catch |err| {
            Watched.open.store(true, .release);
            c.thread.join();
            return err;
        };
        Watched.open.store(true, .release);
        c.thread.join();
        try testing.expectEqual(.http3, try c.got);
        try testing.expectEqual(0, b.o.h3.stats().fallbacks);
        // The origin's own addresses and those of that name.
        try testing.expectEqual(2, Watched.asked.load(.acquire));
    }
}

test "the lookup of the addresses beside a question counts as long as it runs, and has a clock" {
    const count = struct {
        fn f(b: *Bench) u32 {
            const d = &b.o.h3.desk.?;
            d.lock.lockUncancelable(io);
            defer d.lock.unlock(io);
            return d.count;
        }
    }.f;
    for ([_]u32{ 3_600_000, 20 }) |ms| {
        var b: Bench = undefined;
        try b.init(.{});
        defer b.deinit();
        b.d.says = .nothing;
        b.o.h3.desk.?.lookup_ms = ms;
        Watched.open.store(false, .release);
        // Its record is there, and the addresses are not.
        try b.o.expect("h1  -");
        try b.answered();
        if (ms != 20) {
            try ch.reached(&Watched.asked, @as(u32, 1));
            try testing.expectEqual(1, count(&b));
            try testing.expectEqual(0, Watched.canceled.load(.acquire));
            continue;
        }
        try ch.reached(&Watched.canceled, @as(u32, 1));
        try h.wait(&b, struct {
            fn f(x: *Bench) bool {
                return count(x) == 0;
            }
        }.f);
    }
}

test "no HTTP/3 in the DNS: TCP goes where the question found the origin, and waits for that as long as a record is waited for" {
    // The record is there at once, and the lookup beside it is under way.
    for ([_]u32{ 20_000, 1 }) |wait_ms| {
        var b: Bench = undefined;
        try b.initWith(.{}, true);
        defer b.deinit();
        b.d.says = .nothing;
        b.o.h3.desk.?.records.wait_ms = wait_ms;
        Watched.open.store(false, .release);
        var c: Caller = .{ .o = &b.o, .url = b.o.url("localhost") };
        try c.start();
        // With patience there is the question's lookup alone; without it TCP has begun its own.
        const lookups: u32 = if (wait_ms == 1) 2 else 1;
        const there = blk: {
            b.answered() catch |err| break :blk err;
            ch.reached(&Watched.asked, lookups) catch |err| break :blk err;
            // Long enough for TCP to have asked, if it were to.
            if (wait_ms != 1) io.sleep(.fromMilliseconds(40), .awake) catch {};
        };
        const seen = Watched.asked.load(.acquire);
        Watched.open.store(true, .release);
        c.thread.join();
        try there;
        try testing.expectEqual(lookups, seen);
        try testing.expect(try c.got != .http3);
        try testing.expectEqual(lookups, Watched.asked.load(.acquire));
        try testing.expectEqual(0, b.o.h3.stats().fallbacks);
    }
}

test "a record that does not come: TCP goes where the question found the origin" {
    var b: Bench = undefined;
    try b.initWith(.{}, true);
    defer b.deinit();
    b.d.open.store(false, .release);
    try b.o.expect("h1  -");
    try testing.expectEqual(1, b.d.asked.load(.acquire));
    try testing.expectEqual(1, Watched.asked.load(.acquire));
}

test "an answer that does not come holds no request up; when it comes it is for the next one" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    b.d.port = s.address().getPort();
    b.d.open.store(false, .release);
    // Without a bound these would never end. They all wait at the same question.
    for (0..3) |_| try b.o.expect("h1  -");
    try testing.expectEqual(1, b.d.asked.load(.acquire));
    try testing.expectEqual(0, b.o.h3.stats().fallbacks);
    b.d.open.store(true, .release);
    try b.answered();
    try b.o.expect("h3  -");
    // Its time is over: it is used as it is, while it is asked for again.
    b.d.open.store(false, .release);
    b.o.h3.known.entries[0].ask_at = 0;
    for (0..2) |_| try b.o.expect("h3  -");
    try ch.reached(&b.d.asked, @as(u32, 2));
    b.d.says = .nothing;
    b.d.open.store(true, .release);
    try h.wait(&b, struct {
        fn f(x: *Bench) bool {
            return x.o.h3.known.get("localhost", x.port(), 0) == null;
        }
    }.f);
    try b.o.expect("h1  -");
    try testing.expectEqual(2, b.d.asked.load(.acquire));
}

test "nothing in the DNS, nonsense, or no answer: TCP, and it is not asked again at the next request" {
    for ([_]@FieldType(Dns, "says"){ .nothing, .broken, .failed }) |says| {
        var b: Bench = undefined;
        try b.init(.{});
        defer b.deinit();
        b.d.says = says;
        for (0..3) |_| try b.o.expect("h1  -");
        try b.answered();
        try b.o.expect("h1  -");
        try testing.expectEqual(1, b.d.asked.load(.acquire));
        try testing.expectEqual(0, b.o.h3.stats().fallbacks);
    }
}

test "who has nothing to ask for: an address, a client that starts no tasks, http, addresses of the caller" {
    var b: Bench = undefined;
    try b.init(.{ .inline_blocking = true });
    defer b.deinit();
    try b.o.expect("h1  -");
    try testing.expectEqual(0, b.d.asked.load(.acquire));
    b.o.http.options.inline_blocking = false;
    try b.o.expectWith(.get, "127.0.0.1", .{}, "h1  -");
    try testing.expectError(error.ConnectFailed, b.o.http.request(.get, "http://localhost:1/", .{}));
    // Who brings the addresses.
    try b.o.expectWith(.get, "localhost", .{ .addresses = &.{.{ .ip4 = .loopback(0) }} }, "h1  -");
    try testing.expectEqual(0, Watched.asked.load(.acquire));
    try testing.expectEqual(0, b.d.asked.load(.acquire));
}

test "whoever asked goes away: the question goes on, and what it brings is there for the next one" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    b.d.port = s.address().getPort();
    b.d.open.store(false, .release);
    Watched.open.store(false, .release);
    var c: Caller = .{ .o = &b.o, .url = b.o.url("localhost") };
    var task = try io.concurrent(Caller.ask, .{&c});
    try ch.reached(&b.d.asked, @as(u32, 1));
    try testing.expectError(error.Canceled, task.cancel(io));
    // Nor is the client busy with it any more.
    try h.wait(&b, struct {
        fn f(x: *Bench) bool {
            return x.o.h3.inside.load(.acquire) == 0;
        }
    }.f);
    try testing.expectEqual(0, b.d.canceled.load(.acquire));
    Watched.open.store(true, .release);
    b.d.open.store(true, .release);
    try b.answered();
    try b.o.expect("h3  -");
    try testing.expectEqual(1, b.d.asked.load(.acquire));
}

test "deinit while requests wait for the DNS: they fail, and the hook is canceled" {
    var b: Bench = undefined;
    try b.init(.{});
    var alive = true;
    defer if (alive) b.deinit();
    b.d.open.store(false, .release);
    Watched.open.store(false, .release);
    var callers: [3]Caller = @splat(.{ .o = &b.o, .url = b.o.url("localhost") });
    for (&callers) |*c| try c.start();
    try h.wait(&b, struct {
        fn f(x: *Bench) bool {
            return x.waiting() == 3;
        }
    }.f);
    alive = false;
    b.o.h3.deinit();
    for (&callers) |*c| c.thread.join();
    for (callers) |c| try testing.expectError(error.ConnectionClosed, c.got);
    try testing.expectEqual(1, b.d.canceled.load(.acquire));
    b.o.http.deinit();
    b.o.tcp.deinit();
    b.o.stopServer();
    b.o.server.deinit();
    Origin.options_io = null;
}

test "the filter of destinations has a word about where the DNS leads, before that is looked up" {
    const Filter = struct {
        refuse: bool = true,
        asked: u32 = 0,
        host: [32]u8 = undefined,
        len: usize = 0,
        port: u16 = 0,

        fn allow(ctx: ?*anyopaque, from: http.Url, to: http.Url) bool {
            const f: *@This() = @ptrCast(@alignCast(ctx.?));
            if (from.port == to.port) return true;
            f.asked += 1;
            f.port = to.port;
            f.len = to.host.len;
            @memcpy(f.host[0..f.len], to.host);
            return !f.refuse;
        }
    };
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    b.d.port = s.address().getPort();
    b.d.target = "inside.localhost";
    b.o.h3.known.noteDns("localhost", b.port(), .{ .place = .{ .host = https_records.Name.of("inside.localhost").?, .port = b.d.port } }, alt_svc.nanoseconds(io));
    var f: Filter = .{};
    try b.o.expectWith(.get, "localhost", .{ .redirect_filter = .{ .ctx = &f, .allow = Filter.allow } }, "h1  -");
    try testing.expectEqual(1, f.asked);
    try testing.expectEqualStrings("inside.localhost", f.host[0..f.len]);
    try testing.expectEqual(b.d.port, f.port);
    try testing.expectEqual(0, Watched.asked.load(.acquire));
    try testing.expectEqual(0, s.stats().connections_opened);
    f.refuse = false;
    // The server there shows to be "localhost", and that is who was asked for.
    try b.o.expectWith(.get, "localhost", .{ .redirect_filter = .{ .ctx = &f, .allow = Filter.allow } }, "h3  -");
    try testing.expectEqual(1, Watched.asked.load(.acquire));
}

test "the filter refuses where the DNS leads: TCP goes where the question found the origin" {
    const Home = struct {
        fn only(_: ?*anyopaque, from: http.Url, to: http.Url) bool {
            return from.port == to.port;
        }
    };
    var b: Bench = undefined;
    try b.initWith(.{}, true);
    defer b.deinit();
    // The record names another place, where nobody has to be: it is refused before anything is known of it.
    b.d.port = b.port() +% 1;
    b.d.target = "inside.localhost";
    try b.o.expectWith(.get, "localhost", .{ .redirect_filter = .{ .ctx = null, .allow = Home.only } }, "h1  -");
    try testing.expectEqual(1, b.d.asked.load(.acquire));
    // The lookup beside the question, and none by the client over TCP.
    try testing.expectEqual(1, Watched.asked.load(.acquire));
}

test "where a forged answer leads nobody can show to be the origin, and nothing is sent" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    var s: serve.Server = undefined;
    try h.begin(&s, gpa, h.plain(Origin.answer, null));
    defer s.deinit();
    b.d.port = s.address().getPort();
    // Its certificate is good, for the name the DNS gave. The origin has another one.
    Watched.open.store(false, .release);
    var c: Caller = .{ .o = &b.o, .url = b.o.url("www.localhost") };
    try c.start();
    b.answered() catch |err| {
        Watched.open.store(true, .release);
        c.thread.join();
        return err;
    };
    Watched.open.store(true, .release);
    c.thread.join();
    try testing.expectEqual(.http1_1, try c.got);
    try testing.expectEqual(1, b.o.h3.stats().fallbacks);
    try testing.expectEqual(0, s.stats().requests);
    // A mark is what it was worth.
    try b.o.expectWith(.get, "www.localhost", .{}, "h1  -");
    try testing.expectEqual(1, b.o.h3.stats().fallbacks);
}

test "421 where the DNS leads: TCP, and the DNS is not believed for a while" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    var s: Script = undefined;
    try s.init(struct {
        fn on(p: *Script.Peer, id: transport.StreamId, _: u32) void {
            p.say(id, "421", "not me");
        }
    }.on);
    defer s.deinit();
    b.d.port = s.port();
    b.o.h3.known.noteDns("localhost", b.port(), .{ .place = .{ .host = https_records.Name.of("localhost").?, .port = s.port() } }, alt_svc.nanoseconds(io));
    for (0..3) |_| try b.o.expect("h1  -");
    try testing.expectEqual(1, s.requests.load(.acquire));
    try testing.expectEqual(0, b.d.asked.load(.acquire));
}

test "to ask the DNS makes sense only beside TCP, and with a memory" {
    var d: Dns = .{};
    var tcp: http.Client = .init(io, gpa, .{});
    defer tcp.deinit();
    var c: client.Client = undefined;
    var options = ch.plain;
    options.discovery.https_records = d.hook();
    try testing.expectError(error.InvalidOptions, c.init(gpa, io, options));
    options.mode = .{ .discover = &tcp };
    options.discovery.max_origins = 0;
    try testing.expectError(error.InvalidOptions, c.init(gpa, io, options));
}

/// As the README has it, with options.
const Records = struct {
    gpa: std.mem.Allocator,
    options: dns.Resolver.Options = .{},

    fn ask(ctx: ?*anyopaque, on: Io, name: []const u8, answer: *client.HttpsAnswer) error{ Canceled, Failed }!void {
        const r: *Records = @ptrCast(@alignCast(ctx.?));
        var resolver: dns.Resolver = .init(on, r.gpa, r.options);
        defer resolver.deinit();
        var reply = resolver.query(name, .https) catch |err| return if (err == error.Canceled) error.Canceled else error.Failed;
        defer reply.deinit();
        if (dns.Resolver.serverFailed(reply.rcode())) return error.Failed;
        for (reply.answers) |x| if (x.class == .in and x.ty == .https) answer.add(x.name, x.ttl, x.data.unknown);
    }
};

/// A server of the DNS that has one answer, or none.
const Stub = struct {
    socket: Io.net.Socket,
    rdata: []const u8,
    mute: bool = false,
    asked: std.atomic.Value(u32) = .init(0),

    fn run(s: *Stub) void {
        while (true) {
            var in: [600]u8 = undefined;
            const m = s.socket.receive(io, &in) catch return;
            if (m.data.len < 12 + 5) return;
            _ = s.asked.fetchAdd(1, .acq_rel);
            if (s.mute) continue;
            // The question as it came, without what stands behind it.
            const end = std.mem.findScalarPos(u8, m.data, 12, 0).? + 5;
            var out: [900]u8 = undefined;
            var w: Io.Writer = .fixed(&out);
            w.writeAll(m.data[0..2]) catch unreachable;
            w.writeAll("\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00") catch unreachable;
            w.writeAll(m.data[12..end]) catch unreachable;
            w.writeAll("\xc0\x0c\x00\x41\x00\x01\x00\x00\x00\x3c") catch unreachable;
            w.writeInt(u16, @intCast(s.rdata.len), .big) catch unreachable;
            w.writeAll(s.rdata) catch unreachable;
            s.socket.send(io, &m.from, w.buffered()) catch return;
        }
    }
};

test "the README's hook, with the module `dns`: an answer, and a server that is silent until deinit" {
    var rdata: [100]u8 = undefined;
    var params = (https_records.test_h3 ++ "\x00\x03\x00\x02\x20\xfb").*;
    for ([_]bool{ false, true }) |mute| {
        var stub: Stub = .{
            .socket = (Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }) catch |err| return @import("testkit").loopbackSkip("no loopback: {t}", .{err}),
            .rdata = https_records.testRdata(&rdata, 1, "svc.example", &params),
            .mute = mute,
        };
        defer stub.socket.close(io);
        const thread = try std.Thread.spawn(.{}, Stub.run, .{&stub});
        defer {
            // It ends at a message that is no question.
            stub.socket.send(io, &stub.socket.address, "end") catch {};
            thread.join();
        }
        var r: Records = .{ .gpa = gpa, .options = .{ .servers = &.{.{ .v4 = .{ 127, 0, 0, 1 } }}, .port = stub.socket.address.getPort() } };
        const records: client.Options.HttpsRecords = .{ .ctx = &r, .ask = Records.ask };
        if (!mute) {
            var prng: std.Random.DefaultPrng = .init(1);
            const got = try https_records.resolve(&records, io, prng.random(), "www.example", 443);
            try testing.expectEqualStrings("svc.example", got.place.?.host.slice());
            try testing.expectEqual(8443, got.place.?.port);
            try testing.expectEqual(60, got.ttl_s);
        } else {
            var o: Origin = undefined;
            var options = find.patient;
            options.discovery.https_records = records;
            try o.init(options, .{}, .{});
            defer o.deinit();
            try o.expect("h1  -");
            try ch.reached(&stub.asked, @as(u32, 1));
        }
    }
}

test "DoH3: the resolver of `dns` asks over this client when it is given as its doh_round_tripper, by POST and by GET" {
    // `-Dprofile=small` leaves DNS over HTTPS out of `dns`: the resolver would
    // ask the plain servers, where nothing listens.
    if (!dns.Resolver.doh_enabled) return error.SkipZigTest;
    var r: ch.Rig = undefined;
    try r.init(ch.plain, .{}, null);
    defer r.deinit();
    for ([_]dns.Resolver.DohMethod{ .post, .get }) |method| {
        var resolver: dns.Resolver = .init(io, gpa, .{
            .doh_url = r.url("/dns-query"),
            .doh_method = method,
            .doh_round_tripper = r.h3.roundTripper(),
            // Nothing listens there: what did not go over HTTP/3 would not come back.
            .servers = &.{.{ .v4 = .{ 127, 0, 0, 1 } }},
            .port = 9,
            .use_hosts = false,
            .use_search = false,
        });
        defer resolver.deinit();
        var found = try resolver.lookupIp("example.com");
        defer found.deinit();
        try testing.expectEqual(1, found.items.len);
        try testing.expect(found.items[0].eql(.{ .v4 = .{ 192, 0, 2, 1 } }));
    }
    // Both families of both lookups, each a request, on one connection.
    const s = r.h3.stats();
    try testing.expectEqual(4, s.answered);
    try testing.expectEqual(1, s.connections_opened);
    try testing.expectEqual(0, s.fallbacks);
    // `doh_method` decided how each lookup asked.
    try testing.expectEqual(2, r.site.dns_posts.load(.acquire));
    try testing.expectEqual(2, r.site.dns_gets.load(.acquire));
}
