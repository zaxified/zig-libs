// SPDX-License-Identifier: MIT

//! What a request of another HTTP version needs from this module, tested from
//! the caller's side: `Request.protocol` / `stream_id` / `early_data`,
//! `requireNoEarlyData`, `Options.alt_svc` and the streaming
//! `Client.synthetic`.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const flate = std.compress.flate;
const http = @import("root.zig");
const Client = http.Client;
const Server = http.Server;

const alt = "h3=\":443\"; ma=86400";

fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    var buf: [64]u8 = undefined;
    try rw.setHeader("X-Protocol", @tagName(req.protocol));
    if (req.stream_id) |id| try rw.setHeader("X-Stream", try std.mem.print(&buf, "{d}", .{id}));
    if (req.early_data) try rw.setHeader("X-Early", "1");
    if (std.mem.eql(u8, req.path, "/own")) try rw.setHeader("Alt-Svc", "clear");
    if (std.mem.eql(u8, req.path, "/421")) rw.setStatus(421);
    if (std.mem.eql(u8, req.path, "/none")) rw.alt_svc = null;
    if (std.mem.eql(u8, req.path, "/guard")) {
        if (!try req.requireNoEarlyData(rw)) return;
    }
    try rw.writeAll("ran");
}

// ── socket-free, octet for octet ────────────────────────────────────────────

fn record(opts: Server.StreamOptions, wire: []const u8) !http.httptest.Recording {
    return http.httptest.record(testing.allocator, opts, wire, .{});
}

test "alt_svc: h1 sends it on every final response, a handler's own wins, 421 carries none" {
    const opts: Server.StreamOptions = .{ .handler = handler, .server_name = null, .alt_svc = alt };
    var rec = try record(opts, "GET / HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /own HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /421 HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expectEqual(3, rec.responses.len);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nX-Protocol: h1\r\nAlt-Svc: " ++ alt ++
        "\r\nContent-Length: 3\r\n\r\nran", rec.responses[0].raw);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nX-Protocol: h1\r\nAlt-Svc: clear\r\n" ++
        "Content-Length: 3\r\n\r\nran", rec.responses[1].raw);
    try testing.expectEqual(null, rec.responses[2].header("alt-svc"));
}

test "alt_svc: a handler leaves it off one response, the next one carries it again" {
    var rec = try record(.{ .handler = handler, .server_name = null, .alt_svc = alt }, "GET /none HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expectEqual(null, rec.responses[0].header("alt-svc"));
    try testing.expectEqualStrings(alt, rec.responses[1].header("alt-svc").?);
}

test "alt_svc: absent by default, never on 100 Continue, and a value bind would refuse is not sent" {
    for ([_]?[]const u8{ null, "", "a\r\nX-Injected: 1", "a\x00" }) |value| {
        var rec = try record(.{ .handler = handler, .server_name = null, .alt_svc = value }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        defer rec.deinit();
        try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nX-Protocol: h1\r\nContent-Length: 3\r\n\r\nran", rec.raw);
    }
    var rec = try record(.{ .handler = bodyReader, .server_name = null, .alt_svc = alt }, "POST / HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi");
    defer rec.deinit();
    try testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", rec.responses[0].raw);
    try testing.expectEqualStrings(alt, rec.responses[1].header("alt-svc").?);
}

fn switching(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.upgrade("x-proto");
}

test "alt_svc: none on a 101" {
    var rec = try record(.{ .handler = switching, .server_name = null, .alt_svc = alt }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expect(std.mem.startsWith(u8, rec.raw, "HTTP/1.1 101 "));
    try testing.expect(std.mem.find(u8, rec.raw, "Alt-Svc") == null);
}

fn bodyReader(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    _ = try req.reader().discardRemaining();
    try rw.writeAll("ok");
}

test "alt_svc: the server's own error answers carry it, unless error_headers already names it" {
    const wire = "BROKEN\r\n\r\n";
    var rec = try record(.{ .handler = handler, .server_name = null, .alt_svc = alt }, wire);
    defer rec.deinit();
    try testing.expectEqual(400, rec.responses[0].status);
    try testing.expectEqualStrings(alt, rec.responses[0].header("alt-svc").?);

    var own = try record(.{ .handler = handler, .server_name = null, .alt_svc = alt, .error_headers = &.{.{ .name = "alt-svc", .value = "clear" }} }, wire);
    defer own.deinit();
    try testing.expectEqualStrings("clear", own.responses[0].header("alt-svc").?);
    try testing.expectEqual(1, std.mem.count(u8, own.raw, "lt-svc") + std.mem.count(u8, own.raw, "lt-Svc"));

    var none = try record(.{ .handler = handler, .server_name = null }, wire);
    defer none.deinit();
    try testing.expectEqual(null, none.responses[0].header("alt-svc"));
}

test "requireNoEarlyData: 425 for early data and for any Early-Data header, otherwise the handler goes on" {
    const Case = struct { early: bool, field: []const u8, status: u16 };
    for ([_]Case{
        .{ .early = false, .field = "", .status = 200 },
        .{ .early = true, .field = "", .status = 425 },
        .{ .early = false, .field = "Early-Data: 1\r\n", .status = 425 },
        // RFC 8470 section 5.1: invalid and repeated instances count as one "1".
        .{ .early = false, .field = "early-data: 0\r\n", .status = 425 },
        .{ .early = false, .field = "Early-Data:\r\n", .status = 425 },
        .{ .early = false, .field = "Early-Data: 1\r\nEarly-Data: 1\r\n", .status = 425 },
    }) |case| {
        var wire: [128]u8 = undefined;
        var rec = try record(.{ .handler = handler, .server_name = null, .early_data = case.early }, try std.mem.print(&wire, "GET /guard HTTP/1.1\r\nHost: t\r\n{s}\r\n", .{case.field}));
        defer rec.deinit();
        const res = try rec.only();
        try testing.expectEqual(case.status, res.status);
        try testing.expectEqualStrings(if (case.status == 200) "ran" else "Too Early\n", res.body);
    }
}

// ── the socket server: bind, and real h1 and h2 round trips ─────────────────

test "bind: an alt_svc that cannot be a field value is InvalidOptions" {
    for ([_][]const u8{ "", "h3=\":443\"\r\n", "a\rb", "a\nb", "a\x00b", "a\x01b" }) |value| {
        var server = Server.init(testing.io, testing.allocator, .{ .handler = handler, .alt_svc = value });
        defer server.deinit();
        try testing.expectError(error.InvalidOptions, server.bind());
    }
}

const kv = tlsserver.testKeyVector("p256-pkcs8");

fn noTicket(_: ?*anyopaque, _: []const u8, _: i64) bool {
    return false;
}

/// A handshake that is open for the first `left` requests asked about.
const Gate = struct {
    left: usize,
    asked: usize = 0,

    fn early(g: *Gate) Server.StreamOptions.Early {
        return .{ .ctx = g, .pending = pending };
    }

    fn pending(ctx: ?*anyopaque) bool {
        const g: *Gate = @ptrCast(@alignCast(ctx.?));
        g.asked += 1;
        if (g.left == 0) return false;
        g.left -= 1;
        return true;
    }
};

test "early: h1 marks the requests read while the handshake is open, one question a request, and none after" {
    var gate: Gate = .{ .left = 2 };
    var rec = try record(.{ .handler = handler, .server_name = null, .early = gate.early() }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /guard HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET /guard HTTP/1.1\r\nHost: t\r\n\r\n" ++
        "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expectEqual(4, rec.responses.len);
    try testing.expectEqual(4, gate.asked);
    // Early and unguarded: served, and the handler saw the mark.
    try testing.expectEqual(200, rec.responses[0].status);
    try testing.expectEqualStrings("1", rec.responses[0].header("x-early").?);
    // Early and guarded: 425, the handler's body never written.
    try testing.expectEqual(425, rec.responses[1].status);
    try testing.expectEqualStrings("Too Early\n", rec.responses[1].body);
    // The same request once the handshake is complete: the client's retry passes.
    try testing.expectEqual(200, rec.responses[2].status);
    try testing.expectEqual(null, rec.responses[2].header("x-early"));
    try testing.expectEqual(null, rec.responses[3].header("x-early"));
}

test "early: without a probe nothing is marked; the fixed mark still marks every request" {
    var rec = try record(.{ .handler = handler, .server_name = null }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    defer rec.deinit();
    try testing.expectEqual(null, rec.responses[0].header("x-early"));
    // `early_data` set and a probe that says the handshake is complete: marked.
    var gate: Gate = .{ .left = 0 };
    var both = try record(.{ .handler = handler, .server_name = null, .early_data = true, .early = gate.early() }, "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
    defer both.deinit();
    try testing.expectEqualStrings("1", both.responses[0].header("x-early").?);
}

test "bind: a TLS config that takes 0-RTT binds, and a connection keeps its early data setting" {
    if (!Server.tls_enabled) return error.SkipZigTest;
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(testing.allocator);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(1);
    const early: tlsserver.server.EarlyData = .{ .replay = .{ .admit = noTicket } };
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .early_data = &early };
    const session = try tls_listener.Session.create(testing.allocator, testing.io, .{ .config = &cfg });
    defer session.destroy();
    try testing.expectEqual(@as(?*const tlsserver.server.EarlyData, &early), session.cfg.early_data);
    var server = Server.init(testing.io, testing.allocator, .{ .handler = handler, .tls = .{ .config = &cfg } });
    defer server.deinit();
    server.bind() catch |err| switch (err) {
        error.InvalidOptions => return err,
        else => return testkit.loopbackSkip("loopback bind failed ({t})", .{err}),
    };
}

const tls_listener = @import("tls_listener.zig");
const tlsresume = @import("tlsresume");
const vectors = tlsserver.test_interop_vectors;

fn vectorClock(_: ?*anyopaque) i64 {
    return vectors.clock_ms;
}

/// The server of `tlsserver`'s recording `name`, as this listener's session:
/// the recorded certificate, suites, ticket key, clock and randomness, and
/// the client's recorded octets to read.
const Recorded = struct {
    key: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey,
    chain: [1][]const u8,
    ck: tlsserver.server.CertifiedKey,
    suites: [8]tlsserver.record.CipherSuite,
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: tlsserver.server.Tickets,
    early: tlsserver.server.EarlyData,
    /// `Config.random` must name one; the session never draws from it.
    prng: std.Random.DefaultPrng,
    cfg: tlsserver.Config,
    in_mem: []u8,
    raw_in: std.Io.Reader,
    /// What the recorded server sent.
    server: []const u8,
    out_mem: [64 * 1024]u8,
    /// The transport's writer: a flush moves its buffer to `sent`, as a
    /// socket's does (the session seals its records into that buffer).
    raw_out: std.Io.Writer,
    sent: std.ArrayList(u8),
    gpa: std.mem.Allocator,
    read_buf: [4096]u8,
    write_buf: [4096]u8,
    session: *tls_listener.Session,

    fn case(comptime name: []const u8) vectors.Case {
        for (vectors.cases) |c| {
            if (std.mem.eql(u8, c.name, name)) return c;
        }
        @compileError("no recording " ++ name);
    }

    fn create(gpa: std.mem.Allocator, comptime name: []const u8, strikes: *tlsresume.replay.StrikeRegister) !*Recorded {
        const v = comptime case(name);
        const r = try gpa.create(Recorded);
        errdefer gpa.destroy(r);
        try r.configure(v, strikes);
        r.in_mem = try gpa.alloc(u8, @max(v.client.len, tlsserver.record.max_record_len));
        errdefer gpa.free(r.in_mem);
        @memcpy(r.in_mem[0..v.client.len], v.client);
        r.raw_in = .fixed(r.in_mem[0..v.client.len]);
        r.raw_in.buffer = r.in_mem;
        r.server = v.server;
        r.gpa = gpa;
        r.sent = .empty;
        r.raw_out = .{ .vtable = &.{ .drain = drainSent }, .buffer = &r.out_mem };
        r.session = try tls_listener.Session.create(gpa, testing.io, .{ .config = &r.cfg });
        // The recorded server's randomness in place of the one seeded from the OS.
        r.session.csprng = .init(@splat(v.seed));
        r.session.cfg.random = r.session.csprng.random();
        return r;
    }

    /// The recorded server's TLS configuration alone, in `r.cfg` (it points
    /// into `r`): what a socket server needs of the recording.
    fn configure(r: *Recorded, comptime v: vectors.Case, strikes: *tlsresume.replay.StrikeRegister) !void {
        const fx = tlsserver.test_fixtures;
        r.key = try .fromBytes(fx.p256_scalar);
        r.chain = .{&fx.p256_cert};
        r.ck = .{ .chain = &r.chain, .key = .{ .ecdsa_p256 = &r.key } };
        for (v.suites, 0..) |s, i| r.suites[i] = @fromBackingInt(s);
        r.ring = .init();
        r.ring.rotate(1, &vectors.stek_key, @divFloor(vectors.clock_ms, 1000));
        r.stek = .{ .ring = &r.ring };
        r.tickets = .{ .ticketer = r.stek.ticketer(), .clock = .{ .now_ms = vectorClock } };
        r.early = .{ .max_size = vectors.max_early_data, .replay = tlsserver.server.strikeRegisterGuard(strikes) };
        r.prng = .init(0);
        r.cfg = .{
            .certificate = .{ .fixed = &r.ck },
            .cipher_suites = r.suites[0..v.suites.len],
            .groups = v.groups,
            .alpn_protocols = v.alpn,
            .random = r.prng.random(),
            .tickets = &r.tickets,
            .early_data = &r.early,
        };
    }

    fn drainSent(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const r: *Recorded = @fieldParentPtr("raw_out", w);
        r.sent.appendSlice(r.gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            r.sent.appendSlice(r.gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| r.sent.appendSlice(r.gpa, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    fn destroy(r: *Recorded, gpa: std.mem.Allocator) void {
        r.session.destroy();
        r.sent.deinit(gpa);
        gpa.free(r.in_mem);
        gpa.destroy(r);
    }
};

test "TLS listener over a recorded 0-RTT session: the handshake returns before the client's Finished, the early octets are read and answered, and the mark ends with the Finished" {
    if (!Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var strikes: tlsresume.replay.StrikeRegister = .init(gpa, 4, 3600 * 1000);
    defer strikes.deinit();
    const r = try Recorded.create(gpa, "early", &strikes);
    defer r.destroy(gpa);
    const s = r.session;

    _ = try s.handshake(&r.raw_in, &r.raw_out, &r.read_buf, &r.write_buf);
    const probe = s.early();
    // The replay is the recorded handshake: what went out so far is what
    // OpenSSL's peer sent first, octet for octet, in whole records, from the
    // ServerHello into the protected flight.
    try testing.expect(std.mem.startsWith(u8, r.server, r.sent.items));
    var at: usize = 0;
    var protected: usize = 0;
    while (at != r.sent.items.len) {
        try testing.expect(at + 5 <= r.sent.items.len);
        if (at == 0) try testing.expectEqual(@as(u8, 0x16), r.sent.items[0]);
        if (r.sent.items[at] == 0x17) protected += 1;
        at += 5 + std.mem.readInt(u16, r.sent.items[at + 3 ..][0..2], .big);
        try testing.expect(at <= r.sent.items.len);
    }
    try testing.expect(protected != 0);
    try testing.expect(!s.conn.server.isConnected());
    try testing.expect(s.conn.server.inEarlyData());
    try testing.expect(probe.pending(probe.ctx));

    // What OpenSSL sent as early data, read while the handshake is open.
    const in = &s.app_in.reader;
    try testing.expectEqualStrings("ping\n", try in.takeDelimiterInclusive('\n'));
    try testing.expect(probe.pending(probe.ctx));
    // The answer goes out ahead of the client's Finished.
    const before = r.sent.items.len;
    try s.app_out.writer.writeAll("pong\n");
    try s.app_out.writer.flush();
    try testing.expect(r.sent.items.len > before);
    try testing.expect(probe.pending(probe.ctx));

    // The next read takes the client's EndOfEarlyData and Finished, then its
    // close_notify: from the Finished on nothing is early.
    try testing.expectError(error.EndOfStream, in.takeByte());
    try testing.expect(s.conn.server.isConnected());
    try testing.expect(s.conn.server.earlyDataAccepted());
    try testing.expect(!probe.pending(probe.ctx));

    // The same ClientHello again, as a recording replayed by somebody else:
    // the ticket has carried early data once, so none is taken now.
    const again = try Recorded.create(gpa, "early", &strikes);
    defer again.destroy(gpa);
    if (again.session.handshake(&again.raw_in, &again.raw_out, &again.read_buf, &again.write_buf)) |_| {
        try testing.expect(!again.session.conn.server.inEarlyData());
    } else |_| {}
    try testing.expect(!again.session.conn.server.earlyDataAccepted());
}

test "TLS listener over a recorded session without early data: nothing is early once the handshake returned" {
    if (!Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var strikes: tlsresume.replay.StrikeRegister = .init(gpa, 4, 3600 * 1000);
    defer strikes.deinit();
    const r = try Recorded.create(gpa, "early-new", &strikes);
    defer r.destroy(gpa);
    _ = try r.session.handshake(&r.raw_in, &r.raw_out, &r.read_buf, &r.write_buf);
    const probe = r.session.early();
    try testing.expect(r.session.conn.server.isConnected());
    try testing.expect(!probe.pending(probe.ctx));
    try testing.expectEqualStrings("ping\n", try r.session.app_in.reader.takeDelimiterInclusive('\n'));
}

/// A replay guard without a lock: it counts who is inside, and waits a
/// little for a second task to walk in.
const OneAtATime = struct {
    go: std.atomic.Value(bool) = .init(false),
    inside: std.atomic.Value(u32) = .init(0),
    overlaps: std.atomic.Value(u32) = .init(0),
    asked: std.atomic.Value(u32) = .init(0),
    /// By the ticket's first octet.
    seen: [8]bool = @splat(false),

    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const g: *OneAtATime = @ptrCast(@alignCast(ctx.?));
        const before = g.inside.fetchAdd(1, .seq_cst);
        if (before != 0) _ = g.overlaps.fetchAdd(1, .seq_cst);
        // Give the processor away, so that a task nothing keeps out gets in
        // on a machine with one processor too.
        for (0..200) |_| {
            if (g.inside.load(.seq_cst) > 1) break;
            std.Thread.yield() catch {};
        }
        _ = g.asked.fetchAdd(1, .seq_cst);
        const first = !g.seen[ticket[0]];
        g.seen[ticket[0]] = true;
        _ = g.inside.fetchSub(1, .seq_cst);
        return first and now_ms == 7;
    }

    fn task(g: *OneAtATime, guard: tlsserver.server.ReplayGuard, id: u8, admitted: *u32) void {
        while (!g.go.load(.seq_cst)) std.atomic.spinLoopHint();
        for (0..25) |_| {
            if (guard.admit(guard.ctx, &.{id}, 7)) admitted.* += 1;
        }
    }
};

test "ReplayLock: the guard behind it is asked by one task at a time, with the ticket and the time it was given, and its answer comes back" {
    if (!Server.tls_enabled) return error.SkipZigTest;
    var one: OneAtATime = .{};
    var lock: tls_listener.ReplayLock = .{ .io = testing.io, .inner = .{ .ctx = &one, .admit = OneAtATime.admit } };
    const guard = lock.guard();
    var admitted: [4]u32 = @splat(0);
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, OneAtATime.task, .{ &one, guard, @as(u8, @intCast(i)), &admitted[i] });
    one.go.store(true, .seq_cst);
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 100), one.asked.load(.seq_cst));
    try testing.expectEqual(@as(u32, 0), one.overlaps.load(.seq_cst));
    // Each task's ticket was new once: its first question, and no other.
    for (admitted) |n| try testing.expectEqual(@as(u32, 1), n);
    // The time goes through as given: this guard takes a new ticket at 7 only.
    try testing.expect(!guard.admit(guard.ctx, &.{5}, 8));
    try testing.expect(guard.admit(guard.ctx, &.{6}, 7));
    try testing.expectEqual(@as(u32, 102), one.asked.load(.seq_cst));
}

/// What the socket server's handler saw, and the client's early traffic
/// secret the server logged: written on the connection's task, read by the
/// test.
const OverSocket = struct {
    var served: std.atomic.Value(u32) = .init(0);
    var early_seen: std.atomic.Value(u32) = .init(0);
    var secret: [48]u8 = undefined;
    var secret_len: std.atomic.Value(usize) = .init(0);

    fn handle(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        if (req.early_data) _ = early_seen.fetchAdd(1, .seq_cst);
        _ = served.fetchAdd(1, .seq_cst);
        try rw.writeAll("ran");
    }

    fn log(_: ?*anyopaque, label: tlsserver.server.KeyLog.Label, _: *const [32]u8, s: []const u8) void {
        if (label != .CLIENT_EARLY_TRAFFIC_SECRET or s.len > secret.len) return;
        @memcpy(secret[0..s.len], s);
        secret_len.store(s.len, .seq_cst);
    }

    /// Until `v` is not zero, five seconds at most.
    fn wait(io: std.Io, v: anytype) !void {
        for (0..5000) |_| {
            if (v.load(.seq_cst) != 0) return;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }

    /// `data` as the first record a TLS 1.3 client sends under `secret`
    /// (TLS_AES_256_GCM_SHA384: RFC 8446 sections 5.2, 5.3 and 7.3).
    fn seal(out: []u8, data: []const u8) []u8 {
        const Hkdf = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
        const Aead = std.crypto.aead.aes_gcm.Aes256Gcm;
        const key = std.crypto.tls.hkdfExpandLabel(Hkdf, secret, "key", "", Aead.key_length);
        const iv = std.crypto.tls.hkdfExpandLabel(Hkdf, secret, "iv", "", Aead.nonce_length);
        const n = data.len + 1 + Aead.tag_length;
        out[0..5].* = .{ 0x17, 0x03, 0x03, @intCast(n >> 8), @intCast(n & 0xff) };
        var inner: [256]u8 = undefined;
        @memcpy(inner[0..data.len], data);
        inner[data.len] = 0x17; // the content type, application data
        var tag: [Aead.tag_length]u8 = undefined;
        // Sequence number 0: the nonce is the IV itself.
        Aead.encrypt(out[5..][0 .. data.len + 1], &tag, inner[0 .. data.len + 1], out[0..5], iv, key);
        @memcpy(out[5 + data.len + 1 ..][0..tag.len], &tag);
        return out[0 .. 5 + n];
    }
};

test "socket server over TLS: a request sent as early data on a real connection reaches the handler marked, with no Finished from the client at all" {
    if (!Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The recorded server's ticket key and clock: the ticket in OpenSSL's
    // recorded ClientHello opens here, and its early data is taken. The
    // server's own randomness is fresh, which the client's early keys do not
    // depend on (they come from the ticket's secret and the ClientHello).
    const v = comptime Recorded.case("early");
    // A second run in one process starts from nothing.
    OverSocket.served.store(0, .seq_cst);
    OverSocket.early_seen.store(0, .seq_cst);
    OverSocket.secret_len.store(0, .seq_cst);
    var strikes: tlsresume.replay.StrikeRegister = .init(gpa, 4, 3600 * 1000);
    defer strikes.deinit();
    const r = try gpa.create(Recorded);
    defer gpa.destroy(r);
    try r.configure(v, &strikes);
    var lock: tls_listener.ReplayLock = .{ .io = io, .inner = r.early.replay };
    r.early.replay = lock.guard();
    r.cfg.key_log = .{ .log = OverSocket.log };

    var server = Server.init(io, gpa, .{ .handler = OverSocket.handle, .tls = .{ .config = &r.cfg } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer t.join();
    defer server.shutdown();

    const stream = server.boundAddress().connect(io, .{ .mode = .stream }) catch |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var wbuf: [2048]u8 = undefined;
    var w = stream.writer(io, &wbuf);

    // The recording up to its first protected record: the ClientHello (and
    // the ChangeCipherSpec of the compatibility mode).
    var hello_end: usize = 0;
    while (v.client[hello_end] != 0x17) hello_end += 5 + std.mem.readInt(u16, v.client[hello_end + 3 ..][0..2], .big);
    try w.interface.writeAll(v.client[0..hello_end]);
    try w.interface.flush();
    try OverSocket.wait(io, &OverSocket.secret_len);
    try testing.expectEqual(@as(usize, 48), OverSocket.secret_len.load(.seq_cst));

    // A request of our own in place of OpenSSL's early "ping".
    var rec_buf: [320]u8 = undefined;
    try w.interface.writeAll(OverSocket.seal(&rec_buf, "GET / HTTP/1.1\r\nHost: t\r\n\r\n"));
    try w.interface.flush();
    try OverSocket.wait(io, &OverSocket.served);
    try testing.expectEqual(@as(u32, 1), OverSocket.served.load(.seq_cst));
    try testing.expectEqual(@as(u32, 1), OverSocket.early_seen.load(.seq_cst));
}

fn roundTrips(h2: bool) !void {
    if (!Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(2);
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random(), .alpn_protocols = &.{ "h2", "http/1.1" } };
    var server = Server.init(io, gpa, .{ .handler = handler, .alt_svc = alt, .tls = .{ .config = &cfg } });
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *Server) void {
            s.serve() catch {};
        }
    }.run, .{&server});
    defer t.join();
    defer server.shutdown();
    var client = Client.init(io, gpa, .{
        .tls = .{ .verify = .insecure_no_verify },
        .http2 = if (h2) .alpn() else null,
        .connect_timeout_ms = 3000,
        .total_timeout_ms = 10000,
    });
    defer client.deinit();

    const Case = struct { path: []const u8, early: bool = false, status: u16 = 200, alt_svc: ?[]const u8 = alt, body: []const u8 = "ran" };
    for ([_]Case{
        .{ .path = "/" },
        .{ .path = "/own", .alt_svc = "clear" },
        .{ .path = "/421", .status = 421, .alt_svc = null },
        .{ .path = "/guard" },
        .{ .path = "/guard", .early = true, .status = 425, .body = "Too Early\n" },
    }, 0..) |case, i| {
        var url_buf: [64]u8 = undefined;
        const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}{s}", .{ server.boundAddress().getPort(), case.path });
        var res = try client.request(.get, url, .{ .headers = if (case.early) &.{.{ .name = "Early-Data", .value = "1" }} else &.{} });
        defer res.deinit();
        try testing.expectEqual(if (h2) Client.Proto.http2 else Client.Proto.http1_1, res.proto());
        try testing.expectEqual(case.status, res.status);
        try testing.expectEqualStrings(if (h2) "h2" else "h1", res.header("x-protocol").?);
        if (!h2) try testing.expectEqual(4096, res.reader().buffer.len);
        if (h2) {
            // Client streams 1, 3, 5 ... on the one connection.
            try testing.expectEqual(@as(u64, 2 * i + 1), try std.fmt.parseInt(u64, res.header("x-stream").?, 10));
        } else try testing.expectEqual(null, res.header("x-stream"));
        if (case.alt_svc) |want| {
            try testing.expectEqualStrings(want, res.header("alt-svc").?);
        } else try testing.expectEqual(null, res.header("alt-svc"));
        const body = try res.readAllAlloc(gpa, 64);
        defer gpa.free(body);
        try testing.expectEqualStrings(case.body, body);
    }
}

test "round trip over HTTP/1.1: protocol, no stream id, alt_svc, 425" {
    try roundTrips(false);
}

test "round trip over HTTP/2: protocol, stream ids, alt_svc, 425" {
    try roundTrips(true);
}

// ── Client.synthetic with a streamed body ───────────────────────────────────

/// Hands out `data` one octet per call, then ends -- or fails at `fail_at`.
const Source = struct {
    data: []const u8,
    at: usize = 0,
    fail_at: ?usize = null,
    closes: u32 = 0,
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const s: *Source = @alignCast(@fieldParentPtr("reader", r));
        if (s.fail_at) |n| if (s.at == n) return error.ReadFailed;
        if (s.at == s.data.len) return error.EndOfStream;
        if (limit.toInt()) |n| if (n == 0) return 0;
        try w.writeByte(s.data[s.at]);
        s.at += 1;
        return 1;
    }

    fn close(ctx: ?*anyopaque) void {
        const s: *Source = @ptrCast(@alignCast(ctx.?));
        s.closes += 1;
    }

    fn trailerAt(_: ?*anyopaque, index: usize) ?http.Header {
        const all = [_]http.Header{
            .{ .name = "x-other", .value = "1" },
            .{ .name = "X-Sum", .value = "7" },
            .{ .name = "x-sum", .value = "8" },
        };
        return if (index < all.len) all[index] else null;
    }

    fn body(s: *Source, length: ?u64) Client.SyntheticBody {
        return .{ .reader = &s.reader, .length = length, .ctx = s, .close = close, .trailer_at = trailerAt };
    }
};

fn testClient(options: Client.Options) Client {
    return .init(testing.io, testing.allocator, options);
}

fn expectBody(res: *Client.Response, want: []const u8) !void {
    const got = try res.readAllAlloc(testing.allocator, 1 << 20);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "synthetic stream: one octet at a time, known and unknown length, trailers after the end, one close" {
    var client = testClient(.{});
    defer client.deinit();
    const text = "streamed body over several reads";
    for ([_]?u64{ text.len, null }) |length| {
        var source: Source = .{ .data = text };
        {
            var res = try client.synthetic(.{ .stream = source.body(length), .body = "ignored" });
            defer res.deinit();
            try testing.expectEqual(length, res.head.content_length);
            try testing.expectEqual(null, res.trailer("x-sum"));
            try testing.expectEqual(0, source.at); // nothing read up front
            try expectBody(&res, text);
            try testing.expectEqualStrings("7", res.trailer("x-sum").?);
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            const all = try res.trailersAlloc(arena.allocator());
            try testing.expectEqual(3, all.len);
            for (all, [_][]const u8{ "1", "7", "8" }) |f, value| try testing.expectEqualStrings(value, f.value);
            try testing.expectEqual(0, source.closes);
        }
        try testing.expectEqual(1, source.closes);
    }
}

test "synthetic stream: its reader reaches as far as a framed response's" {
    var client = testClient(.{});
    defer client.deinit();
    var source: Source = .{ .data = "abc" };
    var res = try client.synthetic(.{ .stream = source.body(null) });
    defer res.deinit();
    try testing.expectEqual(4096, res.reader().buffer.len);
}

test "synthetic stream: length bounds the read, a short source and a failing one are ReadFailed, abandoned closes once" {
    var client = testClient(.{});
    defer client.deinit();

    var long: Source = .{ .data = "abcdef" };
    {
        var res = try client.synthetic(.{ .stream = long.body(3) });
        defer res.deinit();
        try expectBody(&res, "abc");
        try testing.expectEqual(3, long.at);
        try testing.expectEqualStrings("7", res.trailer("x-sum").?);
    }
    try testing.expectEqual(1, long.closes);

    var zero: Source = .{ .data = "abc" };
    {
        var res = try client.synthetic(.{ .stream = zero.body(0) });
        defer res.deinit();
        try expectBody(&res, "");
        try testing.expectEqual(0, zero.at);
    }

    for ([_]Source{ .{ .data = "abc" }, .{ .data = "abcdef", .fail_at = 3 } }) |start| {
        var source = start;
        {
            var res = try client.synthetic(.{ .stream = source.body(5) });
            defer res.deinit();
            try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
            try testing.expectEqual(error.ReadFailed, res.readFailure());
            try testing.expectEqual(null, res.trailer("x-sum"));
        }
        try testing.expectEqual(1, source.closes);
    }

    var failing: Source = .{ .data = "abcdef", .fail_at = 3 };
    {
        var res = try client.synthetic(.{ .stream = failing.body(null) });
        defer res.deinit();
        try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
    }
    try testing.expectEqual(1, failing.closes);

    var big: Source = .{ .data = "0123456789" };
    {
        var res = try client.synthetic(.{ .stream = big.body(null) });
        defer res.deinit();
        try testing.expectError(error.BodyTooLarge, res.readAllAlloc(testing.allocator, 4));
    }
    try testing.expectEqual(1, big.closes);

    var abandoned: Source = .{ .data = "abcdef" };
    {
        var res = try client.synthetic(.{ .stream = abandoned.body(null) });
        res.deinit();
    }
    try testing.expectEqual(1, abandoned.closes);
}

test "synthetic stream: a source that writes all it may is cut at the length, and wins over `body`" {
    var client = testClient(.{});
    defer client.deinit();
    var bulk: std.Io.Reader = .fixed("abcdefgh");
    {
        var res = try client.synthetic(.{ .stream = .{ .reader = &bulk, .length = 3 } });
        defer res.deinit();
        try expectBody(&res, "abc");
        try testing.expectEqualStrings("defgh", bulk.buffered());
    }
    // `body` is ignored, also one longer than the buffer the stream gets.
    var source: Source = .{ .data = "xyz" };
    var res = try client.synthetic(.{ .body = &@as([8192]u8, @splat('b')), .stream = source.body(3) });
    defer res.deinit();
    try expectBody(&res, "xyz");
}

test "synthetic decompress: a response with no body gets no decoder" {
    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    const headers: []const http.Header = &.{.{ .name = "Content-Encoding", .value = "gzip" }};
    for ([_]u16{ 204, 200 }) |status| {
        var res = try client.synthetic(.{ .status = status, .headers = headers, .decompress = true });
        defer res.deinit();
        try testing.expect(!res.uncompressed);
        try expectBody(&res, "");
    }
    // A 204 has no body whatever the stream it was given says.
    var source: Source = .{ .data = "abc" };
    var res = try client.synthetic(.{ .status = 204, .headers = headers, .stream = source.body(3), .decompress = true });
    defer res.deinit();
    try testing.expect(!res.uncompressed);
    try expectBody(&res, "");
}

test "synthetic: a 101 hands no connection over, a socket being what it does not have" {
    var client = testClient(.{});
    defer client.deinit();
    var res = try client.synthetic(.{ .status = 101 });
    defer res.deinit();
    try testing.expectEqual(101, res.status);
    try testing.expectEqual(null, res.upgraded());
}

test "synthetic stream: the head's Content-Length frames the stream" {
    var client = testClient(.{});
    defer client.deinit();
    const ten: []const http.Header = &.{.{ .name = "content-length", .value = "10" }};

    var short: Source = .{ .data = "abcd" };
    {
        var res = try client.synthetic(.{ .headers = ten, .stream = short.body(null) });
        defer res.deinit();
        try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
    }
    var long: Source = .{ .data = "0123456789abc" };
    {
        var res = try client.synthetic(.{ .headers = ten, .stream = long.body(null) });
        defer res.deinit();
        try expectBody(&res, "0123456789");
        try testing.expectEqual(10, long.at);
    }
    var agreeing: Source = .{ .data = "0123456789" };
    {
        var res = try client.synthetic(.{ .headers = ten, .stream = agreeing.body(10) });
        defer res.deinit();
        try expectBody(&res, "0123456789");
    }
    const two: []const http.Header = &.{ ten[0], .{ .name = "Content-Length", .value = "11" } };
    const junk: []const http.Header = &.{.{ .name = "Content-Length", .value = "+10" }};
    for ([_]struct { headers: []const http.Header, length: ?u64 }{
        .{ .headers = ten, .length = 20 },
        .{ .headers = ten, .length = 9 },
        .{ .headers = two, .length = null },
        .{ .headers = junk, .length = null },
    }) |case| {
        var source: Source = .{ .data = "abc" };
        try testing.expectError(error.InvalidHeader, client.synthetic(.{ .headers = case.headers, .stream = source.body(case.length) }));
        try testing.expectEqual(1, source.closes);
    }
    // A 204 or 304 announces nothing about the stream.
    for ([_]u16{ 204, 304 }) |status| {
        var source: Source = .{ .data = "abc" };
        var res = try client.synthetic(.{ .status = status, .headers = ten, .stream = source.body(3) });
        defer res.deinit();
        try expectBody(&res, "");
    }
    // Beside `Transfer-Encoding: chunked` the header counts for nothing.
    var chunked: Source = .{ .data = "abc" };
    var res = try client.synthetic(.{ .headers = &.{ .{ .name = "Transfer-Encoding", .value = "chunked" }, ten[0] }, .stream = chunked.body(null) });
    defer res.deinit();
    try expectBody(&res, "abc");
    // There `length` alone frames the stream.
    var framed: Source = .{ .data = "abcdef" };
    var cut = try client.synthetic(.{ .headers = &.{ .{ .name = "Transfer-Encoding", .value = "chunked" }, ten[0] }, .stream = framed.body(3) });
    defer cut.deinit();
    try expectBody(&cut, "abc");
}

test "synthetic decompress: a Content-Length of 0 leaves nothing to decode" {
    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    var source: Source = .{ .data = "" };
    var res = try client.synthetic(.{ .headers = &.{
        .{ .name = "Content-Encoding", .value = "gzip" },
        .{ .name = "Content-Length", .value = "0" },
    }, .stream = source.body(null), .decompress = true });
    defer res.deinit();
    try testing.expect(!res.uncompressed);
    try expectBody(&res, "");
}

test "synthetic decompress: a Content-Length counts the encoded octets" {
    const text = "abcdefgh";
    const gz = try gzipOf(testing.allocator, text);
    defer testing.allocator.free(gz);
    var len_buf: [8]u8 = undefined;
    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    for ([_]usize{ gz.len, gz.len - 1 }) |announced| {
        var source: Source = .{ .data = gz };
        var res = try client.synthetic(.{ .headers = &.{
            .{ .name = "Content-Encoding", .value = "gzip" },
            .{ .name = "Content-Length", .value = try std.mem.print(&len_buf, "{d}", .{announced}) },
        }, .stream = source.body(null), .decompress = true });
        defer res.deinit();
        if (announced == gz.len) try expectBody(&res, text) else try testing.expectError(error.CorruptGzip, res.readAllAlloc(testing.allocator, 100));
    }
}

/// Fails once, then says it has ended.
const FailOnce = struct {
    failed: bool = false,
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(r: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const f: *FailOnce = @alignCast(@fieldParentPtr("reader", r));
        if (f.failed) return error.EndOfStream;
        f.failed = true;
        return error.ReadFailed;
    }
};

test "synthetic stream: a failure stays a failure" {
    var client = testClient(.{});
    defer client.deinit();
    for ([_]?u64{ null, 5 }) |length| {
        var source: FailOnce = .{};
        var res = try client.synthetic(.{ .stream = .{ .reader = &source.reader, .length = length, .trailer_at = Source.trailerAt } });
        defer res.deinit();
        try testing.expectError(error.ReadFailed, res.reader().takeByte());
        try testing.expectError(error.ReadFailed, res.reader().takeByte());
        try testing.expectEqual(null, res.trailer("x-sum"));
    }
    // So does a short body, asked again.
    var short: Source = .{ .data = "ab" };
    var res = try client.synthetic(.{ .stream = short.body(5) });
    defer res.deinit();
    try testing.expectError(error.ReadFailed, res.readAllAlloc(testing.allocator, 100));
    short.data = "abcde";
    try testing.expectError(error.ReadFailed, res.reader().takeByte());
}

const HeadAnswer = struct {
    source: Source = .{ .data = "" },
    gzip: bool = false,

    fn roundTrip(ctx: ?*anyopaque, c: *Client, _: Client.RoundTripRequest) Client.Error!Client.Response {
        const h: *HeadAnswer = @ptrCast(@alignCast(ctx.?));
        return c.synthetic(.{ .headers = &.{
            .{ .name = "Content-Length", .value = "10" },
            .{ .name = "Content-Encoding", .value = if (h.gzip) "gzip" else "identity" },
        }, .stream = h.source.body(null), .decompress = true });
    }
};

test "synthetic stream: the answer to a HEAD over a round tripper has no body" {
    for ([_]bool{ false, true }) |compressed| {
        var h: HeadAnswer = .{ .gzip = compressed };
        var client = testClient(.{ .round_tripper = .{ .ctx = &h, .round_trip = HeadAnswer.roundTrip }, .decompress = .gzip(100) });
        defer client.deinit();
        {
            var res = try client.request(.head, "http://example.test/", .{});
            defer res.deinit();
            try expectBody(&res, "");
            try testing.expect(!res.uncompressed);
            try testing.expectEqualStrings("10", res.header("content-length").?);
            try testing.expectEqual(null, res.trailer("x-sum"));
        }
        try testing.expectEqual(1, h.source.closes);
    }
}

test "synthetic stream: no body for 204, and close still runs once" {
    var client = testClient(.{});
    defer client.deinit();
    var source: Source = .{ .data = "abc" };
    {
        var res = try client.synthetic(.{ .status = 204, .stream = source.body(3) });
        defer res.deinit();
        try expectBody(&res, "");
        try testing.expectEqual(null, res.head.content_length);
        try testing.expectEqual(null, res.trailer("x-sum"));
    }
    try testing.expectEqual(0, source.at);
    try testing.expectEqual(1, source.closes);
}

test "synthetic stream: close runs once when synthetic itself fails" {
    var client = testClient(.{});
    defer client.deinit();
    var source: Source = .{ .data = "abc" };
    try testing.expectError(error.InvalidHeader, client.synthetic(.{ .headers = &.{.{ .name = "a b", .value = "1" }}, .stream = source.body(3) }));
    try testing.expectEqual(1, source.closes);
}

fn allocationRun(gpa: std.mem.Allocator, gz: []const u8) !void {
    var client: Client = .init(testing.io, gpa, .{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    var source: Source = .{ .data = gz };
    errdefer std.debug.assert(source.closes == 1);
    {
        var res = try client.synthetic(.{ .headers = &.{.{ .name = "Content-Encoding", .value = "gzip" }}, .stream = source.body(gz.len), .decompress = true });
        defer res.deinit();
        const got = try res.readAllAlloc(gpa, 100);
        defer gpa.free(got);
        try testing.expectEqualStrings("zip me", got);
    }
    try testing.expectEqual(1, source.closes);
}

fn gzipOf(gpa: std.mem.Allocator, text: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = try .initCapacity(gpa, 64);
    errdefer out.deinit();
    const window = try gpa.alloc(u8, flate.max_window_len);
    defer gpa.free(window);
    const c = try gpa.create(flate.Compress);
    defer gpa.destroy(c);
    c.* = try flate.Compress.init(&out.writer, window, .gzip, .default);
    try c.writer.writeAll(text);
    try c.finish();
    return out.toOwnedSlice();
}

test "synthetic stream: every allocation may fail, and close still runs once" {
    const gz = try gzipOf(testing.allocator, "zip me");
    defer testing.allocator.free(gz);
    try testing.checkAllAllocationFailures(testing.allocator, allocationRun, .{gz});
}

test "synthetic decompress: decodes as a real response does, only when asked, under the client's cap" {
    const text = "abcdefgh";
    const gz = try gzipOf(testing.allocator, text);
    defer testing.allocator.free(gz);
    const headers: []const http.Header = &.{.{ .name = "Content-Encoding", .value = "gzip" }};

    var client = testClient(.{ .decompress = .gzip(1 << 20) });
    defer client.deinit();
    for ([_]bool{ false, true }) |streamed| {
        var source: Source = .{ .data = gz };
        var res = try client.synthetic(.{ .headers = headers, .body = if (streamed) "" else gz, .stream = if (streamed) source.body(null) else null, .decompress = true });
        defer res.deinit();
        try testing.expect(res.uncompressed);
        try testing.expectEqual(null, res.header("content-encoding"));
        try expectBody(&res, text);
        if (streamed) try testing.expectEqualStrings("7", res.trailer("x-sum").?);
    }
    {
        var res = try client.synthetic(.{ .headers = headers, .body = gz }); // not asked
        defer res.deinit();
        try testing.expect(!res.uncompressed);
        try expectBody(&res, gz);
    }
    var off = testClient(.{});
    defer off.deinit();
    {
        var res = try off.synthetic(.{ .headers = headers, .body = gz, .decompress = true });
        defer res.deinit();
        try testing.expect(!res.uncompressed);
    }
    var capped = testClient(.{ .decompress = .gzip(4) });
    defer capped.deinit();
    {
        var source: Source = .{ .data = gz };
        var res = try capped.synthetic(.{ .headers = headers, .stream = source.body(null), .decompress = true });
        defer res.deinit();
        try testing.expectError(error.BodyTooLarge, res.readAllAlloc(testing.allocator, 100));
    }
}

const Redirecting = struct {
    first: Source = .{ .data = "moved" },
    second: Source = .{ .data = "here" },

    fn roundTrip(ctx: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
        const r: *Redirecting = @ptrCast(@alignCast(ctx.?));
        if (std.mem.eql(u8, req.url.path, "/a"))
            return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/b" }}, .stream = r.first.body(5) });
        return c.synthetic(.{ .stream = r.second.body(4) });
    }
};

test "synthetic stream: a followed redirect closes the body it leaves behind, once" {
    var r: Redirecting = .{};
    var client = testClient(.{ .round_tripper = .{ .ctx = &r, .round_trip = Redirecting.roundTrip } });
    defer client.deinit();
    {
        var res = try client.request(.get, "http://origin.test/a", .{});
        defer res.deinit();
        try testing.expectEqual(1, r.first.closes);
        try testing.expectEqual(0, r.first.at);
        try expectBody(&res, "here");
    }
    try testing.expectEqual(1, r.second.closes);
}

test "synthetic stream: with wipe_buffers every block, the body's buffers included, is zero when freed" {
    const gz = try gzipOf(testing.allocator, "secret-token");
    defer testing.allocator.free(gz);
    for ([_]bool{ true, false }) |wipe| {
        var spy: testkit.WipeSpy = .{ .child = testing.allocator };
        {
            var client: Client = .init(testing.io, spy.allocator(), .{ .wipe_buffers = wipe, .decompress = .gzip(100) });
            defer client.deinit();
            for ([_]bool{ false, true }) |decode| {
                var source: Source = .{ .data = if (decode) gz else "secret-token" };
                var res = try client.synthetic(.{ .headers = if (decode) &.{.{ .name = "Content-Encoding", .value = "gzip" }} else &.{}, .stream = source.body(null), .decompress = decode });
                defer res.deinit();
                try expectBody(&res, "secret-token");
            }
        }
        if (wipe) try testing.expectEqual(0, spy.dirty_frees) else try testing.expect(spy.dirty_frees > 0);
    }
}
