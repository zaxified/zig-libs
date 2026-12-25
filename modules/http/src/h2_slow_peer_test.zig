// SPDX-License-Identifier: MIT

//! An upload over a shared HTTP/2 connection that is canceled while its server
//! takes the body slowly: only the upload ends. The socket is a real one, and
//! full, so that the write waits for a good part of it to be free.

const std = @import("std");
const testing = std.testing;
const net = std.Io.net;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const h2 = @import("h2.zig");
const h2_upstream = @import("h2_upstream.zig");
const h2_client = @import("h2_client.zig");
const Client = @import("Client.zig");
const Server = @import("Server.zig");
const turns = @import("h2_turns_test.zig");

const gpa = testing.allocator;

/// Speaks HTTP/2, over TLS or not, with windows larger than any socket buffer,
/// and answers every request that is whole with 200.
const Origin = struct {
    io: std.Io,
    tls: bool,
    pair: tlsserver.keys.CertKeyPair,
    ck: tlsserver.CertifiedKey,
    prng: std.Random.DefaultPrng,
    cfg: tlsserver.Config,
    listener: net.Server,
    tasks: std.Io.Group,
    /// Octets a second that it reads on its first connection: 0 none, `fast`
    /// all there are.
    rate: std.atomic.Value(u32),
    conns: std.atomic.Value(u32),
    resets: std.atomic.Value(u32),
    /// What came was not HTTP/2 any more.
    garbled: std.atomic.Value(bool),

    const fast = std.math.maxInt(u32);

    /// In place.
    fn start(o: *Origin, io: std.Io, tls: bool) !void {
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&o.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer o.pair.deinit(gpa);
        o.ck = o.pair.certifiedKey();
        o.prng = .init(0x93);
        o.cfg = .{ .certificate = .{ .fixed = &o.ck }, .random = o.prng.random(), .alpn_protocols = &.{"h2"} };
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        o.listener = any.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        errdefer o.listener.deinit(io);
        o.io = io;
        o.tls = tls;
        o.tasks = .init;
        o.rate = .init(fast);
        o.conns = .init(0);
        o.resets = .init(0);
        o.garbled = .init(false);
        try o.tasks.concurrent(io, accept, .{o});
    }

    fn stop(o: *Origin) void {
        o.tasks.cancel(o.io);
        o.listener.deinit(o.io);
        o.pair.deinit(gpa);
    }

    fn port(o: *const Origin) u16 {
        return o.listener.socket.address.getPort();
    }

    fn goFast(o: *Origin) void {
        o.rate.store(fast, .release);
    }

    fn accept(o: *Origin) std.Io.Cancelable!void {
        while (true) {
            const s = o.listener.accept(o.io) catch return;
            const first = o.conns.fetchAdd(1, .acq_rel) == 0;
            o.tasks.concurrent(o.io, serve, .{ o, s, first }) catch return s.close(o.io);
        }
    }

    fn serve(o: *Origin, s: net.Stream, first: bool) std.Io.Cancelable!void {
        defer s.close(o.io);
        o.talk(s, first) catch return;
    }

    fn talk(o: *Origin, s: net.Stream, first: bool) !void {
        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        defer gpa.free(in_buf);
        const out_buf = try gpa.alloc(u8, tlsserver.server.minOutputLen(&o.cfg, &o.ck));
        defer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var r = s.reader(o.io, in_buf);
        var w = s.writer(o.io, out_buf);
        var tls = tlsserver.Connection.init(&o.cfg, &r.interface, &w.interface, joiner);
        defer tls.deinit();
        if (o.tls) try tls.handshake();

        var conn: h2.Connection = .init(gpa, .server, .{ .settings = .{ .initial_window_size = 1 << 30 } });
        defer conn.deinit();
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        var events: std.ArrayList(h2.Event) = .empty;
        defer events.deinit(gpa);
        try conn.sendPreface(&wire);
        try conn.sendWindowUpdate(&wire, 0, 1 << 30);
        while (true) {
            if (wire.items.len != 0) if (o.tls) try tls.writeAll(wire.items) else {
                try w.interface.writeAll(wire.items);
                try w.interface.flush();
            };
            wire.clearRetainingCapacity();
            while (first and o.rate.load(.acquire) == 0) try o.io.sleep(.fromMilliseconds(1), .awake);
            const bytes = if (o.tls) (try tls.read()) orelse return else r.interface.peekGreedy(1) catch return;
            defer events.clearRetainingCapacity();
            defer for (events.items) |*ev| ev.deinit(gpa);
            conn.recv(bytes, &wire, &events) catch |err| {
                o.garbled.store(true, .release);
                return err;
            };
            if (!o.tls) r.interface.toss(bytes.len);
            for (events.items) |ev| {
                const id, const end = switch (ev) {
                    .headers => |h| .{ h.stream_id, h.end_stream },
                    .data => |x| .{ x.stream_id, x.end_stream },
                    .stream_reset => {
                        _ = o.resets.fetchAdd(1, .acq_rel);
                        continue;
                    },
                    else => continue,
                };
                if (end) try conn.sendHeaders(&wire, id, &.{.{ .name = ":status", .value = "200" }}, true);
            }
            const rate = o.rate.load(.acquire);
            if (first and rate != 0 and rate != fast) try o.io.sleep(.fromMicroseconds(@intCast(@as(u64, bytes.len) * std.time.us_per_s / rate)), .awake);
        }
    }
};

/// The two ways to a shared connection.
const Way = enum { pool, client };

const Rig = struct {
    origin: Origin,
    client: Client,
    pool: h2_upstream.Pool,
    way: Way,
    url_buf: [64]u8,
    url: []const u8,
    /// Pieces of the body that were sent.
    pieces: std.atomic.Value(u32),

    /// In place.
    fn start(r: *Rig, io: std.Io, way: Way) !void {
        r.way = way;
        try r.origin.start(io, way == .client);
        r.client = .init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = .alpn(), .total_timeout_ms = 0 });
        r.pool = .init(gpa, .{ .client = &r.client });
        r.url = std.mem.print(&r.url_buf, "https://127.0.0.1:{d}/", .{r.origin.port()}) catch unreachable;
        r.pieces = .init(0);
    }

    fn stop(r: *Rig) void {
        r.pool.deinit();
        r.client.deinit();
        r.origin.stop();
    }

    fn backend(r: *const Rig) h2_upstream.Backend {
        return .{ .host = "127.0.0.1", .port = r.origin.port() };
    }

    fn get(r: *Rig) anyerror!u16 {
        if (r.way == .pool) {
            var res = try r.pool.roundtrip(r.backend(), .{ .method = .get, .path = "/", .authority = "t" });
            defer res.deinit(gpa);
            return res.status;
        }
        var res = try r.client.request(.get, r.url, .{});
        defer res.deinit();
        return res.status;
    }

    /// A body without an end.
    fn upload(r: *Rig) anyerror!void {
        const much: [64 * 1024]u8 = @splat('m');
        if (r.way == .pool) {
            const call = try r.pool.beginStream(r.backend(), .{ .method = .post, .path = "/", .authority = "t" });
            defer r.pool.finish(call);
            while (true) : (_ = r.pieces.fetchAdd(1, .acq_rel)) try r.pool.sendBody(&call, &much, false);
        }
        var up = try r.client.requestStreaming(.post, r.url, .{}, null);
        defer up.abort();
        while (true) : (_ = r.pieces.fetchAdd(1, .acq_rel)) try up.writer().writeAll(&much);
    }

    fn dials(r: *Rig) usize {
        return if (r.way == .pool) r.pool.dialCount() else r.client.dialCount();
    }

    /// Until the upload stands still: the socket is full.
    fn waitFull(r: *Rig, io: std.Io) !void {
        var last: u32 = 0;
        var still: u32 = 0;
        for (0..20_000) |_| {
            const n = r.pieces.load(.acquire);
            still = if (n != 0 and n == last) still + 1 else 0;
            last = n;
            if (still == 200) return;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.TestTimedOut;
    }
};

/// A connection with a full socket, an upload in it, and a GET that waits.
fn cancelUpload(io: std.Io, way: Way, rate: u32) !void {
    var r: Rig = undefined;
    try r.start(io, way);
    defer r.stop();
    try testing.expectEqual(200, try r.get());
    const stream = if (way == .pool) r.pool.entries.items[0].current.?.hs.owned.?.stream else r.client.pool.idle.items[0].conn.stream;
    r.origin.rate.store(0, .release);
    var up = try io.concurrent(Rig.upload, .{&r});
    defer up.cancel(io) catch {};
    try r.waitFull(io);
    if (rate == 0) try turns.fillSocket(io, stream);
    var get = try io.concurrent(Rig.get, .{&r});
    defer _ = get.cancel(io) catch {};
    try io.sleep(.fromMilliseconds(30), .awake); // until it waits
    if (h2_client.unsentOctets(stream.socket)) |n| try testing.expect(n != 0);
    var rescue: turns.Rescue = undefined;
    try rescue.start(io, &r.origin, Origin.goFast);
    r.origin.rate.store(rate, .release);
    const got = up.cancel(io);
    const moves = rate != 0;
    if (moves) r.origin.goFast();
    const beside = get.await(io);
    try testing.expect(!rescue.wasLate(io));
    try testing.expectError(if (way == .pool) error.Canceled else error.WriteFailed, got);
    try testing.expectEqual(200, try beside);
    try testing.expectEqual(@as(usize, if (moves) 1 else 2), r.dials());
    if (!moves) return;
    // The server hears of the end of the upload, and of nothing else.
    for (0..10_000) |_| {
        if (r.origin.resets.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expectEqual(200, try r.get());
    try testing.expectEqual(1, r.origin.resets.load(.acquire));
    try testing.expect(!r.origin.garbled.load(.acquire));
    try testing.expectEqual(1, r.origin.conns.load(.acquire));
    // All that was said is with the server, which it tells a moment later.
    if (h2_client.unsentOctets(stream.socket) == null) return;
    for (0..10_000) |_| {
        if (h2_client.unsentOctets(stream.socket) == 0) return;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return error.TestTimedOut;
}

test "h2 slow peer: a canceled upload leaves the connection to the others while the server takes anything" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    // Elsewhere nobody tells how full a socket is.
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    for (std.enums.values(Way)) |way| {
        errdefer std.debug.print("{t}\n", .{way});
        // The canceled write may find a little room at once or wait until a third
        // of the buffer is free; that takes more than a second here.
        try cancelUpload(threaded.io(), way, 800 << 10);
    }
}

test "h2 slow peer: a canceled upload ends the connection when the server takes nothing, and the others get a new one" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    for (std.enums.values(Way)) |way| {
        errdefer std.debug.print("{t}\n", .{way});
        try cancelUpload(threaded.io(), way, 0);
    }
}
