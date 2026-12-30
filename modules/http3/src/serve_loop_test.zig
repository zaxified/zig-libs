// SPDX-License-Identifier: MIT

//! `Server` driven by a loop of the caller's, and who is let in: `attach`, `turn`, `Options.admission`, `peerOf`.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const http = @import("http");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const quic = @import("quic");
const workerpool = @import("workerpool");
const serve = @import("serve.zig");
const code = @import("error_code.zig");
const h = @import("serve_harness.zig");
const Baton = @import("baton.zig").Baton;
const mux = http.mux;
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const io = h.io;
const seconds = std.time.ns_per_s;

/// One thread that has two workers and runs their handlers itself, in turn: what a framework with one ring and
/// fibers for each core does. A handler that waits, or pauses, gives the thread back (`Baton`).
const Loop = struct {
    s: *serve.Server,
    seats: [2]Seat = @splat(.{}),
    entered: std.atomic.Value(u32) = .init(0),
    over: std.atomic.Value(u32) = .init(0),
    /// With a `Gate`: handlers say on whose connection they are.
    gated: bool = false,
    /// Handlers that wait go on.
    open: std.atomic.Value(bool) = .init(false),
    waits: std.atomic.Value(u32) = .init(0),
    left: std.atomic.Value(u32) = .init(0),
    /// How many handlers had not returned when a worker said that it left.
    stragglers: std.atomic.Value(u32) = .init(0),
    ended: std.atomic.Value(bool) = .init(false),
    /// Requests of early data, and whether they saw the handshake end.
    early: std.atomic.Value(u32) = .init(0),

    const Seat = struct {
        baton: Baton = .{ .gpa = testing.allocator },
        spawned: std.atomic.Value(u32) = .init(0),
        finished: std.atomic.Value(u32) = .init(0),

        fn dispatcher(x: *Seat) mux.Dispatcher {
            var d = x.baton.dispatcher();
            d.ctx = x;
            d.spawn = spawn;
            d.finished = finish;
            d.max_concurrent_handlers = 3;
            return d;
        }

        fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
            const x: *Seat = @ptrCast(@alignCast(ctx.?));
            const d = x.baton.dispatcher();
            if (!d.spawn(d.ctx, task)) return false;
            _ = x.spawned.fetchAdd(1, .release);
            return true;
        }

        fn finish(ctx: ?*anyopaque) void {
            const x: *Seat = @ptrCast(@alignCast(ctx.?));
            _ = x.finished.fetchAdd(1, .release);
        }

        fn ready(x: *const Seat) bool {
            for (x.baton.runners.items) |r| if (r.runnable()) return true;
            return false;
        }
    };

    fn main(l: *Loop) void {
        defer l.ended.store(true, .release);
        for (&l.seats, 0..) |*x, i| l.s.attach(i, .{ .dispatcher = x.dispatcher() }) catch |err| std.debug.panic("attach: {t}", .{err});
        var gone: [l.seats.len]bool = @splat(false);
        while (true) {
            var fds: [l.seats.len * 2]std.posix.pollfd = @splat(.{ .fd = -1, .events = 0, .revents = 0 });
            var until: ?u64 = null;
            var again = false;
            for (&l.seats, 0..) |*x, i| if (!gone[i]) {
                switch (l.s.turn(i)) {
                    .again => again = true,
                    .wait => |w| {
                        fds[i * 2 ..][0..2].* = w.fds;
                        if (w.until) |t| until = @min(until orelse t, t);
                    },
                    .left => {
                        gone[i] = true;
                        _ = l.stragglers.fetchAdd(x.spawned.load(.monotonic) - x.finished.load(.monotonic), .monotonic);
                        _ = l.left.fetchAdd(1, .release);
                    },
                }
                // What they leave wakes their worker by its descriptor, for it sleeps now.
                _ = x.baton.round();
                again = again or x.ready();
            };
            if (gone[0] and gone[1]) return;
            if (again) continue;
            _ = l.waits.fetchAdd(1, .release);
            const ms: i32 = if (until) |t| @intCast(@min(std.math.maxInt(i32), (t -| l.s.now() + h.ms - 1) / h.ms)) else -1;
            _ = std.posix.poll(&fds, ms) catch |err| std.debug.panic("poll: {t}", .{err});
        }
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const l: *Loop = @ptrCast(@alignCast(req.context.?));
        _ = l.entered.fetchAdd(1, .release);
        defer _ = l.over.fetchAdd(1, .release);
        const t = if (l.gated) Gate.hold(l.s, req) else null;
        defer Gate.release(t);
        if (std.mem.eql(u8, req.path, "/big")) {
            for (0..256) |i| {
                var part: [4096]u8 = undefined;
                for (&part, i * part.len..) |*b, at| b.* = h.octet(at);
                try rw.writeAll(&part);
            }
            return;
        }
        if (std.mem.eql(u8, req.path, "/count")) {
            var n: usize = 0;
            var buf: [3000]u8 = undefined;
            while (true) {
                const got = try req.reader().readSliceShort(&buf);
                n += got;
                if (got < buf.len) break;
            }
            return rw.writer().print("{d}", .{n});
        }
        if (std.mem.eql(u8, req.path, "/slow")) {
            while (!l.open.load(.acquire)) l.pause();
            return rw.writeAll("late");
        }
        if (std.mem.eql(u8, req.path, "/who")) {
            const p = l.s.peerOf(req).?;
            if (req.early_data and !p.handshake) {
                if (p.server_name != null or p.certificate != null or p.cipher_suite != null) return error.TooEarly;
                _ = l.early.fetchAdd(1, .release);
                while (!l.s.peerOf(req).?.handshake) l.pause();
            }
            return describe(l.s.peerOf(req).?, rw);
        }
        try rw.writeAll("hello");
    }

    fn describe(p: serve.Peer, rw: *ResponseWriter) !void {
        const leaf = p.certificate orelse "";
        try rw.writer().print("{s} {d} {t} {}", .{ p.server_name orelse "-", leaf.len, p.cipher_suite.?, p.token != null });
    }

    /// Somebody else's turn, on the thread of the loop.
    fn pause(l: *Loop) void {
        for (&l.seats) |*x| if (x.baton.current != null) return x.baton.pause();
        unreachable;
    }
};

fn streams(_: ?*anyopaque, _: mux.RequestPreview) bool {
    return true;
}

/// A server on such a loop, on a thread, and a client.
const Rig = struct {
    s: serve.Server = undefined,
    loop: Loop = undefined,
    client: Client = undefined,
    thread: std.Thread = undefined,

    fn init(r: *Rig, tweak: anytype) !void {
        r.* = .{};
        r.loop = .{ .s = &r.s };
        var o = h.plain(Loop.handler, &r.loop);
        o.http.stream_request = streams;
        o.http.max_body_bytes = null;
        o.driver = .loops;
        o.workers = 2;
        tweak.f(&o);
        r.s.init(testing.allocator, io, o) catch |err| return switch (err) {
            error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no such loopback here: {t}", .{err}),
            else => err,
        };
        errdefer r.s.deinit();
        try r.client.init(o.address);
        errdefer r.client.deinit();
        r.thread = try .spawn(.{}, Loop.main, .{&r.loop});
    }

    /// Ends what still runs, in whatever state a test left it.
    fn deinit(r: *Rig) void {
        r.loop.open.store(true, .release);
        r.s.stop(.{ .grace_ns = 0 });
        const began = r.s.now();
        // A thread that does not end cannot be joined, and what it holds cannot be freed: the test stops here.
        while (!r.loop.ended.load(.acquire)) : (io.sleep(.fromMilliseconds(1), .awake) catch {}) {
            if (r.s.now() - began > 10 * seconds) r.stuck();
        }
        r.thread.join();
        for (&r.loop.seats) |*x| x.baton.deinit();
        r.client.deinit();
        r.s.deinit();
    }

    /// What keeps the loop. It reads what is the loop's: that hangs, or goes round for nothing.
    fn stuck(r: *Rig) noreturn {
        std.debug.print("the loop did not end: {any}, waits {d}, left {d}\n", .{ r.s.stats(), r.loop.waits.load(.acquire), r.loop.left.load(.acquire) });
        const engine = &r.s.engine.user;
        const shared = &engine.group.shared;
        std.debug.print("entered {d}, arrived {d}, stop_at {d}, now {d}\n", .{ shared.entered.load(.acquire), shared.arrived.load(.acquire), shared.stop_at.load(.acquire), r.s.now() });
        for (engine.group.workers, engine.apps, &r.loop.seats, 0..) |*w, *a, *x, i| {
            std.debug.print("worker {d}: {t}, live {d}, orphans {}, asked {}, ", .{ i, w.phase, w.live, a.leaving != null, a.asked.load(.acquire) });
            std.debug.print("word {d}, owed {d}, handlers {d} of {d} over, {any}\n", .{ w.signal.word.load(.acquire), w.signal.owed, x.finished.load(.acquire), x.spawned.load(.acquire), w.stats() });
            for (x.baton.runners.items) |y| std.debug.print("  runner: task {}, waits {}\n", .{ y.task != null, y.waits_on != null });
        }
        @panic("the loop did not end");
    }

    fn visit(r: *Rig, calls: []Call) Visit {
        return .{ .client = &r.client, .remote = r.s.address(), .calls = calls };
    }

    fn entered(r: *Rig, n: u32) !void {
        try reached(&r.loop.entered, n);
    }
};

const as_it_is = struct {
    fn f(_: *serve.Options) void {}
};

fn reached(counter: *std.atomic.Value(u32), n: u32) !void {
    const Want = struct { counter: *std.atomic.Value(u32), n: u32 };
    try h.wait(Want{ .counter = counter, .n = n }, struct {
        fn f(w: Want) bool {
            return w.counter.load(.acquire) >= w.n;
        }
    }.f);
}

test "one thread drives two workers and runs the handlers of both, and a stop lets them end" {
    var r: Rig = undefined;
    try r.init(as_it_is);
    defer r.deinit();
    // Each from a port of its own, or all of them would come to one worker.
    var clients: [16]Client = undefined;
    var made: usize = 0;
    defer for (clients[0..made]) |*c| c.deinit();
    for (&clients) |*c| {
        try c.init(r.s.options.address);
        made += 1;
    }
    var calls: [clients.len][4]Call = @splat(.{
        .{ .fields = h.request("GET", "/hello") },
        .{ .fields = h.request("POST", "/count"), .upload = 300_000 },
        .{ .fields = h.request("GET", "/big") },
        .{ .fields = h.request("GET", "/hello") },
    });
    var visits: [clients.len]Visit = undefined;
    for (&visits, &calls, &clients) |*v, *own, *c| v.* = .{ .client = c, .remote = r.s.address(), .calls = own };
    defer for (&visits) |*v| v.deinit();
    for (&visits) |*v| try v.client.send(v);
    for (&visits) |*v| try v.client.join(v);
    for (&calls) |*own| {
        try testing.expectEqualStrings("hello", own[0].body.items);
        try testing.expectEqualStrings("300000", own[1].body.items);
        try testing.expectEqual(@as(usize, 1 << 20), own[2].body.items.len);
        for (own[2].body.items, 0..) |b, i| if (b != h.octet(i)) return error.WrongOctet;
        try testing.expectEqualStrings("hello", own[3].body.items);
    }
    var sum: u32 = 0;
    for (&r.loop.seats) |*x| {
        // Each worker's handlers went to its own.
        try testing.expect(x.spawned.load(.acquire) != 0);
        // An answer may be there before its handler is over.
        try reached(&x.finished, x.spawned.load(.acquire));
        sum += x.spawned.load(.acquire);
    }
    try testing.expectEqual(@as(u32, 64), sum);
    try testing.expectEqual(@as(u64, 64), r.s.stats().requests);
    try testing.expect(r.loop.waits.load(.acquire) != 0);

    // One is at work when the server stops, and its answer goes out.
    var late = [_]Call{.{ .fields = h.request("GET", "/slow") }};
    var v = r.visit(&late);
    defer v.deinit();
    try r.client.send(&v);
    try r.entered(65);
    r.s.stop(.{ .grace_ns = 60 * seconds });
    try r.client.until(&v, {}, struct {
        fn f(_: void, x: *Visit) bool {
            return x.go_away != null;
        }
    }.f);
    r.loop.open.store(true, .release);
    // On another thread than the loop's: it is where both have left.
    try r.s.wait();
    // `wait` returns from within the last turn, before the loop has counted it.
    try reached(&r.loop.left, 2);
    try r.client.join(&v);
    try testing.expectEqualStrings("late", late[0].body.items);
    try testing.expectEqual(@as(u64, 0), r.s.stats().connections);
}

test "a worker has left when its last handler has returned, though the connection went before" {
    var gate: Gate = .{};
    defer gate.deinit();
    var r: Rig = undefined;
    try r.init(&gate);
    defer r.deinit();
    r.loop.gated = true;
    var calls = [_]Call{.{ .fields = h.request("GET", "/slow") }};
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.entered(1);
    r.s.stop(.{ .grace_ns = 0 });
    try r.client.join(&v);
    try h.wait(&r, struct {
        fn f(x: *Rig) bool {
            return x.s.stats().connections == 0;
        }
    }.f);
    // The other worker may go. This one has to stay, for the handler is its thread's.
    try reached(&r.loop.left, 1);
    try io.sleep(.fromMilliseconds(20), .awake);
    try testing.expectEqual(@as(u32, 1), r.loop.left.load(.acquire));
    try testing.expectEqual(@as(u32, 0), gate.gone.load(.acquire));
    r.loop.open.store(true, .release);
    try r.s.wait();
    try reached(&r.loop.left, 2);
    try testing.expectEqual(@as(u32, 0), r.loop.stragglers.load(.acquire));
    try testing.expectEqual(@as(u32, 1), gate.gone.load(.acquire));
    try testing.expectEqual(@as(u32, 0), gate.soon.load(.acquire));
}

/// Somebody who decides about clients. What a verdict points to is one block of memory, given back in `gone`:
/// whoever used it later would find it overwritten.
const Gate = struct {
    asked: std.atomic.Value(u32) = .init(0),
    proved: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),
    gone: std.atomic.Value(u32) = .init(0),
    /// `gone` came while a handler of that connection ran.
    soon: std.atomic.Value(u32) = .init(0),
    mode: std.atomic.Value(Mode) = .init(.accept),
    base: tlsserver.Config = own_tls,
    wrong: std.atomic.Value(bool) = .init(false),

    const Mode = enum(u8) { accept, accept_bare, refuse, prove, ignore };
    const Token = struct { tls: tlsserver.Config, gone: bool = false, handlers: std.atomic.Value(u32) = .init(0) };

    /// A handler is at work on its connection from here to `release`.
    fn hold(s: *const serve.Server, req: *const Request) ?*Token {
        const p = s.peerOf(req) orelse return null;
        const t: *Token = @ptrCast(@alignCast(p.token orelse return null));
        _ = t.handlers.fetchAdd(1, .acq_rel);
        return t;
    }

    fn release(t: ?*Token) void {
        if (t) |x| _ = x.handlers.fetchSub(1, .acq_rel);
    }

    /// Not the server's choice by itself, so it shows whose configuration was used.
    const own_tls: tlsserver.Config = blk: {
        var tls = h.server_tls;
        tls.cipher_suites = &.{.aes_256_gcm_sha384};
        break :blk tls;
    };

    fn f(g: *Gate, o: *serve.Options) void {
        o.admission = .{ .ctx = g, .admit = admit, .gone = goneFn };
    }

    fn admit(ctx: ?*anyopaque, worker: usize, client: *const serve.Admission.Client) serve.Admission.Verdict {
        const g: *Gate = @ptrCast(@alignCast(ctx.?));
        _ = g.asked.fetchAdd(1, .release);
        if (client.proved) _ = g.proved.fetchAdd(1, .release);
        if (worker > 1 or client.address != .ip4) g.wrong.store(true, .release);
        switch (g.mode.load(.acquire)) {
            .refuse => return .refuse,
            .ignore => return .ignore,
            .prove => if (!client.proved) return .prove,
            .accept_bare => {
                _ = g.accepted.fetchAdd(1, .release);
                return .{ .accept = .{} };
            },
            .accept => {},
        }
        const t = testing.allocator.create(Token) catch @panic("OOM");
        t.* = .{ .tls = g.base };
        _ = g.accepted.fetchAdd(1, .release);
        return .{ .accept = .{ .tls = &t.tls, .token = t } };
    }

    fn goneFn(ctx: ?*anyopaque, worker: usize, token: ?*anyopaque) void {
        const g: *Gate = @ptrCast(@alignCast(ctx.?));
        if (worker > 1) g.wrong.store(true, .release);
        if (token) |x| {
            const t: *Token = @ptrCast(@alignCast(x));
            // Kept for the handler, so that it is this count that fails and not its `release`.
            if (t.handlers.load(.acquire) != 0) {
                _ = g.soon.fetchAdd(1, .release);
                _ = g.gone.fetchAdd(1, .release);
                return;
            }
            if (t.gone) @panic("gone twice");
            t.gone = true;
            testing.allocator.destroy(t);
        }
        _ = g.gone.fetchAdd(1, .release);
    }

    fn all(g: *Gate) bool {
        return g.gone.load(.acquire) == g.accepted.load(.acquire);
    }

    fn deinit(g: *Gate) void {
        std.debug.assert(g.all() and !g.wrong.load(.acquire));
    }
};

test "admission: accepted with a configuration of its own, bare, after a proof, refused, and not answered" {
    var gate: Gate = .{};
    defer gate.deinit();
    var r: Rig = undefined;
    try r.init(&gate);
    defer r.deinit();
    // `asked`: exactly for who is accepted at once, at the least for others. They are forgotten, and their first flight
    // has a second datagram, for the key share is large.
    // What the client asks for first: AES only where the CPU has it.
    const first = if (std.crypto.core.aes.has_hardware_support) "aes_128_gcm_sha256" else "chacha20_poly1305_sha256";
    const Case = struct { mode: Gate.Mode, text: ?[]const u8, asked: u32, proved: u32 };
    for ([_]Case{
        .{ .mode = .accept, .text = "localhost 0 aes_256_gcm_sha384 true", .asked = 1, .proved = 0 },
        .{ .mode = .accept_bare, .text = "localhost 0 " ++ first ++ " false", .asked = 1, .proved = 0 },
        .{ .mode = .prove, .text = "localhost 0 aes_256_gcm_sha384 true", .asked = 2, .proved = 1 },
        .{ .mode = .refuse, .text = null, .asked = 1, .proved = 0 },
    }) |case| {
        errdefer std.debug.print("mode: {t}\n", .{case.mode});
        gate.mode.store(case.mode, .release);
        const asked = gate.asked.load(.acquire);
        const proved = gate.proved.load(.acquire);
        var calls = [_]Call{.{ .fields = h.request("GET", "/who") }};
        var v = r.visit(&calls);
        defer v.deinit();
        try r.client.run(&v);
        if (case.text) |text| {
            try calls[0].status("200");
            try testing.expectEqualStrings(text, calls[0].body.items);
        } else {
            try testing.expectEqual(Call.End.dropped, calls[0].end);
            try testing.expect(v.closed != null);
        }
        const more = gate.asked.load(.acquire) - asked;
        switch (case.mode) {
            .accept, .accept_bare => try testing.expectEqual(case.asked, more),
            else => try testing.expect(more >= case.asked),
        }
        try testing.expectEqual(proved + case.proved, gate.proved.load(.acquire));
        try h.wait(&gate, Gate.all);
    }
    try testing.expectEqual(@as(u32, 3), gate.gone.load(.acquire));
    gate.mode.store(.ignore, .release);
    const asked = gate.asked.load(.acquire);
    var calls = [_]Call{.{ .fields = h.request("GET", "/who") }};
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    // It tries again, and nobody says anything.
    try reached(&gate.asked, asked + 2);
    try testing.expect(!v.over());
    try testing.expectEqual(@as(u32, 3), gate.accepted.load(.acquire));
}

test "gone: once for every accepted client, whatever its end is" {
    const End = enum { client_closes, client_drops_request, client_silent, handshake_fails, junk, server_stops };
    for ([_]serve.Options.Driver{ .loops, .threads }) |driver| for (std.enums.values(End)) |end| {
        errdefer std.debug.print("{t}, {t}\n", .{ driver, end });
        var gate: Gate = .{};
        defer gate.deinit();
        const Own = struct {
            gate: *Gate,
            end: End,
            fn f(own: @This(), o: *serve.Options) void {
                own.gate.f(o);
                if (own.end == .client_silent) o.connections.idle_timeout_ms = 200;
            }
        };
        const own: Own = .{ .gate = &gate, .end = end };
        var r: Rig = undefined;
        var threads: Plain = undefined;
        if (driver == .loops) try r.init(own) else try threads.init(own);
        defer if (driver == .loops) r.deinit() else threads.deinit();
        const s = if (driver == .loops) &r.s else &threads.s;
        const c = if (driver == .loops) &r.client else &threads.client;

        var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = c, .remote = s.address(), .calls = &calls, .stay = end != .client_closes };
        defer v.deinit();
        var tls = h.client_tls;
        if (end == .handshake_fails) {
            tls.alpn_protocols = &.{"other"};
            v.tls = &tls;
        }
        switch (end) {
            .junk => try forge(s.address(), "", "abcdefghi"),
            .client_closes, .handshake_fails => try c.run(&v),
            .client_drops_request => {
                calls[0].fields = h.request("GET", "/big");
                calls[0].reset_at = 100_000;
                try c.send(&v);
                try c.until(&v, {}, done);
                c.leave(&v);
            },
            .client_silent, .server_stops => {
                try c.send(&v);
                try c.until(&v, {}, done);
                try testing.expectEqual(@as(u32, 0), gate.gone.load(.acquire));
                if (end == .client_silent) c.frozen.store(true, .release) else s.stop(.{ .grace_ns = 0 });
            },
        }
        try reached(&gate.gone, 1);
        c.frozen.store(false, .release);
        switch (end) {
            .client_drops_request, .client_silent, .server_stops => {
                c.leave(&v);
                try c.join(&v);
            },
            else => {},
        }
        try testing.expectEqual(@as(u32, 1), gate.accepted.load(.acquire));
        try testing.expectEqual(@as(u32, 1), gate.gone.load(.acquire));
        try testing.expectEqual(@as(u64, if (end == .junk) 0 else 1), s.stats().connections_opened);
    };
}

fn done(_: void, v: *Visit) bool {
    for (v.calls) |*c| if (c.end == .open) return false;
    return true;
}

/// One packet that looks like the first of a client and that no key opens, from a socket that never reads.
fn forge(to: std.Io.net.IpAddress, token: []const u8, id: *const [9]u8) !void {
    var packet: [1200]u8 = @splat(0x5a);
    var n: usize = 0;
    // Initial of version 1, a destination ID, none of its own, the token, the rest is one packet. The ID is longer than those
    // of the server: one as long names, once in 256 times, the other worker, which would get this and drop it.
    const long = [2]u8{ @intCast(0x40 | token.len >> 8), @truncate(token.len) };
    for ([_][]const u8{ "\xc3\x00\x00\x00\x01\x09", id, "\x00", &long, token }) |x| {
        @memcpy(packet[n..][0..x.len], x);
        n += x.len;
    }
    std.mem.writeInt(u16, packet[n..][0..2], @intCast(0x4000 | (packet.len - n - 2)), .big);
    const socket = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    try socket.send(io, &to, &packet);
}

/// The same on the server's own threads.
const Plain = struct {
    s: serve.Server = undefined,
    client: Client = undefined,

    fn init(p: *Plain, tweak: anytype) !void {
        var o = h.plain(handler, null);
        o.workers = 2;
        tweak.f(&o);
        try h.begin(&p.s, testing.allocator, o);
        errdefer p.s.deinit();
        try p.client.init(o.address);
    }

    fn deinit(p: *Plain) void {
        p.client.deinit();
        p.s.deinit();
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const part: [4096]u8 = @splat('x');
        if (std.mem.eql(u8, req.path, "/big")) for (0..256) |_| try rw.writeAll(&part);
        if (std.mem.eql(u8, req.path, "/who")) return Loop.describe(asked_server.?.peerOf(req).?, rw);
        try rw.writeAll("hello");
    }

    /// For the one test that asks it.
    var asked_server: ?*serve.Server = null;
};

fn anybody(_: ?*const anyopaque, _: []const []const u8, _: i64) tlsserver.clientauth.VerifyError!void {}

test "peerOf: the certificate of a client, asked for by a configuration of its own" {
    const fixtures = tlsserver.test_client_fixtures;
    const auth: tlsserver.ClientAuth = .{ .verifier = .{ .verify = anybody }, .mandatory = false, .clock = .{ .now_ms = milliseconds } };
    var gate: Gate = .{};
    defer gate.deinit();
    gate.base.client_auth = &auth;
    var p: Plain = undefined;
    try p.init(&gate);
    defer p.deinit();
    Plain.asked_server = &p.s;
    defer Plain.asked_server = null;
    const key: tlsclient.Client.ClientAuth.PrivateKey = .{ .ed25519 = fixtures.ed25519_secret[0..32].* };
    for ([_]bool{ true, false }) |with| {
        var tls = h.client_tls;
        if (with) tls.client_auth = .{ .certificate_chain = &.{&fixtures.ed25519_cert}, .key = &key };
        var calls = [_]Call{.{ .fields = h.request("GET", "/who") }};
        var v: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &calls, .tls = &tls };
        defer v.deinit();
        try p.client.run(&v);
        try calls[0].status("200");
        var buf: [100]u8 = undefined;
        const text = try std.mem.print(&buf, "localhost {d} aes_256_gcm_sha384 true", .{if (with) fixtures.ed25519_cert.len else 0});
        try testing.expectEqualStrings(text, calls[0].body.items);
    }
}

fn milliseconds(_: ?*anyopaque) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

test "peerOf: a request of early data knows nothing before the handshake is over, and all of it then" {
    var t: h.Tickets = undefined;
    try t.init();
    var gate: Gate = .{};
    defer gate.deinit();
    gate.base.tickets = &t.tickets;
    const Own = struct {
        gate: *Gate,
        tls: *const tlsserver.Config,
        fn f(own: @This(), o: *serve.Options) void {
            own.gate.f(o);
            o.tls = own.tls;
            o.early_data = .{};
        }
    };
    var r: Rig = undefined;
    try r.init(Own{ .gate = &gate, .tls = &t.tls });
    defer r.deinit();
    var kept = [_]tlsclient.Client.ClientSession{.{}};
    var cache: tlsclient.Client.SessionCache = .init(&kept, null);
    defer cache.deinit();
    var tls = h.client_tls;
    tls.session_cache = &cache;
    tls.early_data = true;
    for (0..2) |round| {
        var calls = [_]Call{.{ .fields = h.request("GET", "/who") }};
        var v = r.visit(&calls);
        defer v.deinit();
        v.tls = &tls;
        v.kept = &kept[0];
        try r.client.run(&v);
        try testing.expectEqual(round == 1, v.early);
        try testing.expectEqualStrings("localhost 0 aes_256_gcm_sha384 true", calls[0].body.items);
        // The handler has its first turn before the client can have answered.
        try testing.expectEqual(@as(u32, @intCast(round)), r.loop.early.load(.acquire));
    }
}

test "attach: what it refuses, and what a server for loops does not do" {
    var pool: Threads = .{ .pool = try .init(testing.allocator, .{ .io = io, .n_workers = 2, .max_queued = 16 }) };
    defer pool.pool.deinit();
    var o = h.plain(Plain.handler, null);
    var s: serve.Server = undefined;
    try s.init(testing.allocator, io, o);
    try testing.expectError(error.InvalidOptions, s.attach(0, .{ .dispatcher = pool.dispatcher() }));
    s.deinit();
    o.driver = .loops;
    o.workers = 2;
    // Not looked at.
    o.handlers = .{ .threads = 0, .queued = 0, .per_connection = 0 };
    try s.init(testing.allocator, io, o);
    try testing.expect(s.pool == null);
    try testing.expectError(error.InvalidOptions, s.start());
    try testing.expectError(error.DispatcherRequired, s.attach(0, .{}));
    try testing.expectError(error.InvalidOptions, s.attach(2, .{ .dispatcher = pool.dispatcher() }));
    var none = pool.dispatcher();
    none.max_concurrent_handlers = 0;
    try testing.expectError(error.InvalidOptions, s.attach(0, .{ .dispatcher = none }));
    if (testkit.child.supported) for ([_]usize{ 0, 2 }) |worker| {
        const end = try testkit.child.run(turned, .{ &s, worker }, .{ .limit_ms = 20_000 });
        try testing.expectEqual(testkit.child.Outcome{ .signaled = @backingInt(std.posix.SIG.ABRT) }, end);
    };
    try testing.expectEqual(null, s.timeLeft(&.{ .fds = undefined, .until = null }));
    try testing.expectEqual(0, s.timeLeft(&.{ .fds = undefined, .until = 1 }));
    const hour = s.now() + 3600 * seconds;
    try testing.expect(s.timeLeft(&.{ .fds = undefined, .until = hour }).? > 3000 * seconds);
    try testing.expect(s.timeLeft(&.{ .fds = undefined, .until = hour }).? <= 3600 * seconds);
    s.stop(.{});
    try s.attach(1, .{ .dispatcher = pool.dispatcher() });
    try testing.expectError(error.AlreadyAttached, s.attach(1, .{ .dispatcher = pool.dispatcher() }));
    // It was stopped before, so it leaves at once, and does not wait for the one without a loop.
    var turns: u32 = 0;
    while (s.turn(1) != .left) turns += 1;
    try testing.expect(turns < 10);
    try s.wait();
    try testing.expectError(error.Stopped, s.attach(0, .{ .dispatcher = pool.dispatcher() }));
    try s.wait();
    s.deinit();
    // Nobody ever drove one of them, and nobody will: a stop is enough.
    try s.init(testing.allocator, io, o);
    s.stop(.{});
    try s.wait();
    s.deinit();
    o.http.dispatcher = pool.dispatcher();
    try s.init(testing.allocator, io, o);
    try s.attach(0, .{});
    s.deinit();
}

/// What a child does that must not come back.
fn turned(s: *serve.Server, worker: usize) u8 {
    _ = s.turn(worker);
    return 0;
}

const Threads = struct {
    pool: *workerpool.WorkerPool,

    fn dispatcher(t: *Threads) mux.Dispatcher {
        return .{ .ctx = t, .spawn = spawn };
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const t: *Threads = @ptrCast(@alignCast(ctx.?));
        t.pool.submit(.{ .func = task.func, .ctx = task.ctx }) catch return false;
        return true;
    }
};

/// A handler that waits for somebody.
const Slow = struct {
    s: *const serve.Server = undefined,
    entered: std.atomic.Value(u32) = .init(0),
    over: std.atomic.Value(u32) = .init(0),

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const x: *Slow = @ptrCast(@alignCast(req.context.?));
        const t = Gate.hold(x.s, req);
        defer Gate.release(t);
        _ = x.entered.fetchAdd(1, .release);
        defer _ = x.over.fetchAdd(1, .release);
        const part: [4096]u8 = @splat('x');
        while (true) try rw.writeAll(&part);
    }
};

test "deinit with an attached worker that nobody drives any more, and one that never had a loop" {
    var pool: Threads = .{ .pool = try .init(testing.allocator, .{ .io = io, .n_workers = 32, .max_queued = 64 }) };
    defer pool.pool.deinit();
    var gate: Gate = .{};
    defer gate.deinit();
    var slow: Slow = .{};
    var o = h.plain(Slow.handler, &slow);
    o.driver = .loops;
    o.workers = 2;
    o.http.dispatcher = pool.dispatcher();
    gate.f(&o);
    var s: serve.Server = undefined;
    s.init(testing.allocator, io, o) catch |err| return switch (err) {
        error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no such loopback here: {t}", .{err}),
        else => err,
    };
    slow.s = &s;
    var there = true;
    defer if (there) s.deinit();
    try s.attach(0, .{});
    // One of sixteen comes to worker 0, by its port.
    var clients: [16]Client = undefined;
    var visits: [clients.len]Visit = undefined;
    var sent = false;
    // After the clients are gone: until then their threads write into the visits.
    defer if (sent) for (&visits) |*v| v.deinit();
    var made: usize = 0;
    defer for (clients[0..made]) |*c| c.deinit();
    for (&clients) |*c| {
        try c.init(o.address);
        made += 1;
    }
    var calls: [clients.len][1]Call = @splat(.{.{ .fields = h.request("GET", "/"), .appetite = 10_000 }});
    for (&visits, &calls, &clients) |*v, *own, *c| v.* = .{ .client = c, .remote = s.address(), .calls = own };
    sent = true;
    for (&visits) |*v| try v.client.send(v);
    const began = s.now();
    while (slow.entered.load(.acquire) == 0) {
        if (s.now() - began > 20 * seconds) return error.Stuck;
        _ = s.turn(0);
        io.sleep(.fromMicroseconds(100), .awake) catch {};
    }
    s.deinit();
    there = false;
    try testing.expectEqual(slow.entered.load(.acquire), slow.over.load(.acquire));
    try testing.expect(gate.gone.load(.acquire) != 0);
    try testing.expectEqual(@as(u32, 0), gate.soon.load(.acquire));
    var told: u32 = 0;
    for (&visits) |*v| if (v.state.load(.acquire) != .waiting) {
        const x = v.client;
        x.lock.lockUncancelable(io);
        defer x.lock.unlock(io);
        told += @intFromBool(v.closed != null);
    };
    // Whoever had an answer hears that it is over, a moment later at the most.
    if (told == 0) try h.wait(@as([]Visit, &visits), struct {
        fn f(all: []Visit) bool {
            for (all) |*v| if (v.over()) return true;
            return false;
        }
    }.f);
}

test "admission: a token of an earlier visit proves nothing, whoever saw it can send it" {
    var gate: Gate = .{};
    defer gate.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v: Visit = undefined;
    var sent = false;
    // After the client is gone: until then its thread writes into the visit, also when an expectation fails.
    defer if (sent) v.deinit();
    var p: Plain = undefined;
    try p.init(&gate);
    defer p.deinit();
    v = .{ .client = &p.client, .remote = p.s.address(), .calls = &calls, .stay = true };
    sent = true;
    try p.client.send(&v);
    try reached(&p.client.token_len, 1);
    gate.mode.store(.refuse, .release);
    const asked = gate.asked.load(.acquire);
    const token = p.client.token[0..p.client.token_len.load(.acquire)];
    for ([_]*const [9]u8{ "aaaaaaaaa", "bbbbbbbbb", "ccccccccc" }) |id| try forge(p.s.address(), token, id);
    try reached(&gate.asked, asked + 3);
    try testing.expectEqual(@as(u32, 0), gate.proved.load(.acquire));
    // The client's thread writes into `v` until the visit is over.
    p.client.leave(&v);
    try p.client.join(&v);
}

/// Counts clients by address without a Retry: who is accepted is counted when `proved` says so.
const Counter = struct {
    /// What `gone` and a handler see in place of the token of `admit`.
    var before: u8 = 0;
    var after: u8 = 0;

    ask: std.atomic.Value(bool) = .init(false),
    stay: std.atomic.Value(bool) = .init(true),
    told: std.atomic.Value(u32) = .init(0),
    gone_before: std.atomic.Value(u32) = .init(0),
    gone_after: std.atomic.Value(u32) = .init(0),
    seen_after: std.atomic.Value(u32) = .init(0),
    wrong: std.atomic.Value(u32) = .init(0),
    server: ?*serve.Server = null,

    fn f(x: *Counter, o: *serve.Options) void {
        o.admission = .{ .ctx = x, .admit = admit, .proved = proved, .gone = gone };
        o.http.handler = handler;
        o.http.context = x;
    }

    fn admit(ctx: ?*anyopaque, _: usize, c: *const serve.Admission.Client) serve.Admission.Verdict {
        const x: *Counter = @ptrCast(@alignCast(ctx.?));
        if (x.ask.load(.acquire) and !c.proved) return .prove;
        return .{ .accept = .{ .token = &before } };
    }

    fn proved(ctx: ?*anyopaque, worker: usize, c: *const serve.Admission.Client, token: *?*anyopaque) bool {
        const x: *Counter = @ptrCast(@alignCast(ctx.?));
        const right = worker < 2 and c.proved and c.address == .ip4 and c.address.ip4.bytes[0] == 127 and token.* == @as(?*anyopaque, &before);
        if (!right) _ = x.wrong.fetchAdd(1, .release);
        token.* = &after;
        _ = x.told.fetchAdd(1, .release);
        return x.stay.load(.acquire);
    }

    fn gone(ctx: ?*anyopaque, _: usize, token: ?*anyopaque) void {
        const x: *Counter = @ptrCast(@alignCast(ctx.?));
        _ = (if (token == @as(?*anyopaque, &after)) &x.gone_after else &x.gone_before).fetchAdd(1, .release);
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const x: *Counter = @ptrCast(@alignCast(req.context.?));
        if (x.server.?.peerOf(req).?.token == @as(?*anyopaque, &after)) _ = x.seen_after.fetchAdd(1, .release);
        try rw.writeAll("hello");
    }

    fn all(x: *Counter) [4]u32 {
        return .{ x.told.load(.acquire), x.seen_after.load(.acquire), x.gone_after.load(.acquire), x.gone_before.load(.acquire) };
    }
};

test "admission: told once that an address is proved, before the first request, and a client can be ended then" {
    var x: Counter = .{};
    var p: Plain = undefined;
    try p.init(&x);
    defer p.deinit();
    x.server = &p.s;
    // Accepted unproved, the same with several requests; asked for a proof first; and one too many.
    const Case = struct { ask: bool, stay: bool, all: [4]u32 };
    for ([_]Case{
        .{ .ask = false, .stay = true, .all = .{ 1, 2, 1, 0 } },
        .{ .ask = true, .stay = false, .all = .{ 1, 2, 1, 1 } },
        .{ .ask = false, .stay = false, .all = .{ 2, 2, 2, 1 } },
    }, 1..) |case, n| {
        errdefer std.debug.print("case {d}: {any}\n", .{ n, x.all() });
        x.ask.store(case.ask, .release);
        x.stay.store(case.stay, .release);
        var calls = [_]Call{ .{ .fields = h.request("GET", "/hello") }, .{ .fields = h.request("GET", "/hello") } };
        var v: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &calls };
        defer v.deinit();
        try p.client.run(&v);
        const Ended = struct { x: *Counter, n: usize };
        try h.wait(Ended{ .x = &x, .n = n }, struct {
            fn f(e: Ended) bool {
                return e.x.gone_after.load(.acquire) + e.x.gone_before.load(.acquire) == e.n;
            }
        }.f);
        try testing.expectEqual(case.all, x.all());
        if (case.ask or case.stay) {
            for (&calls) |*c| try c.status("200");
        } else {
            for (&calls) |*c| try testing.expect(c.end != .whole);
            try testing.expectEqual(code.excessive_load, v.closed.?.application);
        }
    }
    try testing.expectEqual(@as(u32, 0), x.wrong.load(.acquire));
}

test "address check: options and setAddressCheck reach every worker, and the figures say who was asked and came back" {
    const Set = struct {
        check: serve.AddressCheck,
        fn f(x: *const @This(), o: *serve.Options) void {
            o.address_check = x.check;
        }
    };
    const always: serve.AddressCheck = .{ .retry_from = 0, .unproved_factor = 1 };
    for ([_]serve.AddressCheck{ .{}, always }) |first| {
        var p: Plain = undefined;
        try p.init(&Set{ .check = first });
        defer p.deinit();
        const e = &p.s.engine.user;
        for (e.group.workers) |*w| try testing.expectEqual(first.unproved_factor, w.cfg.address_check.?.load(.monotonic).unproved_factor);
        var came: u64 = 0;
        for ([_]bool{ first.retry_from == 0, first.retry_from != 0 }) |asks| {
            p.s.setAddressCheck(if (asks) always else .{});
            const was = p.s.stats().transport;
            var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
            var v: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &calls };
            defer v.deinit();
            try p.client.run(&v);
            try calls[0].status("200");
            came += @intFromBool(asks);
            const now = p.s.stats().transport;
            try testing.expectEqual(came, now.retry_handshakes);
            try testing.expectEqual(asks, now.retries != was.retries);
            const in = now.unproved_octets_received - was.unproved_octets_received;
            const out = now.unproved_octets_sent - was.unproved_octets_sent;
            try testing.expect(in >= 1200 and out > 0);
            if (asks) try testing.expect(out < in) else try testing.expect(out <= 3 * in);
        }
    }
}

test "address check: no Retry goes out where none may in a second, and setAddressCheck says how many from then on" {
    const Set = struct {
        fn f(_: *const @This(), o: *serve.Options) void {
            o.address_check = .{ .retry_from = 0, .retries_per_second = 0 };
        }
    };
    var p: Plain = undefined;
    try p.init(&Set{});
    defer p.deinit();
    for (p.s.engine.user.group.workers) |*w| try testing.expectEqual(@as(u24, 0), w.cfg.address_check.?.load(.monotonic).retries_per_second);
    var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &calls };
    defer v.deinit();
    try p.client.send(&v);
    // Its first packet is here and has no answer; the client sends it again, to the same end, until one may go out.
    try h.wait(&p, struct {
        fn f(x: *Plain) bool {
            return x.s.stats().transport.unproved_octets_received >= 1200;
        }
    }.f);
    const t = p.s.stats().transport;
    try testing.expectEqual([3]u64{ 0, 0, 0 }, [3]u64{ t.retries, t.handshakes, t.unproved_octets_sent });
    // One more than the value holds counts as the most it holds, and not as its low bits, which are none.
    p.s.setAddressCheck(.{ .retry_from = 0, .retries_per_second = 1 << 24 });
    for (p.s.engine.user.group.workers) |*w| try testing.expectEqual(@as(u24, std.math.maxInt(u24)), w.cfg.address_check.?.load(.monotonic).retries_per_second);
    try p.client.join(&v);
    try calls[0].status("200");
    const after = p.s.stats().transport;
    try testing.expect(after.retries >= 1);
    try testing.expectEqual(@as(u64, 1), after.retry_handshakes);
}

/// What `admit` and `proved` were told of each client's address.
const Witness = struct {
    remembered: u32,
    proved_in_admit: std.atomic.Value(u32) = .init(0),
    unproved_in_admit: std.atomic.Value(u32) = .init(0),
    told: std.atomic.Value(u32) = .init(0),

    fn f(x: *Witness, o: *serve.Options) void {
        o.remembered_tokens = x.remembered;
        o.admission = .{ .ctx = x, .admit = admit, .proved = proved };
    }

    fn admit(ctx: ?*anyopaque, _: usize, c: *const serve.Admission.Client) serve.Admission.Verdict {
        const x: *Witness = @ptrCast(@alignCast(ctx.?));
        _ = (if (c.proved) &x.proved_in_admit else &x.unproved_in_admit).fetchAdd(1, .release);
        return .{ .accept = .{} };
    }

    fn proved(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client, _: *?*anyopaque) bool {
        const x: *Witness = @ptrCast(@alignCast(ctx.?));
        _ = x.told.fetchAdd(1, .release);
        return true;
    }

    fn all(x: *Witness) [3]u32 {
        return .{ x.proved_in_admit.load(.acquire), x.unproved_in_admit.load(.acquire), x.told.load(.acquire) };
    }
};

test "remembered tokens: the first use of a token proves the address in admit; a later use and a server without the memory prove nothing" {
    for ([_]u32{ 0, 64 }) |remembered| {
        var x: Witness = .{ .remembered = remembered };
        var p: Plain = undefined;
        try p.init(&x);
        defer p.deinit();
        const fresh: u32 = @intFromBool(remembered != 0);
        // One table for both workers, with room for what was asked: four tokens to a bucket.
        const e = &p.s.engine.user;
        try testing.expectEqual(@as(usize, if (fresh == 1) 16 else 0), if (e.used) |m| m.buckets.len else 0);
        for (e.group.workers) |*w| try testing.expectEqual(if (e.used) |*m| @as(?*const quic.endpoint.UsedTokens, m) else null, w.cfg.used_tokens);
        // Without a token; with the token of that visit; and with the same one again and again, at whichever worker
        // its packet arrives.
        var token: [128]u8 = undefined;
        var len: usize = 0;
        for (0..8) |visit| {
            errdefer std.debug.print("remembered {d}, visit {d}: {any}\n", .{ remembered, visit, x.all() });
            const was = p.s.stats().transport;
            var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
            var v: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &calls, .token = token[0..len], .stay = visit == 0 };
            defer v.deinit();
            try p.client.send(&v);
            if (visit == 0) {
                try reached(&p.client.token_len, 1);
                len = p.client.token_len.load(.acquire);
                @memcpy(token[0..len], p.client.token[0..len]);
                p.client.leave(&v);
            }
            try p.client.join(&v);
            try calls[0].status("200");
            const now = p.s.stats().transport;
            const first_use = visit == 1 and fresh == 1;
            try testing.expectEqual(@as(u64, visit), now.token_handshakes);
            try testing.expectEqual(@as(u64, @intFromBool(first_use)), now.fresh_tokens - was.fresh_tokens);
            // Nothing of a client whose address is proved from its first packet on counts as sent to an unproved one.
            try testing.expectEqual(first_use, now.unproved_octets_sent == was.unproved_octets_sent);
            try testing.expectEqual(first_use, now.unproved_octets_received == was.unproved_octets_received);
            const seen: u32 = @intCast(visit + 1);
            const proved_by_token = fresh * @intFromBool(visit >= 1);
            try testing.expectEqual([3]u32{ proved_by_token, seen - proved_by_token, seen - proved_by_token }, x.all());
        }
        try testing.expectEqual(@as(u64, 0), p.s.stats().transport.retries);
    }
}

test "admission: the address of a client of IPv4 at a socket for both families" {
    const Seen = struct {
        address: ?std.Io.net.IpAddress = null,
        fn admit(ctx: ?*anyopaque, _: usize, c: *const serve.Admission.Client) serve.Admission.Verdict {
            const x: *@This() = @ptrCast(@alignCast(ctx.?));
            x.address = c.address;
            return .{ .accept = .{} };
        }
        fn f(x: *@This(), o: *serve.Options) void {
            o.admission = .{ .ctx = x, .admit = admit };
            o.address = .{ .ip6 = .unspecified(0) };
            o.ip6_only = false;
            o.workers = 1;
        }
    };
    var seen: Seen = .{};
    var p: Plain = undefined;
    try p.init(&seen);
    defer p.deinit();
    var c: Client = undefined;
    try c.init(.{ .ip4 = .loopback(0) });
    defer c.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v: Visit = .{ .client = &c, .remote = .{ .ip4 = .loopback(p.s.address().getPort()) }, .calls = &calls };
    defer v.deinit();
    try c.run(&v);
    try testing.expect(seen.address.? == .ip6);
    try testing.expectEqual([4]u8{ 127, 0, 0, 1 }, std.Io.net.Ip4Address.fromAny(seen.address.?).?.bytes);
}

/// A loop that comes when the server is already waited for.
const Late = struct {
    s: *serve.Server,
    pool: *Threads,
    attached: std.atomic.Value(bool) = .init(false),
    left: std.atomic.Value(bool) = .init(false),

    fn main(x: *Late) void {
        io.sleep(.fromMilliseconds(50), .awake) catch {};
        x.s.attach(0, .{ .dispatcher = x.pool.dispatcher() }) catch |err| std.debug.panic("attach: {t}", .{err});
        x.attached.store(true, .release);
        while (x.s.turn(0) != .left) io.sleep(.fromMilliseconds(1), .awake) catch {};
        x.left.store(true, .release);
    }

    fn stops(x: *Late) void {
        while (!x.attached.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
        x.s.stop(.{ .grace_ns = 0 });
    }
};

test "wait: a server whose loops have not come yet has not stopped" {
    var pool: Threads = .{ .pool = try .init(testing.allocator, .{ .io = io, .n_workers = 2, .max_queued = 16 }) };
    defer pool.pool.deinit();
    var o = h.plain(Plain.handler, null);
    o.driver = .loops;
    var s: serve.Server = undefined;
    try s.init(testing.allocator, io, o);
    defer s.deinit();
    var late: Late = .{ .s = &s, .pool = &pool };
    const loop = try std.Thread.spawn(.{}, Late.main, .{&late});
    defer loop.join();
    const other = try std.Thread.spawn(.{}, Late.stops, .{&late});
    defer other.join();
    try s.wait();
    // `stops` calls `stop` only once the loop has attached: a `wait` that returned at once is here before that.
    try testing.expect(late.attached.load(.acquire));
    // As above: it may have yet to say so.
    try h.wait(&late, struct {
        fn f(x: *Late) bool {
            return x.left.load(.acquire);
        }
    }.f);
}

test "a socket that breaks under one of two workers of a loop ends the server, and wait says so" {
    const linux = std.os.linux;
    var gate: Gate = .{};
    defer gate.deinit();
    var r: Rig = undefined;
    try r.init(&gate);
    defer r.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/slow") }};
    var v = r.visit(&calls);
    defer v.deinit();
    try r.client.send(&v);
    try r.entered(1);
    const other: linux.fd_t = @intCast(linux.eventfd(1, linux.EFD.CLOEXEC));
    defer _ = linux.close(other);
    const w = &r.s.engine.user.group.workers[0];
    _ = linux.dup2(other, w.socket.net.handle);
    w.signal.ring();
    r.loop.open.store(true, .release);
    // Nobody calls `stop`.
    try testing.expectError(error.NetworkFailed, r.s.wait());
    try reached(&r.loop.left, 2);
    try testing.expectEqual(@as(u32, 0), r.loop.stragglers.load(.acquire));
    try testing.expectEqual(@as(u32, 1), gate.gone.load(.acquire));
}

/// The allocator of tests, but the `at`th allocation from now fails.
const Short = struct {
    n: std.atomic.Value(usize) = .init(0),
    at: std.atomic.Value(usize) = .init(never),
    hit: std.atomic.Value(bool) = .init(false),

    const never = std.math.maxInt(usize);

    fn arm(x: *Short, at: usize) void {
        x.at.store(never, .release);
        x.n.store(0, .release);
        x.hit.store(false, .release);
        x.at.store(at, .release);
    }

    fn allocator(x: *Short) std.mem.Allocator {
        return .{ .ptr = x, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const x: *Short = @ptrCast(@alignCast(ctx));
        if (x.n.fetchAdd(1, .acq_rel) == x.at.load(.acquire)) {
            x.hit.store(true, .release);
            return null;
        }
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

test "memory that ends anywhere in a visit: gone once for each accepted client, and no handler without the facts" {
    const Blind = struct {
        s: serve.Server = undefined,
        blind: std.atomic.Value(u32) = .init(0),
        fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
            const x: *@This() = @ptrCast(@alignCast(req.context.?));
            if (!x.s.peerOf(req).?.handshake) _ = x.blind.fetchAdd(1, .release);
            try rw.writeAll("hello");
        }
    };
    var gate: Gate = .{};
    var short: Short = .{};
    var x: Blind = .{};
    var o = h.plain(Blind.handler, &x);
    // Counts what is allocated, so that this gives out in between as well.
    o.connections.max_memory = 1 << 30;
    gate.f(&o);
    try h.begin(&x.s, short.allocator(), o);
    var there = true;
    defer if (there) x.s.deinit();
    var whole: u32 = 0;
    var places: usize = 0;
    while (true) : (places += 1) {
        var c: Client = undefined;
        try c.init(o.address);
        defer c.deinit();
        short.arm(places);
        var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = &c, .remote = x.s.address(), .calls = &calls };
        defer v.deinit();
        try c.send(&v);
        // Or until it is clear that nobody tells it anything: then it is given up.
        for (0..500) |_| {
            if (v.over()) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        whole += @intFromBool(v.over() and calls[0].end == .whole);
        const hit = short.hit.load(.acquire);
        short.arm(Short.never);
        c.group.stop(.{});
        try c.group.wait();
        if (!hit) break;
        try testing.expect(places < 500);
    }
    x.s.deinit();
    there = false;
    try testing.expect(places > 10 and whole != 0);
    try testing.expectEqual(gate.accepted.load(.acquire), gate.gone.load(.acquire));
    try testing.expectEqual(@as(u32, 0), x.blind.load(.acquire));
}

/// The second gate of the README, "Who gets a connection": room for one client, who is counted where it says.
const Limit = struct {
    check: serve.AddressCheck,
    /// Accepted before they had proved anything.
    admitted: std.atomic.Value(u32) = .init(0),
    turned_away: std.atomic.Value(u32) = .init(0),
    /// Let in by `admit` and by `proved`, and gone after that. One that is refused is asked about once for each
    /// datagram of its first flight, so questions are no measure.
    at_admit: std.atomic.Value(u32) = .init(0),
    at_proof: std.atomic.Value(u32) = .init(0),
    left: std.atomic.Value(u32) = .init(0),
    inside: std.atomic.Value(u32) = .init(0),

    fn f(x: *Limit, o: *serve.Options) void {
        o.workers = 1;
        o.address_check = x.check;
        // The one that never ends its handshake stays.
        o.connections.handshake_timeout_ms = 60_000;
        o.admission = .{ .ctx = x, .admit = admit, .proved = proved, .gone = gone };
    }

    fn enter(x: *Limit) ?*anyopaque {
        if (x.inside.load(.acquire) == 1) {
            _ = x.turned_away.fetchAdd(1, .release);
            return null;
        }
        x.inside.store(1, .release);
        return x;
    }

    fn admit(ctx: ?*anyopaque, _: usize, client: *const serve.Admission.Client) serve.Admission.Verdict {
        const x: *Limit = @ptrCast(@alignCast(ctx.?));
        if (!client.proved) {
            _ = x.admitted.fetchAdd(1, .release);
            return .{ .accept = .{} };
        }
        const ticket = x.enter() orelse return .refuse;
        _ = x.at_admit.fetchAdd(1, .release);
        return .{ .accept = .{ .token = ticket } };
    }

    fn proved(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client, token: *?*anyopaque) bool {
        const x: *Limit = @ptrCast(@alignCast(ctx.?));
        token.* = x.enter() orelse return false;
        _ = x.at_proof.fetchAdd(1, .release);
        return true;
    }

    fn gone(ctx: ?*anyopaque, _: usize, token: ?*anyopaque) void {
        const x: *Limit = @ptrCast(@alignCast(ctx.?));
        if (token == null) return;
        x.inside.store(0, .release);
        _ = x.left.fetchAdd(1, .release);
    }
};

/// The first datagram of a good client reaches `to` from an address that never answers: one handshake that stays under way.
fn unfinished(client: *Client, to: std.Io.net.IpAddress) !void {
    const socket = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    const soon: quic.connection.Config = .{ .handshake_timeout_ms = 500 };
    var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
    var v: Visit = .{ .client = client, .remote = socket.address, .calls = &calls, .config = &soon };
    defer v.deinit();
    try client.send(&v);
    var buf: [2048]u8 = undefined;
    const got = try socket.receive(io, &buf);
    try socket.send(io, &to, got.data);
    try client.join(&v);
}

test "admission: a gate that counts in admit and in proved counts each client once, whoever asked it for a proof" {
    const Case = struct { check: serve.AddressCheck, asks: bool };
    for ([_]Case{
        .{ .check = .{}, .asks = false },
        .{ .check = .{ .retry_from = 0, .unproved_factor = 1 }, .asks = true },
        // By the load: one handshake under way is enough.
        .{ .check = .{ .retry_from = 1 }, .asks = true },
    }) |case| {
        var x: Limit = .{ .check = case.check };
        errdefer std.debug.print("{any}: {any}\n", .{ case, x });
        var p: Plain = undefined;
        try p.init(&x);
        defer p.deinit();
        const load: u32 = @intFromBool(case.check.retry_from == 1);
        if (load == 1) {
            try unfinished(&p.client, p.s.address());
            try reached(&x.admitted, 1);
            try testing.expectEqual(@as(u64, 0), p.s.stats().transport.retries);
        }
        const by = if (case.asks) &x.at_admit else &x.at_proof;
        const other = if (case.asks) &x.at_proof else &x.at_admit;
        // Let in, one too many, and let in again when the first has gone.
        var inside = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &inside, .stay = true };
        defer v.deinit();
        try p.client.send(&v);
        try p.client.until(&v, {}, struct {
            fn f(_: void, y: *Visit) bool {
                return y.calls[0].end == .whole;
            }
        }.f);
        try testing.expectEqual(@as(u32, 1), by.load(.acquire));
        var second = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var w: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &second };
        defer w.deinit();
        try p.client.run(&w);
        try testing.expect(second[0].end != .whole and x.turned_away.load(.acquire) != 0);
        try testing.expectEqual(@as(u32, 1), by.load(.acquire));
        p.client.leave(&v);
        try p.client.join(&v);
        try reached(&x.left, 1);
        var third = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var y: Visit = .{ .client = &p.client, .remote = p.s.address(), .calls = &third };
        defer y.deinit();
        try p.client.run(&y);
        try third[0].status("200");
        try reached(&x.left, 2);
        try testing.expectEqual([2]u32{ 2, 0 }, .{ by.load(.acquire), other.load(.acquire) });
        try testing.expectEqual(if (case.asks) load else 3, x.admitted.load(.acquire));
        // The one that was refused was not accepted.
        const t = p.s.stats().transport;
        try testing.expectEqual(@as(u64, if (case.asks) 2 else 0), t.retry_handshakes);
    }
}

fn sweepAdmit(_: ?*anyopaque, _: usize, _: *const serve.Admission.Client) serve.Admission.Verdict {
    return .refuse;
}

fn sweepHandler(_: *Request, _: *ResponseWriter) anyerror!void {}

fn pick(random: std.Random, comptime T: type, ordinary: T) T {
    return switch (random.uintLessThan(u8, 8)) {
        0 => 0,
        1 => 1,
        2 => std.math.maxInt(T),
        3 => random.int(T),
        else => ordinary,
    };
}

test "sweep: options of a loop-driven server with any values, and its calls in any state" {
    const key: [32]u8 = @splat(7);
    const gpa = testing.allocator;
    var started: u32 = 0;
    var refused: u32 = 0;
    for (0..300) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        errdefer std.debug.print("serve options sweep seed {d}\n", .{seed});
        var options = h.plain(sweepHandler, null);
        options.driver = .loops;
        options.workers = pick(random, u16, 2);
        // Tables of the size of `max` are allocated: not more places than a machine has memory for.
        options.connections.max = @min(pick(random, u32, 16), 1 << 12);
        options.connections.max_memory = pick(random, u64, 1 << 20);
        options.connections.idle_timeout_ms = pick(random, u32, 30_000);
        options.connections.handshake_timeout_ms = pick(random, u32, 10_000);
        options.connections.keep_alive_ms = pick(random, u32, 0);
        options.connections.max_stream_window = pick(random, u32, 6 << 20);
        options.connections.max_connection_window = pick(random, u64, 16 << 20);
        options.connections.max_streams_uni = pick(random, u32, 8);
        options.connections.migration = random.boolean();
        options.address_check = .{ .retry_from = pick(random, u32, 1000), .unproved_factor = if (random.boolean()) 2 else pick(random, u8, 3) };
        options.admission = if (random.boolean()) .{ .admit = sweepAdmit } else null;
        options.host_key = if (random.boolean()) &key else null;
        options.engine.user.gso = random.boolean();
        if (random.boolean()) options.engine.user.share_ns = pick(random, u64, std.time.ns_per_ms);
        if (random.boolean()) options.engine.user.receive_buffer = pick(random, u31, 1 << 16);
        if (random.boolean()) options.engine.user.send_buffer = pick(random, u31, 1 << 16);
        if (random.uintLessThan(u8, 4) == 0) options.http.datagrams = .{ .queue = pick(random, u16, 32), .octets = pick(random, u32, 64), .connection_octets = pick(random, u32, 64) };

        var s: serve.Server = undefined;
        s.init(gpa, h.io, options) catch {
            refused += 1;
            continue;
        };
        defer s.deinit();
        started += 1;
        var seat: Loop.Seat = .{};
        defer seat.baton.deinit();
        var attached: [256]bool = @splat(false);
        var left: [256]bool = @splat(false);
        var stopped = false;
        for (0..40) |_| {
            const worker: usize = switch (random.uintLessThan(u8, 8)) {
                0 => options.workers,
                1 => std.math.maxInt(usize),
                else => random.uintLessThan(usize, @min(options.workers, 3)),
            };
            switch (random.uintLessThan(u8, 6)) {
                0 => if (s.attach(worker, .{ .dispatcher = if (random.uintLessThan(u8, 4) == 0) null else seat.dispatcher() })) |_| {
                    attached[worker] = true;
                } else |_| {},
                // A turn of a worker that is not attached is a documented panic, and after `.left` there is none.
                1, 2 => if (worker < 256 and attached[worker] and !left[worker]) switch (s.turn(worker)) {
                    .wait => |w| _ = s.timeLeft(&w),
                    .left => left[worker] = true,
                    .again => {},
                },
                3 => s.setAddressCheck(.{ .retry_from = pick(random, u32, 1000), .unproved_factor = pick(random, u8, 3) }),
                4 => {
                    _ = s.now();
                    _ = s.address();
                    _ = s.stats();
                    _ = s.timeLeft(&.{ .fds = undefined, .until = if (random.boolean()) null else pick(random, u64, 5) });
                },
                else => if (random.uintLessThan(u8, 4) == 0) {
                    stopped = true;
                    s.stop(.{ .grace_ns = pick(random, u64, seconds) });
                },
            }
        }
    }
    try testing.expect(started > 20);
    try testing.expect(refused > 20);
}

/// A loop of one worker whose handlers run on the loop's own thread, as its fibers would: a task that was handed over
/// runs when the worker's turn is over. A handler stands still by calling `inside`, where the loop goes on for a turn
/// while the handler has not returned.
const OwnThread = struct {
    s: *serve.Server,
    queued: [4]mux.Task = undefined,
    n: usize = 0,
    /// What `inside` found: what the thread had counted for itself, what was left of that after a turn, and by how
    /// much the worker's figure grew.
    pending: isize = 0,
    left: usize = 1,
    grew: i64 = 0,
    stood: u32 = 0,

    fn dispatcher(x: *OwnThread) mux.Dispatcher {
        return .{ .ctx = x, .spawn = spawn };
    }

    fn spawn(ctx: ?*anyopaque, task: mux.Task) bool {
        const x: *OwnThread = @ptrCast(@alignCast(ctx.?));
        if (x.n == x.queued.len) return false;
        x.queued[x.n] = task;
        x.n += 1;
        return true;
    }

    /// One turn of the worker, then the handlers it handed over. False: the worker has left.
    fn round(x: *OwnThread) bool {
        const turn = x.s.turn(0);
        while (x.n != 0) {
            x.n -= 1;
            const task = x.queued[x.n];
            task.func(task.ctx);
        }
        switch (turn) {
            .left => return false,
            .again => {},
            .wait => io.sleep(.fromMilliseconds(1), .awake) catch {},
        }
        return true;
    }

    fn handler(req: *Request, rw: *ResponseWriter) anyerror!void {
        const x: *OwnThread = @ptrCast(@alignCast(req.context.?));
        if (std.mem.eql(u8, req.path, "/hold")) x.inside();
        try rw.writeAll("held");
    }

    fn inside(x: *OwnThread) void {
        // This is the worker's thread, so what is the worker's alone may be read here.
        const a = &x.s.engine.user.apps[0];
        x.pending = @bitCast(a.unsettled);
        const before = x.s.stats().transport.memory_held;
        // Nothing has woken the connection: the handler has staged nothing yet.
        _ = x.s.turn(0);
        x.left = a.unsettled;
        x.grew = @as(i64, @intCast(x.s.stats().transport.memory_held)) - @as(i64, @intCast(before));
        x.stood += 1;
    }
};

test "max_memory with a loop: what a handler on the loop's own thread took since the last turn is in the worker's sum at the next" {
    var s: serve.Server = undefined;
    var x: OwnThread = .{ .s = &s };
    var o = h.plain(OwnThread.handler, &x);
    o.driver = .loops;
    o.workers = 1;
    o.connections.max_memory = 64 << 20;
    s.init(testing.allocator, io, o) catch |err| return switch (err) {
        error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no such loopback here: {t}", .{err}),
        else => err,
    };
    // Where the engine asserts that every octet it counted was counted back: the stop below finds the connection open.
    defer s.deinit();
    try s.attach(0, .{ .dispatcher = x.dispatcher() });
    var client: Client = undefined;
    try client.init(o.address);
    defer client.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/hold") }};
    var v: Visit = .{ .client = &client, .remote = s.address(), .calls = &calls };
    defer v.deinit();
    try client.send(&v);
    const began = s.now();
    while (!v.over()) {
        try testing.expect(x.round());
        if (s.now() - began > 20 * seconds) return error.Stuck;
    }
    try testing.expectEqualStrings("held", calls[0].body.items);
    try testing.expectEqual(@as(u32, 1), x.stood);
    // The writer and the buffers of a request, taken when its handler began: outside every turn.
    try testing.expect(x.pending > 4096);
    // The turn inside the handler added them before the endpoint weighed, and no callback of the connection did it:
    // the figure of that turn has them, but for what the connection itself gave back meanwhile.
    try testing.expectEqual(@as(usize, 0), x.left);
    try testing.expect(x.grew + 4096 >= x.pending);

    s.stop(.{ .grace_ns = 0 });
    while (x.round()) if (s.now() - began > 40 * seconds) return error.Stuck;
}
