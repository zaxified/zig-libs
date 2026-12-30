// SPDX-License-Identifier: MIT

//! No-panic sweep of what a caller and a peer can give a group and its workers: any options, caller's sockets,
//! calls in any order, from the test's thread between turns and from inside the App's hooks, and datagrams of any
//! shape. Nothing leaves the machine. `QUICIO_CALLS_FUZZ` (runs) and `QUICIO_OPTIONS_FUZZ` choose more, see testkit.

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
const testkit = @import("testkit");
const root = @import("root.zig");
const app = @import("test_app.zig");
const world = @import("test_world.zig");
const Address = quic.Address;
const io = app.io;
const Peer = app.Peer;
const hit = testkit.fuzz.driver.hit;

fn pick(comptime T: type, comptime S: type, src: *S, of: []const T) T {
    return of[src.index(of.len)];
}

/// Loopback and addresses that go nowhere; a datagram to any other could leave the machine.
fn target(comptime S: type, src: *S, port: u16) Address {
    var a: Address = switch (src.valueRangeAtMost(u8, 0, 7)) {
        0, 1 => .{ .ip4 = .loopback(0) },
        2 => .{ .ip4 = .{ .bytes = .{ 127, 0, 0, src.value(u8) }, .port = 0 } },
        3 => .{ .ip4 = .unspecified(0) },
        4 => .{ .ip4 = .{ .bytes = @splat(255), .port = 0 } },
        5 => .{ .ip6 = .loopback(0) },
        6 => .{ .ip6 = .unspecified(0) },
        else => .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 }, .port = 0 } },
    };
    a.setPort(switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => 0,
        1 => src.value(u16),
        else => port,
    });
    return a;
}

// ── sockets of a caller ─────────────────────────────────────────────────────

/// What a caller might hand over: some can be served on, most cannot.
const Sockets = struct {
    const n = 9;
    fds: [n]linux.fd_t = @splat(-1),

    fn raw(domain: u32, kind: u32) linux.fd_t {
        const rc = linux.socket(domain, kind | linux.SOCK.CLOEXEC, 0);
        return if (linux.errno(rc) == .SUCCESS) @intCast(rc) else -1;
    }

    fn init(x: *Sockets) void {
        const o: udpio.Options = .{};
        const made = [_]?Address{ .{ .ip4 = .loopback(0) }, world.every4, world.every6, .{ .ip6 = .loopback(0) } };
        for (made, 0..) |a, i| {
            const s = udpio.Socket.bind(io, a.?, o) catch continue;
            x.fds[i] = s.net.handle;
        }
        x.fds[4] = raw(linux.AF.INET, linux.SOCK.DGRAM); // not bound
        x.fds[5] = raw(linux.AF.INET, linux.SOCK.STREAM);
        x.fds[6] = raw(linux.AF.INET, linux.SOCK.DGRAM); // connected
        var name: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 9), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
        _ = linux.connect(x.fds[6], @ptrCast(&name), @sizeOf(linux.sockaddr.in));
        x.fds[7] = raw(linux.AF.UNIX, linux.SOCK.DGRAM);
        const e = linux.eventfd(0, linux.EFD.CLOEXEC);
        x.fds[8] = if (linux.errno(e) == .SUCCESS) @intCast(e) else -1;
    }

    fn deinit(x: *Sockets) void {
        for (x.fds) |fd| if (fd >= 0) {
            _ = linux.close(fd);
        };
    }

    fn any(x: *const Sockets, comptime S: type, src: *S) linux.fd_t {
        return switch (src.valueRangeAtMost(u8, 0, 9)) {
            0 => -1,
            1 => std.math.maxInt(i32),
            else => x.fds[src.index(n)],
        };
    }
};

fn odd(comptime S: type, src: *S) bool {
    return src.valueRangeAtMost(u8, 0, 11) == 0;
}

// ── options ─────────────────────────────────────────────────────────────────

fn optionsHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const open = app.descriptors();
    {
        var peers: [3]Peer = undefined;
        for (&peers) |*p| try p.init();
        const n: usize = src.valueRangeAtMost(u8, 0, 3);

        // Mostly what holds, so that groups are made; each value is odd now and then, two or three in one input.
        var cfg = app.endpoint(src.value(bool));
        if (odd(S, src)) cfg.max_connections = pick(u32, S, src, &.{ 0, 1, 2, 7, (1 << 24) + 1, std.math.maxInt(u32) });
        if (odd(S, src)) cfg.cid_len = pick(u8, S, src, &.{ 0, 7, 20, 21, 255 });
        if (odd(S, src)) cfg.unproved_factor = pick(u8, S, src, &.{ 0, 1, 3, 255 });
        if (odd(S, src)) cfg.retry_from.handshakes = pick(u32, S, src, &.{ 0, 1, std.math.maxInt(u32) });
        if (odd(S, src)) cfg.ceiling = .{
            .octets = pick(u64, S, src, &.{ 0, quic.endpoint.Ceiling.least - 1, quic.endpoint.Ceiling.least, std.math.maxInt(u64) }),
        };
        var address_check: quic.endpoint.AddressCheck.Shared = .init(.{});
        if (odd(S, src)) cfg.address_check = &address_check;

        const reason: [70_000]u8 = @splat('r');
        var o: root.Options = .{ .address = .{ .ip4 = .loopback(0) }, .endpoint = cfg };
        if (odd(S, src)) o.address = target(S, src, 0);
        if (odd(S, src)) o.shared_port = false;
        if (src.value(bool)) o.steering = .off;
        if (odd(S, src)) o.recv_buffer = if (src.value(bool)) null else pick(u31, S, src, &.{ 0, 1, std.math.maxInt(u31) });
        if (odd(S, src)) o.send_buffer = pick(u31, S, src, &.{ 0, 1, std.math.maxInt(u31) });
        if (odd(S, src)) o.ip6_only = src.value(bool);
        o.gso = src.value(bool);
        o.gro = src.value(bool);
        if (odd(S, src)) o.receive_slots = pick(u16, S, src, &.{ 0, 1, udpio.batch_max, udpio.batch_max + 1, std.math.maxInt(u16) });
        if (odd(S, src)) o.handed = pick(u16, S, src, &.{ 0, 1, 2 });
        if (odd(S, src)) o.share_ns = pick(u64, S, src, &.{ 0, 1, 100 * std.time.ns_per_ms, 100 * std.time.ns_per_ms + 1, std.math.maxInt(u64) });
        if (src.value(bool)) o.close_ns = pick(u64, S, src, &.{ 0, 1, std.math.maxInt(u64) });
        if (odd(S, src)) o.close_code = std.math.maxInt(u62);
        if (odd(S, src)) o.close_reason = reason[0..pick(usize, S, src, &.{ 1, 1200, 70_000 })];
        var given: Sockets = .{};
        defer given.deinit();
        given.init();

        var g: app.Group = undefined;
        const made = if (src.value(bool)) blk: {
            break :blk g.init(gpa, io, peers[0..n], o);
        } else blk: {
            if (src.valueRangeAtMost(u8, 0, 3) != 0) {
                o.address = null;
                o.ip6_only = null;
            }
            var fds: [3]linux.fd_t = undefined;
            for (&fds, 0..) |*fd, i| fd.* = if (odd(S, src)) given.any(S, src) else given.fds[i];
            const k: usize = if (src.valueRangeAtMost(u8, 0, 9) == 0) src.valueRangeAtMost(u8, 0, 3) else n;
            break :blk g.initSockets(gpa, io, peers[0..n], fds[0..k], o);
        };
        if (made) {
            hit("made");
            defer g.deinit();
            // A few turns of a loop of the caller's, and the calls beside it.
            for (0..src.valueRangeAtMost(u8, 0, 6)) |_| {
                const w = &g.workers[src.index(g.workers.len)];
                switch (src.valueRangeAtMost(u8, 0, 4)) {
                    0 => _ = g.turn(w.index) catch {},
                    1 => w.sendNonQuic(target(S, src, g.address().getPort()), if (src.value(bool)) null else target(S, src, 1), "x") catch {},
                    2 => {
                        // Before `connect`, a client's refusal is what is asked for.
                        w.connect(.{ .remote = target(S, src, g.address().getPort()), .tls = &app.client_tls }, null) catch {};
                    },
                    3 => _ = w.move(.{ .socket = given.any(S, src) }) catch {},
                    else => g.setAddressCheck(.{
                        .retry_from = src.value(u32),
                        .unproved_factor = src.value(u8),
                        .retries_per_second = src.value(u24),
                    }),
                }
                _ = g.stats(src.index(g.workers.len));
                _ = g.addressCheck();
            }
            if (src.value(bool)) g.stop(.{ .grace_ns = pick(u64, S, src, &.{ 0, 1, std.math.maxInt(u64) }) });
        } else |_| hit("refused");
    }
    try testing.expectEqual(open, app.descriptors());
}

// ── calls in any order ──────────────────────────────────────────────────────

/// An App that does from inside its hooks what an App may do from there, as its dice say.
const Wild = struct {
    peer: Peer,
    dice: std.Random.DefaultPrng = .init(0),
    worker: ?*Server.Worker = null,
    given: *const Sockets = undefined,
    far: Address = undefined,
    /// Calls left, so that hooks that call hooks end.
    calls: u32 = 0,

    const Server = root.Group(Wild);
    const plain: quic.connection.Config = .{ .grease = false };

    pub const Conn = struct { link: root.Link, id: ?quic.StreamId = null, sent: bool = false };

    /// What the hooks and the test itself call with.
    fn call(a: *Wild, comptime S: type, src: *S) void {
        const w = a.worker orelse return;
        switch (src.valueRangeAtMost(u8, 0, 9)) {
            0, 1 => {
                const to: root.Move = if (src.valueRangeAtMost(u8, 0, 2) == 0)
                    .{ .socket = if (src.value(bool)) w.socket.net.handle else a.given.any(S, src) }
                else
                    .{ .address = if (src.value(bool)) null else target(S, src, a.far.getPort()) };
                if (w.move(to)) |m| {
                    hit("moved");
                    if (m.moved != 0) hit("migrating");
                } else |_| {}
            },
            2 => {
                const token: [2000]u8 = @splat(7);
                const remote = if (src.value(bool)) a.far else target(S, src, a.far.getPort());
                w.connect(.{
                    .remote = remote,
                    .tls = &app.client_tls,
                    .config = if (src.value(bool)) &plain else null,
                    .token = token[0..pick(usize, S, src, &.{ 0, 1, 16, 2000 })],
                }, null) catch return;
                hit("connected");
            },
            3 => {
                var data: [2048]u8 = undefined;
                src.bytes(&data);
                const size = pick(usize, S, src, &.{ 0, 1, 1200, 2048 });
                w.sendNonQuic(
                    target(S, src, a.far.getPort()),
                    if (src.value(bool)) null else target(S, src, w.address().getPort()),
                    data[0..size],
                ) catch return;
                hit("sent");
            },
            4 => if (src.valueRangeAtMost(u8, 0, 9) == 0) {
                w.stop(pick(u64, S, src, &.{ 0, std.time.ns_per_ms, std.math.maxInt(u64) }));
            },
            5 => for (w.entries) |slot| if (slot) |e| {
                e.link.wake();
                root.Link.wakeOpaque(&e.link);
            },
            6 => _ = w.endpointStats(),
            7 => _ = w.stats(),
            else => {},
        }
    }

    fn roll(a: *Wild) void {
        if (a.calls == 0) return;
        var r: testkit.fuzz.driver.Rng = .{ .r = a.dice.random() };
        if (r.valueRangeAtMost(u8, 0, 5) != 0) return;
        a.calls -= 1;
        a.call(testkit.fuzz.driver.Rng, &r);
    }

    pub fn incoming(a: *Wild, in: *const quic.endpoint.Incoming) root.Decision {
        a.roll();
        const d = a.peer.incoming(in);
        return switch (a.dice.random().uintLessThan(u8, 8)) {
            0 => .refuse,
            1 => .retry,
            2 => .ignore,
            else => d,
        };
    }

    pub fn open(a: *Wild, s: *Conn, _: *quic.Connection, l: *root.Link, _: ?*anyopaque) error{NoRoom}!void {
        s.* = .{ .link = l.* };
        a.roll();
        if (a.dice.random().uintLessThan(u8, 16) == 0) return error.NoRoom;
    }

    pub fn drive(a: *Wild, s: *Conn, c: *quic.Connection, now: quic.Instant) root.Turn {
        a.roll();
        while (c.event()) |x| switch (x) {
            .stream_opened => |dir| while (c.acceptStream(dir) catch null) |_| {},
            else => {},
        };
        if (c.side == .client and !s.sent and c.state == .confirmed) {
            if (c.openStream(.uni)) |id| {
                _ = c.write(id, "hello") catch 0;
                c.finish(id) catch {};
                s.sent = true;
            } else |_| {}
        }
        return switch (a.dice.random().uintLessThan(u8, 32)) {
            0 => .done,
            1 => .again,
            2 => .{ .wait = now -| 1 },
            3 => .{ .wait = std.math.maxInt(u64) },
            else => .{ .wait = null },
        };
    }

    pub fn gone(a: *Wild, _: *Conn) void {
        a.roll();
    }

    pub fn notice(a: *Wild, _: *Conn, _: *quic.Connection, _: quic.connection.Notice) void {
        a.roll();
    }

    pub fn stayed(a: *Wild, _: *Conn, _: *quic.Connection, _: root.StayError) void {
        hit("stayed");
        a.roll();
    }

    pub fn unopened(a: *Wild, _: ?*anyopaque) void {
        a.roll();
    }

    pub fn nonQuic(a: *Wild, _: *Server.Worker, _: *const root.NonQuic) void {
        hit("non-quic");
        a.roll();
    }

    pub fn idle(a: *Wild) bool {
        a.roll();
        return true;
    }
};

/// A datagram as `w`'s socket could have given it: random octets, a long header, or a short one for a connection
/// that is there.
fn datagram(comptime S: type, src: *S, w: *Wild.Server.Worker, out: []u8) []u8 {
    const len: usize = pick(usize, S, src, &.{ 0, 1, 5, 21, 1200, 1500, 4096 });
    const d = out[0..len];
    src.bytes(d);
    if (len < 30) return d;
    switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => {
            d[0] |= 0xc0;
            std.mem.writeInt(u32, d[1..5], pick(u32, S, src, &.{ 0, 1, 0x6b3343cf, 0x0a0a0a0a }), .big);
            d[5] = pick(u8, S, src, &.{ 0, 8, 20, 21, 255 });
        },
        1 => for (w.entries) |slot| if (slot) |e| {
            const c = w.e.get(e.h) orelse continue;
            d[0] = 0x40 | (d[0] & 0x3f);
            const cid = c.local_cid.slice();
            @memcpy(d[1..][0..cid.len], cid);
            hit("to a connection");
            break;
        },
        2 => d[0] &= 0x3f,
        else => {},
    }
    return d;
}

fn callsHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const open = app.descriptors();
    {
        var given: Sockets = .{};
        defer given.deinit();
        given.init();
        var peer: Peer = undefined;
        try peer.init();
        var far: app.Group = undefined;
        const at: Address = .{ .ip4 = .loopback(0) };
        try app.make(&far, gpa, (&peer)[0..1], .{ .address = at, .endpoint = app.endpoint(true), .close_ns = 0 });
        defer far.deinit();

        const takes = src.value(bool);
        const workers: usize = if (src.valueRangeAtMost(u8, 0, 3) == 0) 2 else 1;
        var wild: [2]Wild = .{ .{ .peer = undefined }, .{ .peer = undefined } };
        for (&wild) |*a| {
            try a.peer.init();
            a.dice = .init(src.value(u64));
            a.given = &given;
            a.far = far.address();
            a.calls = src.valueRangeAtMost(u32, 0, 12);
        }
        var o: root.Options = .{
            .address = if (src.valueRangeAtMost(u8, 0, 3) == 0) world.every4 else at,
            .endpoint = app.endpoint(takes),
            .close_ns = 0,
            .steering = .off,
            .receive_slots = pick(u16, S, src, &.{ 1, 4 }),
            .share_ns = pick(u64, S, src, &.{ 1, std.time.ns_per_ms }),
        };
        o.endpoint.connection = &Wild.plain;
        if (src.value(bool)) o.endpoint.ceiling = .{ .octets = pick(u64, S, src, &.{ quic.endpoint.Ceiling.least, 1 << 22 }) };
        var middle: Wild.Server = undefined;
        try middle.init(gpa, io, wild[0..workers], o);
        defer middle.deinit();
        for (middle.workers, 0..) |*w, i| wild[i].worker = w;

        var near: app.Group = undefined;
        var near_peer: Peer = undefined;
        try near_peer.init();
        try app.make(&near, gpa, (&near_peer)[0..1], .{ .address = at, .endpoint = app.endpoint(false), .close_ns = 0 });
        defer near.deinit();

        var posted: [2]Posted = .{ .{}, .{} };
        var in: [8192]u8 = undefined;
        var left: [2]bool = @splat(false);
        for (0..src.valueRangeAtMost(u8, 1, 24)) |_| {
            const i = src.index(workers);
            const w = &middle.workers[i];
            if (w.phase == .left) continue;
            switch (src.valueRangeAtMost(u8, 0, 5)) {
                0 => near.workers[0].connect(.{ .remote = world.at(at, middle.address().getPort()), .tls = &app.client_tls }, null) catch {},
                1 => wild[i].call(S, src),
                2 => wild[i].call(S, src),
                3 => {
                    // What the kernel gives is of the socket's family.
                    var from: Address = switch (w.socket.address()) {
                        .ip4 => .{ .ip4 = .loopback(0) },
                        .ip6 => .{ .ip6 = .loopback(0) },
                    };
                    from.setPort(switch (src.valueRangeAtMost(u8, 0, 3)) {
                        0 => 0,
                        1 => src.value(u16),
                        else => far.address().getPort(),
                    });
                    const d = datagram(S, src, w, &in);
                    if (w.got.len == 0) arrives(w, from, d, if (src.value(bool)) null else src.value(u32));
                },
                4 => if (!posted[i].waiting) {
                    // Not the same task again before it has run.
                    posted[i].waiting = middle.post(i, &posted[i].task);
                },
                else => middle.setAddressCheck(.{ .retry_from = src.value(u32), .unproved_factor = src.value(u8), .retries_per_second = src.value(u24) }),
            }
            for (0..src.valueRangeAtMost(u8, 0, 4)) |_| {
                for (0..workers) |k| if (!left[k]) {
                    left[k] = try middle.turn(k) == .left;
                };
                _ = try far.turn(0);
                _ = try near.turn(0);
                try io.sleep(.fromMicroseconds(50), .awake);
            }
        }
        middle.stop(.{});
        for (0..3000) |_| {
            for (0..workers) |k| if (!left[k]) {
                left[k] = try middle.turn(k) == .left;
            };
            if (left[0] and (workers == 1 or left[1])) break;
            _ = try far.turn(0);
            _ = try near.turn(0);
            try io.sleep(.fromMicroseconds(100), .awake);
        } else return error.NeverLeft;
        for (0..workers) |k| if (middle.stats(k).handed_out != 0) hit("handed over");
    }
    try testing.expectEqual(open, app.descriptors());
}

fn arrives(w: *Wild.Server.Worker, from: Address, data: []u8, drops: ?u32) void {
    w.slots[0] = .{ .from = from, .data = data, .meta = .{ .drops = drops }, .truncated = false, .control_truncated = false };
    w.got = w.slots[0..1];
}

fn run(comptime harness: anytype, seeds: usize) !void {
    for (0..seeds) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        var prng: std.Random.DefaultPrng = .init(seed);
        var src: testkit.fuzz.driver.Rng = .{ .r = prng.random() };
        try harness(testkit.fuzz.driver.Rng, &src, testing.allocator);
    }
}

test "sweep: any options and any caller's sockets are an error or a group that ends" {
    try run(optionsHarness, 150);
}

test "sweep: calls in any order, from the hooks too, and any datagram: no panic, and the worker leaves" {
    try run(callsHarness, 40);
}

const Posted = struct {
    task: Wild.Server.Task = .{ .func = ran },
    waiting: bool = false,

    fn ran(t: *Wild.Server.Task, _: *Wild.Server.Worker) void {
        const p: *Posted = @fieldParentPtr("task", t);
        p.waiting = false;
    }
};

test "fuzz driver: QUICIO_OPTIONS_FUZZ" {
    try testkit.fuzz.driver.run(optionsHarness, .{ .prefix = "QUICIO_OPTIONS_FUZZ", .name = "quicio-options" });
}

test "fuzz driver: QUICIO_CALLS_FUZZ" {
    try testkit.fuzz.driver.run(callsHarness, .{ .prefix = "QUICIO_CALLS_FUZZ", .name = "quicio-calls", .default_limit_ms = 20_000 });
}
