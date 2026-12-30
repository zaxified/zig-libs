// SPDX-License-Identifier: MIT

//! A worker with two sockets, after a move: which of them something belongs to, and what becomes of whatever is on
//! one that is given up or breaks.

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
const testkit = @import("testkit");
const root = @import("root.zig");
const app = @import("test_app.zig");
const deaf = @import("move_test.zig").deaf;
const world = @import("test_world.zig");
const World = world.World;
const Group = app.Group;
const Peer = app.Peer;
const Worker = Group.Worker;
const Address = quic.Address;
const io = app.io;
const ip4 = world.ip4;
const at = world.at;
const every4 = world.every4;
const every6 = world.every6;
const bound = world.bound;
const connection = world.connection;
const entryOf = world.entryOf;
const over = world.over;
const proved = world.proved;
const failed = world.failed;
const alone = world.alone;
const breakIt = world.breakIt;
const arrives = world.arrives;

fn isOpen(s: *const udpio.Socket) bool {
    return linux.errno(linux.fcntl(s.net.handle, linux.F.GETFD, 0)) == .SUCCESS;
}

/// What the epoll instance of `w` tells of `s`; null: it is not in it.
pub fn watched(w: *const Worker, s: *const udpio.Socket) !?u32 {
    var path: [64]u8 = undefined;
    const fd: linux.fd_t = @intCast(linux.open(try std.mem.printSentinel(&path, "/proc/self/fdinfo/{d}", .{w.both}, 0), .{}, 0));
    defer _ = linux.close(fd);
    var text: [4096]u8 = undefined;
    const n = linux.read(fd, &text, text.len);
    if (linux.errno(n) != .SUCCESS) return testkit.skip("no /proc here", .{});
    var lines = std.mem.tokenizeScalar(u8, text[0..n], '\n');
    while (lines.next()) |line| {
        var words = std.mem.tokenizeAny(u8, line, " :\t");
        if (!std.mem.eql(u8, words.next() orelse continue, "tfd")) continue;
        const it = try std.fmt.parseInt(linux.fd_t, words.next().?, 10);
        _ = words.next();
        if (it == s.net.handle) return try std.fmt.parseInt(u32, words.next().?, 16);
    }
    return null;
}

test "the socket a worker cannot do without is the one whose failures count, and whose good receives make up for them" {
    // Of one that takes clients the listener, which is the one before a move; else the one it moved to.
    for ([_]bool{ true, false }) |takes| {
        errdefer std.debug.print("takes clients: {}\n", .{takes});
        var x: World = .{};
        try x.init(.{ .takes = takes });
        defer x.deinit();
        const w = x.worker();
        connection(w, &x.out[0]).peer_no_migration = true;
        _ = try w.move(.{ .address = ip4(2) });
        const needed = if (takes) &w.prior.?.socket else &w.socket;
        const other = if (takes) &w.socket else &w.prior.?.socket;
        var tx = try bound(ip4(1), .{});
        defer tx.close(io);

        w.strange = 99;
        const before = w.counts.messages;
        try tx.send(io, .{ .to = &needed.address(), .data = "x" });
        while (w.counts.messages == before) try x.round();
        try testing.expectEqual(@as(u32, 0), w.strange);

        // It breaks, and the other one goes on hearing: that must not hide it.
        try breakIt(needed);
        w.strange = 97;
        const ended = for (0..2000) |_| {
            try tx.send(io, .{ .to = &other.address(), .data = "x" });
            _ = x.middle.turn(0) catch |err| break err;
            try io.sleep(.fromMilliseconds(1), .awake);
        } else return error.Blind;
        try testing.expectEqual(error.SocketFailed, ended);
    }
}

test "a client that came to a socket of a move hears it when that socket is given up, or breaks" {
    for ([_]bool{ false, true }) |breaks| {
        for ([_]Address{ ip4(2), every4 }) |to| {
            errdefer std.debug.print("breaks: {}, to {any}\n", .{ breaks, to });
            var x: World = .{};
            try x.init(.{ .takes = true, .out = 0 });
            defer x.deinit();
            const w = x.worker();
            _ = try w.move(.{ .address = to });
            try x.begin(&x.near, &x.in, at(ip4(2), w.socket.address().getPort()));
            try x.quiet();
            const c = x.taken();
            if (breaks) {
                try breakIt(&w.socket);
                while (w.prior != null) try x.round();
            } else _ = try w.move(.{ .address = ip4(3) });
            // Nothing can come from there any more, and from another address nothing may.
            try testing.expect(c.isOver());
            if (breaks) continue;
            try x.until(&x.in, over);
            try testing.expectEqual(.peer, x.in.closed.?);
        }
    }
}

test "a socket on the port of a wildcard one is refused: which of the two something belongs to could not be told" {
    const reuse: u32 = 1;
    for ([_]bool{ false, true }) |wild_first| {
        const fds: [2]linux.fd_t = .{ @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0)), @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0)) };
        defer for (fds) |fd| {
            _ = linux.close(fd);
        };
        var port: u16 = 0;
        for (fds, [_]bool{ wild_first, !wild_first }) |fd, wild| {
            _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&reuse), 4);
            var name: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = if (wild) 0 else std.mem.nativeToBig(u32, 0x7f000001) };
            if (linux.errno(linux.bind(fd, @ptrCast(&name), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return testkit.loopbackSkip("no such loopback here", .{});
            var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            _ = linux.getsockname(fd, @ptrCast(&name), &len);
            port = std.mem.bigToNative(u16, name.port);
        }
        var peer: Peer = undefined;
        try peer.init();
        var g: Group = undefined;
        try g.initSockets(testing.allocator, io, (&peer)[0..1], fds[0..1], .{ .endpoint = app.endpoint(true), .close_ns = 0 });
        defer g.deinit();
        const w = &g.workers[0];
        try testing.expectError(error.InvalidSocket, w.move(.{ .socket = fds[1] }));
        // The same of the socket before, which is still there.
        _ = try w.move(.{ .address = ip4(1) });
        try testing.expectError(error.InvalidSocket, w.move(.{ .socket = fds[1] }));
        try testing.expectError(error.InvalidSocket, w.move(.{ .socket = fds[0] }));
    }
}

test "what the kernel dropped is the sum of both sockets, and no move takes it back" {
    var x: World = .{};
    try x.init(.{ .takes = true });
    defer x.deinit();
    const w = x.worker();
    var data = "x".*;
    const from = at(ip4(1), 9);
    const Step = struct { prior: bool, drops: ?u32, sum: u64 };
    arrives(w, from, &data, 5);
    try x.round();
    try testing.expectEqual(@as(u64, 5), x.middle.stats(0).kernel_drops);
    _ = try w.move(.{ .address = ip4(2) });
    // Each socket counts for itself, from its beginning.
    for ([_]Step{
        .{ .prior = false, .drops = 2, .sum = 7 },
        .{ .prior = true, .drops = 6, .sum = 8 },
        .{ .prior = true, .drops = null, .sum = 8 },
        .{ .prior = false, .drops = 2, .sum = 8 },
        // It was in the queue before those were dropped.
        .{ .prior = false, .drops = 1, .sum = 8 },
        .{ .prior = false, .drops = 2, .sum = 8 },
    }) |s| {
        arrives(w, from, &data, s.drops);
        w.got_prior = s.prior;
        try x.round();
        try testing.expectEqual(s.sum, x.middle.stats(0).kernel_drops);
    }
    _ = try w.move(.{ .address = ip4(3) });
    arrives(w, from, &data, 1);
    try x.round();
    try testing.expectEqual(@as(u64, 9), x.middle.stats(0).kernel_drops);
    // Back on the listener alone.
    try breakIt(&w.socket);
    while (w.prior != null) try x.round();
    arrives(w, from, &data, 7);
    try x.round();
    try testing.expectEqual(@as(u64, 10), x.middle.stats(0).kernel_drops);
}

fn onlySix(s: *const udpio.Socket) bool {
    var only: u32 = 2;
    var len: linux.socklen_t = @sizeOf(u32);
    _ = linux.getsockopt(s.net.handle, linux.SOL.IPV6, linux.IPV6.V6ONLY, std.mem.asBytes(&only), &len);
    return only == 1;
}

test "the socket of a move is for IPv6 only if that was asked for, or the wildcard before was" {
    const Case = struct { at: Address, only: ?bool, want: bool };
    for ([_]Case{
        .{ .at = every6, .only = false, .want = false },
        .{ .at = every6, .only = true, .want = true },
        .{ .at = .{ .ip6 = .loopback(0) }, .only = false, .want = false },
        // The kernel says "only IPv6" of every socket on one address.
        .{ .at = .{ .ip6 = .loopback(0) }, .only = null, .want = false },
        .{ .at = .{ .ip6 = .loopback(0) }, .only = true, .want = true },
        // From IPv4 it has said nothing yet.
        .{ .at = ip4(1), .only = true, .want = true },
    }) |c| {
        errdefer std.debug.print("at {any}, only {?}\n", .{ c.at, c.only });
        var peer: Peer = undefined;
        try peer.init();
        var g: Group = undefined;
        try app.make(&g, testing.allocator, (&peer)[0..1], .{ .address = c.at, .ip6_only = c.only, .endpoint = app.endpoint(false), .close_ns = 0 });
        defer g.deinit();
        const w = &g.workers[0];
        _ = try w.move(.{ .address = if (c.at == .ip4) every6 else null });
        try testing.expectEqual(c.want, onlySix(&w.socket));
        // An IPv4 address all the same.
        _ = try w.move(.{ .address = ip4(1) });
        try testing.expect(w.socket.address().ip6.eql(.fromAny(at(ip4(1), w.socket.address().getPort()))));
        // And every one of them.
        for ([_]?Address{ every4, null, .{ .ip6 = .loopback(0) }, null }) |to| {
            _ = try w.move(.{ .address = to });
            if (to == null) try testing.expectEqual(c.want, onlySix(&w.socket));
        }
    }
    // Of a caller's socket nobody has said it, but the socket.
    for ([_]bool{ true, false }) |only| {
        var own = try bound(every6, .{ .ip6_only = only });
        defer own.close(io);
        var peer: Peer = undefined;
        try peer.init();
        var g: Group = undefined;
        try g.initSockets(testing.allocator, io, (&peer)[0..1], &.{own.net.handle}, .{ .endpoint = app.endpoint(false), .close_ns = 0 });
        defer g.deinit();
        const w = &g.workers[0];
        _ = try w.move(.{ .address = .{ .ip6 = .loopback(0) } });
        _ = try w.move(.{ .address = null });
        try testing.expectEqual(only, onlySix(&w.socket));
        // Nor of one that a move brought.
        var other = try bound(every6, .{ .ip6_only = !only });
        defer other.close(io);
        for ([_]root.Move{ .{ .socket = other.net.handle }, .{ .address = .{ .ip6 = .loopback(0) } }, .{ .address = null } }) |to| _ = try w.move(to);
        try testing.expectEqual(!only, onlySix(&w.socket));
    }
}

test "descriptors: a move that finds none left changes nothing, and after the end none is left open" {
    const open = app.descriptors();
    {
        var x: World = .{};
        try x.init(.{ .takes = true });
        defer x.deinit();
        const w = x.worker();
        const before = app.descriptors();
        const here = w.socket.address();
        // One is free: the socket gets it, and there is none for the epoll instance.
        const free = linux.dup(w.socket.net.handle);
        _ = linux.close(@intCast(free));
        var old: linux.rlimit = undefined;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getrlimit(.NOFILE, &old)));
        {
            const few: linux.rlimit = .{ .cur = free + 1, .max = old.max };
            try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setrlimit(.NOFILE, &few)));
            defer _ = linux.setrlimit(.NOFILE, &old);
            const more = linux.dup(w.socket.net.handle);
            if (more != free) return testkit.skip("the limit on descriptors does not reach the kernel", .{});
            _ = linux.close(@intCast(more));
            try testing.expectError(error.ProcessFdQuotaExceeded, w.move(.{ .address = ip4(2) }));
        }
        try testing.expectEqual(before, app.descriptors());
        try testing.expect(w.prior == null and w.both == -1 and w.socket.address().eql(&here));
        _ = try w.move(.{ .address = ip4(2) });
        try testing.expectEqual(before + 2, app.descriptors());
    }
    try testing.expectEqual(open, app.descriptors());
}

fn movesAsProved(x: *World) anyerror!bool {
    const w = x.worker();
    const c = connection(w, &x.out[0]);
    const here = w.socket.address();
    if (!c.path.validated or !c.path.local.eql(&here)) return false;
    // The proof is as fresh as it can be: the connection has had no turn since.
    if (entryOf(w, &x.out[0]).home.eql(&here)) return error.TooLate;
    _ = try w.move(.{ .address = ip4(3) });
    return true;
}

test "a move in the turn that brought the proof: the socket it was proved on is the one that is kept" {
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    const w = x.worker();
    _ = try w.move(.{ .address = ip4(2) });
    const b = w.socket.address();
    try x.between(movesAsProved);
    try testing.expect(w.prior.?.socket.address().eql(&b));
    try testing.expect(try x.carries(&x.middle, &x.out[0]));
}

test "a socket on which nothing was proved is the one that goes, and who cannot move on returns to the one before" {
    for ([_]bool{ false, true }) |forbidden| {
        errdefer std.debug.print("forbidden: {}\n", .{forbidden});
        var dead = try deaf(ip4(2));
        defer dead.close(io);
        var x: World = .{};
        try x.init(.{});
        defer x.deinit();
        const w = x.worker();
        const a = w.socket.address();
        const c = connection(w, &x.out[0]);
        try testing.expectEqual(root.Moved{ .moved = 1 }, try w.move(.{ .socket = dead.net.handle }));
        // One that begins there proves nothing: its handshake is not over.
        try x.post(&x.middle, &x.out[1], x.far.address());
        for (0..50) |_| try x.round();
        c.peer_no_migration = forbidden;
        try testing.expectEqual(root.Moved{ .moved = @intFromBool(!forbidden), .stayed = 1 + @as(u32, @intFromBool(forbidden)) }, try w.move(.{ .address = ip4(3) }));
        try testing.expect(w.prior.?.socket.address().eql(&a));
        try testing.expect(isOpen(&dead));
        if (forbidden) {
            try testing.expectEqual(@as(?root.StayError, error.Disabled), x.out[0].stayed);
            try testing.expect(c.path.local.eql(&a));
        } else try x.until(&x.out[0], proved);
        // It had nowhere to go.
        try x.until(&x.out[1], over);
        try testing.expect(try x.carries(&x.middle, &x.out[0]));
        try testing.expectEqual(!forbidden, w.prior == null);
        try testing.expect(!failed(&x.out[0]));
    }
}

test "a connection the App has done with is not asked to move" {
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    const w = x.worker();
    x.out[0].leave.store(true, .release);
    x.out[0].link.wake();
    try x.until(&x.out[0], over);
    try testing.expectEqual(@as(u32, 1), w.live);
    try testing.expectEqual(root.Moved{}, try w.move(.{ .address = ip4(2) }));
    try testing.expectEqual(@as(?root.StayError, null), x.out[0].stayed);
}

test "a client's connection stays because it is a client's, whatever the new socket reaches" {
    var x: World = .{};
    try x.init(.{ .takes = true, .at = .{ .ip6 = .loopback(0) }, .asked = .{ .ip6 = .loopback(0) }, .near = every6, .out = 0, .in = true });
    defer x.deinit();
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try x.worker().move(.{ .address = ip4(1) }));
    try testing.expectEqual(@as(?root.StayError, error.NotClient), x.apps[1].stayed_here);
    try testing.expect(try x.carries(&x.near, &x.in));
}

const Opening = struct {
    var w: *Worker = undefined;
    var said: root.MoveError!root.Moved = error.Closing;

    fn moves(p: *Peer) void {
        p.open_trap = null;
        said = w.move(.{ .address = ip4(2) });
    }

    fn movesAtTheEnd(p: *Peer) void {
        p.gone_trap = null;
        p.quits = false;
        said = w.move(.{ .address = ip4(3) });
    }
};

test "a move out of App.open: a connection that is not open yet hears nothing of it, then or later" {
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    const w = x.worker();
    Opening.w = w;
    x.apps[1].open_trap = Opening.moves;
    try x.begin(&x.middle, &x.out[1], x.far.address());
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try Opening.said);
    try testing.expectEqual(@as(?root.StayError, null), x.out[1].stayed);
    try x.until(&x.out[0], proved);
    try x.quiet();
    try testing.expectEqual(root.Moved{ .moved = 2 }, try w.move(.{ .address = ip4(3) }));
    for (x.out[0..2]) |*j| try testing.expectEqual(@as(?root.StayError, null), j.stayed);
}

const Staying = struct {
    var x: *World = undefined;
    var forbidden: bool = undefined;
    var to: linux.fd_t = undefined;
    var said: root.MoveError!root.Moved = undefined;
    var calls: u32 = 0;

    fn moves(_: *Peer) void {
        calls += 1;
        if (calls != 1) return;
        const w = x.worker();
        for (x.out[0..2]) |*j| if (j.stayed == null) {
            connection(w, j).peer_no_migration = forbidden;
        };
        said = w.move(.{ .socket = to });
    }
};

test "a move out of App.stayed: who has not heard yet that it stayed hears what became of it in the last one" {
    for ([_]bool{ false, true }) |forbidden| {
        errdefer std.debug.print("forbidden: {}\n", .{forbidden});
        var own = try bound(ip4(2), .{});
        defer own.close(io);
        var x: World = .{};
        try x.init(.{ .out = 2 });
        defer x.deinit();
        Staying.x = &x;
        Staying.forbidden = forbidden;
        Staying.to = own.net.handle;
        Staying.calls = 0;
        x.apps[1].stayed_trap = Staying.moves;
        // Neither has a way to its peer from there.
        try testing.expectEqual(root.Moved{ .stayed = 2 }, try x.worker().move(.{ .address = .{ .ip6 = .loopback(0) } }));
        const stay: u32 = @intFromBool(forbidden);
        try testing.expectEqual(root.Moved{ .moved = 2 - stay, .stayed = stay }, try Staying.said);
        var told = [2]u32{ 0, 0 };
        for (x.out[0..2]) |*j| if (j.stayed) |why| switch (why) {
            error.AddressFamilyUnsupported => told[0] += 1,
            error.Disabled => told[1] += 1,
            else => return error.WrongReason,
        };
        try testing.expectEqual([2]u32{ 1, stay }, told);
        // And once.
        try testing.expectEqual(1 + stay, Staying.calls);
        for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
    }
}

test "a move out of App.gone: the connection the App has done with is no reason to keep a socket, and its peer is told" {
    for ([_]bool{ true, false }) |takes| {
        errdefer std.debug.print("takes clients: {}\n", .{takes});
        var x: World = .{};
        try x.init(.{ .takes = takes, .out = 2 });
        defer x.deinit();
        const w = x.worker();
        const a = w.socket.address();
        connection(w, &x.out[0]).peer_no_migration = true;
        _ = try w.move(.{ .address = ip4(2) });
        try x.until(&x.out[1], proved);
        try x.quiet();
        Opening.w = w;
        x.apps[1].gone_trap = Opening.movesAtTheEnd;
        x.apps[1].quits = true;
        x.out[1].link.wake();
        try x.until(&x.out[1], over);
        try testing.expectEqual(root.Moved{ .stayed = 1 }, try Opening.said);
        try testing.expect(w.prior.?.socket.address().eql(&a));
        try x.until(&x.apps[0], struct {
            fn f(p: *Peer) bool {
                return p.gone_count.load(.acquire) == 1;
            }
        }.f);
    }
}

test "the kept batch: it waits for its own socket while that is there, and gets one more try when it goes" {
    const Case = struct {
        way: enum { staying, moved, current_broken, prior_broken },
        /// How often the socket is full after the first time.
        more: u8,
        lost: u64,
        sent: u64,
    };
    for ([_]Case{
        .{ .way = .staying, .more = 9, .lost = 0, .sent = 0 },
        .{ .way = .moved, .more = 0, .lost = 0, .sent = 1 },
        .{ .way = .moved, .more = 9, .lost = 1, .sent = 0 },
        .{ .way = .current_broken, .more = 9, .lost = 1, .sent = 0 },
        .{ .way = .prior_broken, .more = 9, .lost = 1, .sent = 0 },
    }) |c| {
        errdefer std.debug.print("{t}, {d} more\n", .{ c.way, c.more });
        var x: World = .{};
        try x.init(.{ .takes = c.way != .prior_broken, .out = 2 });
        defer x.deinit();
        const w = x.worker();
        // The first stays on the socket before.
        connection(w, &x.out[0]).peer_no_migration = true;
        _ = try w.move(.{ .address = ip4(2) });
        try x.until(&x.out[1], proved);
        try x.quiet();
        const on_prior = c.way == .staying or c.way == .prior_broken;
        const j = if (on_prior) &x.out[0] else &x.out[1];
        const s = if (on_prior) &w.prior.?.socket else &w.socket;
        try x.fill(j, s, c.more);
        const before = w.counts;
        switch (c.way) {
            .staying, .moved => {
                _ = try w.move(.{ .address = ip4(3) });
                try testing.expectEqual(before.sends + c.sent, w.counts.sends);
            },
            .current_broken, .prior_broken => {
                connection(w, &x.out[0]).peer_no_migration = false;
                try breakIt(s);
                _ = try x.middle.turn(0);
            },
        }
        try testing.expectEqual(before.lost + c.lost, w.counts.lost);
        try testing.expectEqual(c.way == .staying, w.kept != null);
        try testing.expectEqual(c.way == .staying, w.e.blocked);
        if (c.way == .staying) w.prior.?.socket.again_faults = 0;
        // Who was on it goes on, and what was lost is sent again.
        try x.quiet();
        try testing.expect(w.kept == null);
        for (x.out[0..2]) |*k| try testing.expect(try x.carries(&x.middle, k));
    }
}

test "the socket before breaks at a client: who was on it goes on from the other one at once, or is closed" {
    for ([_]bool{ true, false }) |reaches| {
        errdefer std.debug.print("reaches: {}\n", .{reaches});
        // From a dual-stack socket the peer would have another address, and its connection cannot take that.
        var six = try bound(every6, .{ .ip6_only = false });
        defer six.close(io);
        var x: World = .{};
        try x.init(.{});
        defer x.deinit();
        const w = x.worker();
        const c = connection(w, &x.out[0]);
        c.peer_no_migration = true;
        try testing.expectEqual(root.Moved{ .stayed = 1 }, try w.move(if (reaches) .{ .address = ip4(2) } else .{ .socket = six.net.handle }));
        try x.quiet();
        c.peer_no_migration = false;
        try breakIt(&w.prior.?.socket);
        const sends = w.counts.sends;
        _ = try x.middle.turn(0);
        try testing.expect(w.prior == null);
        try testing.expectEqual(!reaches, c.isOver());
        if (!reaches) continue;
        try testing.expect(c.path.local.eql(&w.socket.address()));
        // Nothing else would have woken it for this.
        try testing.expect(w.counts.sends > sends);
        try x.until(&x.out[0], proved);
        try testing.expect(try x.carries(&x.middle, &x.out[0]));
    }
}

test "the socket of a move breaks at a worker that takes clients: all is as before the move" {
    for ([_]enum { own, callers, callers_six }{ .own, .callers, .callers_six }) |kind| {
        errdefer std.debug.print("{t}\n", .{kind});
        const open = app.descriptors();
        {
            var x: World = .{};
            try x.init(.{ .takes = true, .at = every4, .asked = ip4(2), .in = true });
            defer x.deinit();
            const w = x.worker();
            const listens = w.socket.address();
            const before = app.descriptors();
            var theirs: ?udpio.Socket = switch (kind) {
                .own => null,
                .callers => try bound(ip4(2), .{}),
                .callers_six => try bound(.{ .ip6 = .loopback(0) }, .{}),
            };
            defer if (theirs) |*s| s.close(io);
            _ = try w.move(if (theirs) |*s| .{ .socket = s.net.handle } else .{ .address = ip4(2) });
            if (kind != .callers_six) try x.until(&x.out[0], proved);
            try x.quiet();
            try breakIt(&w.socket);
            _ = try x.middle.turn(0);
            try testing.expect(w.prior == null);
            try testing.expect(w.socket.address().eql(&listens));
            // The epoll instance came, and what is the caller's is still there.
            try testing.expectEqual(before + 1 + @intFromBool(theirs != null), app.descriptors());
            try testing.expect(connection(w, &x.out[0]).path.local.eql(&listens));
            try testing.expect(try x.carries(&x.middle, &x.out[0]));
            try testing.expect(try x.carries(&x.near, &x.in));
            try x.begin(&x.middle, &x.out[1], x.far.address());
        }
        try testing.expectEqual(open, app.descriptors());
    }
}

test "one turn takes what both sockets have" {
    for ([_]bool{ false, true }) |takes| {
        var x: World = .{};
        try x.init(.{ .takes = takes });
        defer x.deinit();
        const w = x.worker();
        connection(w, &x.out[0]).peer_no_migration = true;
        _ = try w.move(.{ .address = ip4(2) });
        try x.quiet();
        var tx = try bound(ip4(1), .{});
        defer tx.close(io);
        const both = [2]Address{ w.socket.address(), w.prior.?.socket.address() };
        // One after the other, so that each is once the one that is read first.
        for ([_][]const Address{ both[0..1], both[1..2], both[0..1], both[0..1], both[1..2], both[1..2], &both }) |to| {
            const before = w.counts.messages;
            for (to) |*a| try tx.send(io, .{ .to = a, .data = "x" });
            _ = try x.middle.turn(0);
            try testing.expectEqual(before + to.len, w.counts.messages);
        }
    }
}

test "a client on wildcards answers a challenge from the socket it was asked at" {
    for ([_]u8{ 8, 0 }) |cid_len| {
        errdefer std.debug.print("cid_len {d}\n", .{cid_len});
        var x: World = .{};
        try x.init(.{ .at = every4, .cid_len = cid_len });
        defer x.deinit();
        const w = x.worker();
        const a = w.socket.address().getPort();
        _ = try w.move(.{ .address = null });
        try x.say(&x.middle, &x.out[0]);
        // The server sees it come from elsewhere, and asks at both; what arrives there is looked at on the way.
        const f = &x.far.workers[0];
        x.middle.shared.share_ns = 0;
        const answered = for (0..500) |_| {
            // The question at the old one comes first, and alone: with the new one proved it is none any more.
            w.read_prior = false;
            _ = try x.middle.turn(0);
            try io.sleep(.fromMilliseconds(1), .awake);
            if (f.got.len == 0) f.got = try f.socket.tryReceive(.init(f.slots, f.controls, f.in));
            const from_a = for (f.got) |*d| {
                if (d.from.getPort() == a) break true;
            } else false;
            if (from_a) break true;
            _ = try x.far.turn(0);
        } else false;
        try testing.expect(answered);
    }
}

test "on a wildcard a client is answered from the address it asks, wherever else the worker has moved" {
    for ([_]Address{ every4, ip4(3) }) |to| {
        errdefer std.debug.print("to {any}\n", .{to});
        var x: World = .{};
        try x.init(.{ .takes = true, .at = every4, .asked = ip4(2), .in = true });
        defer x.deinit();
        const w = x.worker();
        const port = w.socket.address().getPort();
        _ = try w.move(.{ .address = to });
        try x.quiet();
        try testing.expect(try x.carries(&x.near, &x.in));
        // A new one, and one that comes to the other socket.
        var more: [2]app.Job = undefined;
        try x.begin(&x.near, &more[0], at(ip4(2), port));
        try x.begin(&x.near, &more[1], at(if (to.eql(&every4)) ip4(2) else to, w.socket.address().getPort()));
        // And one that goes elsewhere itself.
        _ = try x.near.workers[0].move(.{ .address = null });
        try x.until(&x.in, proved);
        try testing.expect(try x.carries(&x.near, &x.in));
        try testing.expectEqual(@as(u64, 0), connection(&x.near.workers[0], &x.in).stats.dropped_address);
    }
}

test "the path a connection falls back to is gone: the App is told the socket it goes on from" {
    var dead = try deaf(ip4(2));
    defer dead.close(io);
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    const w = x.worker();
    _ = try w.move(.{ .socket = dead.net.handle });
    try breakIt(&w.prior.?.socket);
    try x.round();
    try testing.expect(w.prior == null);
    try x.until(&x.out[0], failed);
    try testing.expect(x.out[0].migrated.?.eql(&dead.address()));
}

fn leavesAsProved(x: *World) anyerror!bool {
    const w = x.worker();
    const c = connection(w, &x.out[0]);
    if (!c.path.validated or !c.path.local.eql(&w.socket.address())) return false;
    c.peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(3) });
    return true;
}

test "a proof is told of the socket it was made on, also when that has gone in the same turn" {
    var x: World = .{};
    try x.init(.{ .takes = true });
    defer x.deinit();
    const w = x.worker();
    _ = try w.move(.{ .address = ip4(2) });
    const b = w.socket.address();
    try x.between(leavesAsProved);
    try testing.expectEqual(@as(u32, 1), x.out[0].proofs.load(.acquire));
    try testing.expect(x.out[0].migrated.?.eql(&b));
    try testing.expect(over(&x.out[0]));
}

test "a connection whose path names no socket: on to one that reaches its peer, or closed, and nothing leaves from another" {
    const Case = struct { at: Address, to: ?Address, other_family: bool };
    for ([_]Case{
        .{ .at = ip4(1), .to = ip4(2), .other_family = false },
        .{ .at = ip4(1), .to = ip4(2), .other_family = true },
        .{ .at = every6, .to = null, .other_family = true },
    }) |c| {
        errdefer std.debug.print("{any}\n", .{c});
        var x: World = .{};
        try x.init(.{ .at = c.at });
        defer x.deinit();
        const w = x.worker();
        _ = try w.move(.{ .address = c.to });
        try x.until(w, alone);
        try x.quiet();
        const conn = connection(w, &x.out[0]);
        // As if its socket had gone, and it had the peer's address in the form that one had it in.
        conn.path.local = at(ip4(9), 9);
        if (c.other_family) conn.path.remote = switch (conn.path.remote) {
            .ip4 => |a| .{ .ip6 = .fromIp4(a) },
            .ip6 => |a| .{ .ip4 = std.Io.net.Ip4Address.fromIp6(a).? },
        };
        const sends = w.counts.sends;
        w.e.wake(entryOf(w, &x.out[0]).h);
        _ = try x.middle.turn(0);
        try testing.expectEqual(c.other_family, conn.isOver());
        if (c.other_family) {
            for (0..20) |_| _ = try x.middle.turn(0);
            try testing.expectEqual(sends, w.counts.sends);
        } else {
            try testing.expect(conn.path.local.eql(&w.socket.address()));
            try testing.expect(try x.carries(&x.middle, &x.out[0]));
        }
    }
}

test "a connection that asks at the socket that goes returns to where it was proved, also if it may not move" {
    // A client goes to and fro: it is proved on the newer socket, and asks at the older when that is given up.
    {
        var x: World = .{};
        try x.init(.{ .out = 2 });
        defer x.deinit();
        const w = x.worker();
        const a = w.socket.address();
        connection(w, &x.out[0]).peer_no_migration = true;
        _ = try w.move(.{ .address = ip4(2) });
        const b = w.socket.address();
        try x.until(&x.out[1], proved);
        try x.quiet();
        const c = connection(w, &x.out[1]);
        try c.migrate(w.now, a);
        c.peer_no_migration = true;
        const sends = w.counts.sends;
        try testing.expectEqual(root.Moved{ .stayed = 2 }, try w.move(.{ .address = ip4(3) }));
        // The other one has nowhere to go, and says so from there.
        try testing.expect(connection(w, &x.out[0]).isOver());
        try testing.expectEqual(sends + 1, w.counts.sends);
        try testing.expect(c.path.local.eql(&b));
        try testing.expect(try x.carries(&x.middle, &x.out[1]));
    }
    // The socket breaks before anybody has answered there.
    {
        var dead = try deaf(ip4(2));
        defer dead.close(io);
        var x: World = .{};
        try x.init(.{ .takes = true });
        defer x.deinit();
        const w = x.worker();
        const listens = w.socket.address();
        const c = connection(w, &x.out[0]);
        _ = try w.move(.{ .socket = dead.net.handle });
        try x.round();
        c.peer_no_migration = true;
        try breakIt(&w.socket);
        _ = try x.middle.turn(0);
        try testing.expect(w.prior == null and !c.isOver());
        try testing.expect(c.path.local.eql(&listens));
        try testing.expect(try x.carries(&x.middle, &x.out[0]));
    }
}

test "a connection that asks at the socket that goes, and was proved at none that is left, says that it ends" {
    // Or the App has done with it, and that has not been said yet: the other socket, not this one, is full.
    for ([_]bool{ false, true }) |done| {
        errdefer std.debug.print("done: {}\n", .{done});
        var x: World = .{};
        try x.init(.{ .out = 2 });
        defer x.deinit();
        const w = x.worker();
        const c = connection(w, &x.out[1]);
        c.peer_no_migration = true;
        _ = try w.move(.{ .address = ip4(2) });
        try x.until(&x.out[0], proved);
        try x.quiet();
        c.peer_no_migration = false;
        try c.migrate(w.now, w.socket.address());
        c.peer_no_migration = true;
        // From here on nobody answers.
        _ = try w.move(.{ .address = ip4(3) });
        try testing.expect(!c.isOver());
        try testing.expect(c.path.local.eql(&w.prior.?.socket.address()));
        const entry = entryOf(w, &x.out[1]);
        if (done) {
            _ = try x.middle.turn(0);
            x.apps[1].quits = true;
            w.e.wake(entry.h);
            w.e.blocked = true;
        }
        // As if the other one had been proved now.
        entryOf(w, &x.out[0]).home = w.socket.address();
        w.unsure = true;
        const sends = w.counts.sends;
        _ = try x.middle.turn(0);
        try testing.expect(w.prior == null);
        try testing.expect(c.isOver());
        try testing.expectEqual(done, entry.done);
        if (done) try testing.expectEqual(sends + 1, w.counts.sends);
        x.apps[1].quits = false;
        try testing.expect(!anyOver(&x.far.workers[0]));
        for (0..300) |_| {
            _ = try x.far.turn(0);
            if (anyOver(&x.far.workers[0])) break;
            try io.sleep(.fromMilliseconds(1), .awake);
        } else return error.PeerNotTold;
    }
}

fn anyOver(w: *Worker) bool {
    for (w.entries) |slot| if (slot) |e| if (w.e.get(e.h).?.isOver()) return true;
    return false;
}

test "a client that opened at the socket of a move, and has another address now: it is told all the same when that goes" {
    var x: World = .{};
    try x.init(.{ .takes = true, .out = 0, .near = ip4(1) });
    defer x.deinit();
    const w = x.worker();
    _ = try w.move(.{ .address = ip4(2) });
    try x.begin(&x.near, &x.in, w.socket.address());
    try x.quiet();
    _ = try x.near.workers[0].move(.{ .address = ip4(4) });
    try x.say(&x.near, &x.in);
    for (0..50) |_| {
        _ = try x.near.turn(0);
        _ = try x.middle.turn(0);
        if (!x.taken().path.validated) break;
    } else return error.NotFollowed;
    // Both of its paths are at this one.
    _ = try w.move(.{ .address = ip4(3) });
    try testing.expect(x.taken().isOver());
    for (0..300) |_| {
        if (over(&x.in)) break;
        try x.round();
    } else return error.PeerNotTold;
}

test "the last word of a connection the App has done with waits for its own socket, whatever socket goes" {
    var x: World = .{};
    try x.init(.{ .takes = true, .in = true });
    defer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(2) });
    try x.quiet();
    // The listener is full, by the connection that stayed there.
    try x.fill(&x.out[0], &w.prior.?.socket, 100);
    const taken = for (w.entries) |slot| {
        if (slot) |e| if (!e.client) break e;
    } else unreachable;
    x.apps[1].quits = true;
    w.e.wake(taken.h);
    _ = try x.middle.turn(0);
    x.apps[1].quits = false;
    try testing.expect(taken.done);
    const lost = w.counts.lost;
    _ = try w.move(.{ .address = ip4(3) });
    try testing.expectEqual(lost, w.counts.lost);
    w.prior.?.socket.again_faults = 0;
    for (0..300) |_| {
        if (over(&x.in)) break;
        try x.round();
    } else return error.PeerNotTold;
}

test "a worker that never moved answers whatever address was asked, by its socket" {
    var x: World = .{};
    try x.init(.{ .takes = true, .out = 0 });
    defer x.deinit();
    const w = x.worker();
    var rx = try bound(ip4(1), .{});
    defer rx.close(io);
    // A client's first packet of a version nobody has, at an address the socket has not: as steered there by a program
    // of the kernel's.
    var data: [1200]u8 = @splat(0);
    data[0..6].* = "\xc0\x1a\x2a\x3a\x4a\x08".*;
    data[14] = 8;
    arrives(w, rx.address(), &data, null);
    w.slots[0].meta.local = ip4(9);
    _ = try x.middle.turn(0);
    var slots: [1]udpio.Datagram = undefined;
    var controls: [1]udpio.Batch.Control = undefined;
    var buffer: [2048]u8 = undefined;
    const got = try rx.receive(io, .init(&slots, &controls, &buffer), .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    try testing.expect(got[0].from.eql(&w.address()));
}

/// What came together with the peer's close, and is not read yet: when that was seen, and when the App has its turn.
const Last = struct {
    var x: *World = undefined;
    var how: enum { moves, gone } = undefined;
    var before: u64 = 0;
    var after: ?u64 = null;

    fn over(_: *World) anyerror!bool {
        const w = x.worker();
        const c = connection(w, &x.out[0]);
        if (!c.isOver()) return false;
        before = c.streams.unread();
        x.apps[1].drive_trap = driven;
        switch (how) {
            .moves => _ = try w.move(.{ .address = ip4(3) }),
            // As if its socket had gone before that.
            .gone => c.path.local = at(ip4(9), 9),
        }
        return true;
    }

    fn driven(p: *Peer) void {
        p.drive_trap = null;
        after = connection(x.worker(), &x.out[0]).streams.unread();
    }
};

test "what came with the peer's close is there for the App, also if the socket goes in that turn" {
    for ([_]@TypeOf(Last.how){ .moves, .gone }) |how| {
        errdefer std.debug.print("{t}\n", .{how});
        var x: World = .{};
        try x.init(.{});
        defer x.deinit();
        Last.x = &x;
        Last.how = how;
        Last.after = null;
        const f = &x.far.workers[0];
        const h = for (f.entries) |slot| {
            if (slot) |e| break e.h;
        } else unreachable;
        const c = f.e.get(h).?;
        const id = try c.openStream(.uni);
        try testing.expectEqual(@as(usize, 5), try c.write(id, "hello"));
        try c.finish(id);
        f.e.wake(h);
        _ = try x.far.turn(0);
        c.close(7, "bye");
        f.e.wake(h);
        _ = try x.far.turn(0);
        // Both are on their way to the first socket.
        _ = try x.worker().move(.{ .address = ip4(2) });
        try x.between(Last.over);
        try testing.expectEqual(@as(u64, 5), Last.before);
        for (0..50) |_| {
            if (Last.after != null) break;
            _ = try x.middle.turn(0);
        }
        try testing.expectEqual(@as(?u64, 5), Last.after);
    }
}

test "a sleeper is woken by the socket that was full, by one that is deaf not at all, and by none that was let go" {
    const OUT = linux.EPOLL.OUT;
    var own = try bound(ip4(2), .{});
    defer own.close(io);
    var x: World = .{};
    try x.init(.{ .out = 2 });
    defer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = true;
    _ = try w.move(.{ .socket = own.net.handle });
    try x.until(&x.out[1], proved);
    try x.quiet();
    for ([_]bool{ true, false }) |before| {
        errdefer std.debug.print("before: {}\n", .{before});
        const full = if (before) &w.prior.?.socket else &w.socket;
        const other = if (before) &w.socket else &w.prior.?.socket;
        try x.fill(&x.out[if (before) 0 else 1], full, 200);
        while (try x.middle.turn(0) != .wait) {}
        try testing.expectEqual(@as(u32, OUT), (try watched(w, full)).? & OUT);
        try testing.expectEqual(@as(u32, 0), (try watched(w, other)).? & OUT);
        full.again_faults = 0;
        try x.quiet();
        for ([_]*const udpio.Socket{ full, other }) |s| try testing.expectEqual(@as(u32, 0), (try watched(w, s)).? & OUT);
    }
    w.deaf_until = std.math.maxInt(u64);
    _ = try x.middle.turn(0);
    for ([_]*const udpio.Socket{ &w.socket, &w.prior.?.socket }) |s| try testing.expectEqual(@as(?u32, null), try watched(w, s));
    w.deaf_until = 0;
    _ = try x.middle.turn(0);
    for ([_]*const udpio.Socket{ &w.socket, &w.prior.?.socket }) |s| try testing.expect(try watched(w, s) != null);
    // The caller's goes, and stays the caller's.
    _ = try w.move(.{ .address = ip4(3) });
    try testing.expect(own.net.handle == w.prior.?.socket.net.handle);
    try x.until(w, alone);
    try testing.expect(isOpen(&own));
    try testing.expectEqual(@as(?u32, null), try watched(w, &own));
}

test "what came to a socket that has gone since, and was not looked at, is lost" {
    var x: World = .{};
    try x.init(.{});
    defer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(2) });
    try x.quiet();
    connection(w, &x.out[0]).peer_no_migration = false;
    var data = "xy".*;
    for (w.slots[0..2], 0..) |*d, i| d.* = .{ .from = at(ip4(1), 9), .data = data[i..][0..1], .meta = .{}, .truncated = false, .control_truncated = false };
    w.got = w.slots[0..2];
    w.got_prior = true;
    // One of them a turn; and as if the last connection had left the socket.
    const share = x.middle.shared.share_ns;
    x.middle.shared.share_ns = 0;
    entryOf(w, &x.out[0]).home = w.socket.address();
    w.unsure = true;
    _ = try x.middle.turn(0);
    x.middle.shared.share_ns = share;
    try testing.expect(w.prior == null);
    try testing.expectEqual(@as(usize, 0), w.got.len);
}

test "a caller's socket given back is not counted again for what it dropped before" {
    for ([_]bool{ false, true }) |back| {
        errdefer std.debug.print("back: {}\n", .{back});
        var a = try bound(ip4(2), .{ .recv_buffer = 1 });
        defer a.close(io);
        var peer: Peer = undefined;
        try peer.init();
        var g: Group = undefined;
        try g.initSockets(testing.allocator, io, (&peer)[0..1], &.{a.net.handle}, .{ .endpoint = app.endpoint(false), .recv_buffer = null, .close_ns = 0 });
        defer g.deinit();
        const w = &g.workers[0];
        var tx = try bound(ip4(1), .{});
        defer tx.close(io);
        const to = a.address();
        const data: [1000]u8 = @splat(0x41);
        for (0..50) |_| try tx.send(io, .{ .to = &to, .data = &data });
        for (0..5) |_| _ = try g.turn(0);
        try tx.send(io, .{ .to = &to, .data = &data });
        for (0..5) |_| _ = try g.turn(0);
        const dropped = g.stats(0).kernel_drops;
        try testing.expect(dropped > 0 and dropped < 50);
        if (back) {
            _ = try w.move(.{ .address = ip4(3) });
            try testing.expect(w.prior == null);
            _ = try w.move(.{ .socket = a.net.handle });
        }
        try tx.send(io, .{ .to = &to, .data = &data });
        for (0..5) |_| _ = try g.turn(0);
        try testing.expectEqual(dropped, g.stats(0).kernel_drops);
    }
}

test "the last word of a connection the App has done with, held back by a full socket that goes: it leaves from there or not at all" {
    for ([_]enum { stays, goes, goes_full }{ .stays, .goes, .goes_full }) |how| {
        errdefer std.debug.print("{t}\n", .{how});
        var x: World = .{};
        try x.init(.{ .takes = true });
        defer x.deinit();
        const w = x.worker();
        _ = try w.move(.{ .address = ip4(2) });
        try x.until(&x.out[0], proved);
        try x.begin(&x.near, &x.in, w.socket.address());
        try x.quiet();
        try x.fill(&x.out[0], &w.socket, 100);
        // The App ends the client's connection now.
        const taken = for (w.entries) |slot| {
            if (slot) |e| if (!e.client) break e;
        } else unreachable;
        x.apps[1].quits = true;
        w.e.wake(taken.h);
        _ = try x.middle.turn(0);
        x.apps[1].quits = false;
        try testing.expect(taken.done);
        const listens = w.prior.?.socket;
        // The kept batch of the other connection has the first try, and has it in vain.
        if (how != .goes_full) w.socket.again_faults = @intFromBool(how == .goes);
        if (how != .stays) _ = try w.move(.{ .address = ip4(3) });
        // What leaves by the listener now, seen at the peer's socket.
        const near = &x.near.workers[0];
        for (0..5) |_| _ = try x.middle.turn(0);
        near.got = try near.socket.tryReceive(.init(near.slots, near.controls, near.in));
        for (near.got) |*d| try testing.expect(!d.from.eql(&listens.address()));
        if (how == .goes_full) {
            try testing.expectEqual(@as(usize, 0), near.got.len);
            continue;
        }
        for (0..300) |_| {
            if (over(&x.in)) break;
            try x.round();
        } else return error.PeerNotTold;
    }
}

/// How many datagrams wait at `s`; none after that.
fn waiting(s: *udpio.Socket) !usize {
    var slots: [4]udpio.Datagram = undefined;
    var controls: [4]udpio.Batch.Control = undefined;
    const buffer = try testing.allocator.alloc(u8, 4 << 16);
    defer testing.allocator.free(buffer);
    var n: usize = 0;
    while (true) {
        const got = try s.tryReceive(.init(&slots, &controls, buffer));
        if (got.len == 0) return n;
        n += got.len;
    }
}

fn follow(x: *World, rogue: *udpio.Socket) !void {
    const w = x.worker();
    // The client's next packet, taken on its way to the listener and sent on to the other socket from elsewhere.
    try x.say(&x.near, &x.in);
    var slots: [4]udpio.Datagram = undefined;
    var controls: [4]udpio.Batch.Control = undefined;
    const buffer = try testing.allocator.alloc(u8, 4 << 16);
    defer testing.allocator.free(buffer);
    for (0..50) |_| {
        _ = try x.near.turn(0);
        const got = try w.prior.?.socket.tryReceive(.init(&slots, &controls, buffer));
        for (got) |*d| try rogue.send(io, .{ .to = &w.socket.address(), .data = d.data });
        if (got.len != 0) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    } else return error.Stuck;
    for (0..50) |_| {
        _ = try x.middle.turn(0);
        if (x.taken().path.local.eql(&w.socket.address())) return;
    }
    return error.NotFollowed;
}

test "a client's connection that somebody's copy of a packet drew to the socket of a move is not lost with that" {
    for ([_]bool{ false, true }) |moves| {
        errdefer std.debug.print("moves: {}\n", .{moves});
        var x: World = .{};
        try x.init(.{ .takes = true, .out = 0, .in = true });
        defer x.deinit();
        const w = x.worker();
        _ = try w.move(.{ .address = ip4(2) });
        try x.quiet();
        var rogue = try bound(ip4(4), .{});
        defer rogue.close(io);
        try follow(&x, &rogue);
        try testing.expect(!x.taken().path.validated);
        // Asked whether he receives there, in this turn or, if its time was over, in the next.
        for (0..50) |_| {
            if (try waiting(&rogue) != 0) break;
            _ = try x.middle.turn(0);
        } else return error.NotAsked;
        if (moves) _ = try w.move(.{ .address = ip4(3) });
        try testing.expect(!x.taken().isOver());
        if (moves) {
            // Until it is back nothing leaves for the stranger: it would come from another address.
            for (0..3) |_| _ = try x.middle.turn(0);
            try testing.expectEqual(@as(usize, 0), try waiting(&rogue));
            try testing.expect(!x.taken().isOver());
        }
        // The peer at its old address answers, or the proof runs out: back there.
        try testing.expect(try x.carries(&x.near, &x.in));
    }
}

const Coming = struct {
    var w: *Worker = undefined;
    fn moves(p: *Peer) void {
        p.trap = null;
        _ = w.move(.{ .address = ip4(3) }) catch unreachable;
    }
};

test "a move out of App.incoming: the client that came to the socket that goes keeps no place" {
    var x: World = .{};
    try x.init(.{ .takes = true, .out = 0 });
    defer x.deinit();
    const w = x.worker();
    Coming.w = w;
    _ = try w.move(.{ .address = ip4(2) });
    x.apps[1].trap = Coming.moves;
    try x.post(&x.near, &x.in, w.socket.address());
    for (0..50) |_| try x.round();
    try testing.expect(x.apps[1].trap == null);
    for (w.entries) |slot| if (slot) |e| {
        const c = w.e.get(e.h).?;
        errdefer std.debug.print("{t} at {f}, sockets {f} and {f}\n", .{ c.state, c.path.local, w.socket.address(), w.prior.?.socket.address() });
        try testing.expect(c.isOver());
    };
}

test "sendNonQuic leaves by the socket its address names, whichever family and shape the two have" {
    const Case = struct { takes: bool, first: Address, then: Address };
    for ([_]Case{
        .{ .takes = true, .first = ip4(1), .then = every4 },
        .{ .takes = true, .first = every4, .then = ip4(2) },
        .{ .takes = true, .first = every6, .then = ip4(2) },
        .{ .takes = true, .first = .{ .ip6 = .loopback(0) }, .then = every4 },
        .{ .takes = false, .first = every4, .then = every4 },
        .{ .takes = false, .first = every6, .then = ip4(2) },
        .{ .takes = false, .first = ip4(1), .then = every4 },
    }) |c| {
        errdefer std.debug.print("{any}\n", .{c});
        const far = ip4(1);
        const lone = c.first == .ip6 and c.first.ip6.isLoopBack();
        var x: World = .{};
        try x.init(.{ .takes = c.takes, .at = c.first, .far = far, .out = if (lone) 0 else 1 });
        defer x.deinit();
        const w = x.worker();
        if (!lone) connection(w, &x.out[0]).peer_no_migration = true;
        _ = try w.move(.{ .address = c.then });
        try testing.expect(w.prior != null);
        var rx = try bound(ip4(1), .{});
        defer rx.close(io);
        for ([_]*const udpio.Socket{ &w.prior.?.socket, &w.socket }) |s| {
            const a = s.address();
            const old = std.Io.net.Ip4Address.fromAny(a);
            const wild = switch (a) {
                inline else => |y| std.mem.allEqual(u8, &y.bytes, 0),
            } or (old != null and std.mem.allEqual(u8, &old.?.bytes, 0));
            var from = if (wild) at(ip4(7), a.getPort()) else a;
            if (a == .ip6 and from == .ip4) {
                const four = from.ip4;
                from = .{ .ip6 = .fromIp4(four) };
            }
            const said = w.sendNonQuic(rx.address(), from, "x");
            if (std.Io.net.Ip4Address.fromAny(from) == null) {
                try testing.expectError(error.AddressFamilyUnsupported, said);
                continue;
            }
            try said;
            var slots: [1]udpio.Datagram = undefined;
            var controls: [1]udpio.Batch.Control = undefined;
            var buffer: [2048]u8 = undefined;
            const got = try rx.receive(io, .init(&slots, &controls, &buffer), .none);
            try testing.expect(got[0].from.eql(&.{ .ip4 = std.Io.net.Ip4Address.fromAny(from).? }));
        }
    }
}

fn atSecondProof(j: *app.Job) bool {
    return j.proofs.load(.acquire) == 2;
}

test "a worker that takes clients, moved twice, the second way dead: its own connection ends on the listener" {
    var dead = try deaf(ip4(3));
    defer dead.close(io);
    var x: World = .{};
    try x.init(.{ .takes = true });
    defer x.deinit();
    const w = x.worker();
    const listens = w.socket.address();
    _ = try w.move(.{ .address = ip4(2) });
    try x.until(&x.out[0], proved);
    try x.quiet();
    _ = try w.move(.{ .socket = dead.net.handle });
    try x.until(&x.out[0], atSecondProof);
    try x.quiet();
    try testing.expect(connection(w, &x.out[0]).path.local.eql(&listens));
    x.out[0].leave.store(true, .release);
    x.out[0].link.wake();
    try x.until(w, noneLive);
}

fn noneLive(w: *Worker) bool {
    return w.live == 0;
}

fn oneLive(w: *Worker) bool {
    return w.live == 1;
}

test "a client's connection on the socket before is not closed because another one there has ended" {
    for ([_]bool{ false, true }) |ends| {
        errdefer std.debug.print("ends: {}\n", .{ends});
        var dead = try deaf(ip4(3));
        defer dead.close(io);
        var x: World = .{};
        try x.init(.{ .out = 2 });
        defer x.deinit();
        const w = x.worker();
        const stays = connection(w, &x.out[0]);
        const goes = connection(w, &x.out[1]);
        goes.peer_no_migration = true;
        _ = try w.move(.{ .address = ip4(2) });
        const b = w.socket.address();
        try x.until(&x.out[0], proved);
        try x.quiet();
        goes.peer_no_migration = false;
        stays.peer_no_migration = true;
        _ = try w.move(.{ .socket = dead.net.handle });
        try x.until(&x.out[1], proved);
        try x.quiet();
        try testing.expect(stays.path.local.eql(&b) and goes.path.local.eql(&b));
        if (ends) {
            x.out[1].leave.store(true, .release);
            x.out[1].link.wake();
            try x.until(w, oneLive);
            try x.quiet();
        }
        try testing.expect(!stays.isOver());
        try testing.expect(try x.carries(&x.middle, &x.out[0]));
    }
}
