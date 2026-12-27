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
fn watched(w: *const Worker, s: *const udpio.Socket) !?u32 {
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

test "a client's connection with an address that names no socket is answered from the listener" {
    // As one on IPv6 may have: the kernel names the address without its zone.
    var x: World = .{};
    try x.init(.{ .takes = true, .in = true });
    defer x.deinit();
    const w = x.worker();
    _ = try w.move(.{ .address = ip4(2) });
    try x.quiet();
    x.taken().path.local.ip4.bytes[3] = 77;
    x.near.workers[0].e.wake(entryOf(&x.near.workers[0], &x.in).h);
    try x.say(&x.near, &x.in);
    const c = connection(&x.near.workers[0], &x.in);
    const acked = c.stats.packets_received;
    for (0..200) |_| try x.round();
    try testing.expect(c.stats.packets_received > acked);
    try testing.expect(!x.taken().isOver());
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

test "a connection on its way back to a socket that goes: it hears that from there, and its peer too" {
    var x: World = .{};
    try x.init(.{ .out = 3 });
    defer x.deinit();
    const w = x.worker();
    const a = w.socket.address();
    // The first stays on A, the others are proved on B.
    connection(w, &x.out[0]).peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(2) });
    for (x.out[1..]) |*j| try x.until(j, proved);
    try x.quiet();
    // The last had been proved on one that is no more, and is asking at A.
    const c = connection(w, &x.out[2]);
    _ = try c.migrate(w.now, a);
    c.path.validated = false;
    entryOf(w, &x.out[2]).home = at(ip4(9), 9);
    c.peer_no_migration = true;
    const sends = w.counts.sends;
    _ = try w.move(.{ .address = ip4(3) });
    // Both that were on A.
    try testing.expect(c.isOver() and connection(w, &x.out[0]).isOver());
    try testing.expectEqual(sends + 2, w.counts.sends);
    try testing.expect(!connection(w, &x.out[1]).isOver());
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
    w.bound = 0;
    _ = try x.middle.turn(0);
    x.middle.shared.share_ns = share;
    try testing.expect(w.prior == null);
    try testing.expectEqual(@as(usize, 0), w.got.len);
}
