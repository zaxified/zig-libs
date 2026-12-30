// SPDX-License-Identifier: MIT

//! Sockets that were kept for the connections that could not leave them (`Options.kept_sockets`), turn by turn: how
//! they are read beside the others, what is told of them, what leaves by them, and when they go.

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
const root = @import("root.zig");
const app = @import("test_app.zig");
const world = @import("test_world.zig");
const watched = @import("two_sockets_test.zig").watched;
const whole = @import("walk_test.zig").whole;
const World = world.World;
const Job = app.Job;
const Worker = app.Group.Worker;
const Address = quic.Address;
const io = app.io;
const ip4 = world.ip4;
const at = world.at;
const every4 = world.every4;
const bound = world.bound;
const connection = world.connection;
const entryOf = world.entryOf;
const over = world.over;
const proved = world.proved;
const alone = world.alone;
const breakIt = world.breakIt;

/// `out[0]` may not move, and is alone at the socket the worker began with, which was kept for it; `out[1]` is at the
/// current one, on 127.0.0.3, and there is no third socket. `deinit` after it.
fn keptOne(x: *World, shape: World.Shape) !void {
    var s = shape;
    s.out = 2;
    s.kept_sockets = 1;
    try x.init(s);
    errdefer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = true;
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try w.move(.{ .address = ip4(2) }));
    try x.quiet();
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try w.move(.{ .address = ip4(3) }));
    try x.until(w, alone);
    try x.quiet();
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try whole(x);
}

/// Something of its server's waits for `j`'s connection at the socket that is at, and `middle` has not looked there.
fn waits(x: *World, j: *const Job) !void {
    const w = x.worker();
    try x.quiet();
    const out = w.counts.sends;
    try x.say(&x.middle, j);
    for (0..100) |_| {
        if (w.counts.sends != out) break;
        _ = try x.middle.turn(0);
    } else return error.Stuck;
    const back = x.far.stats(0).sends;
    for (0..2000) |_| {
        if (x.far.stats(0).sends != back) break;
        _ = try x.far.turn(0);
        try io.sleep(.fromMilliseconds(1), .awake);
    } else return error.Stuck;
    try io.sleep(.fromMilliseconds(2), .awake);
}

/// The network has said something about a datagram that left `s`, and nobody has looked yet.
fn told(s: *const udpio.Socket) !void {
    var fds = [1]linux.pollfd{.{ .fd = s.net.handle, .events = 0, .revents = 0 }};
    try testing.expectEqual(@as(usize, 1), linux.poll(&fds, 1, 1000));
    try testing.expect(fds[0].revents & linux.POLL.ERR != 0);
}

fn nobodyElse(w: *Worker) bool {
    return w.live == 1;
}

test "kept sockets, two of them: each has a place of its own, is read in its turn, and is the way out of who is there" {
    var x: World = .{};
    try x.init(.{ .out = 3, .kept_sockets = 2 });
    defer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = true;
    try testing.expectEqual(root.Moved{ .moved = 2, .stayed = 1 }, try w.move(.{ .address = ip4(2) }));
    try x.quiet();
    connection(w, &x.out[1]).peer_no_migration = true;
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 2 }, try w.move(.{ .address = ip4(3) }));
    try x.quiet();
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 2 }, try w.move(.{ .address = ip4(1) }));
    try x.until(w, alone);
    try x.quiet();
    try testing.expectEqual(@as(u8, 2), w.left_n);
    try whole(&x);
    // Each of the three is at a socket of its own, and is heard there.
    const labels = [3]Address{ w.left[0].?.socket.address(), w.left[1].?.socket.address(), w.socket.address() };
    for (x.out[0..3], labels) |*j, label| {
        try testing.expect(connection(w, j).path.local.eql(&label));
        try testing.expect(try x.carries(&x.middle, j));
    }
    try x.quiet();
    // And its server knows it by that one: nothing of it left by another.
    const f = &x.far.workers[0];
    for (labels) |label| {
        const known = for (f.entries) |slot| {
            if (slot) |e| if (f.e.get(e.h).?.path.remote.eql(&label)) break true;
        } else false;
        try testing.expect(known);
    }
    try whole(&x);
}

test "kept sockets: they are read before the others every other time, and what one of them gave is not written over" {
    var x: World = .{};
    try keptOne(&x, .{});
    defer x.deinit();
    const w = x.worker();
    var tx = try bound(ip4(1), .{});
    defer tx.close(io);
    const share = x.middle.shared.share_ns;
    for ([_]bool{ true, false }) |kept_first| {
        errdefer std.debug.print("kept first: {}\n", .{kept_first});
        const j = &x.out[if (kept_first) 0 else 1];
        const c = connection(w, j);
        try waits(&x, j);
        // And something at the other socket, which this turn does not come to.
        const other = if (kept_first) w.socket.address() else w.left[0].?.socket.address();
        try tx.send(io, .{ .to = &other, .data = "x" });
        try io.sleep(.fromMilliseconds(2), .awake);
        const before = c.stats.packets_received;
        // One datagram a turn.
        x.middle.shared.share_ns = 0;
        w.left_first = !kept_first;
        _ = try x.middle.turn(0);
        x.middle.shared.share_ns = share;
        try testing.expect(c.stats.packets_received > before);
        try testing.expectEqual(@as(?u8, if (kept_first) 0 else null), w.got_left);
    }
    // One that has nothing does not hold up the others in a turn that asks it first.
    const c = connection(w, &x.out[1]);
    try waits(&x, &x.out[1]);
    const before = c.stats.packets_received;
    w.left_first = false;
    _ = try x.middle.turn(0);
    try testing.expect(c.stats.packets_received > before);
    try x.quiet();
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
}

test "kept sockets: what came to one of them stays when the socket before goes in that turn" {
    var x: World = .{};
    try x.init(.{ .out = 2, .kept_sockets = 1 });
    defer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(2) });
    try x.quiet();
    connection(w, &x.out[1]).peer_no_migration = true;
    try testing.expectEqual(root.Moved{ .stayed = 2 }, try w.move(.{ .address = ip4(3) }));
    try x.quiet();
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try testing.expect(w.prior != null);
    // Two datagrams at the socket that was kept, from two senders: one receive brings both, and neither is a part
    // of the other.
    var tx: [2]udpio.Socket = .{ try bound(ip4(1), .{}), try bound(ip4(1), .{}) };
    defer for (&tx) |*s| s.close(io);
    const kept = w.left[0].?.socket.address();
    for (&tx) |*s| try s.send(io, .{ .to = &kept, .data = "x" });
    try io.sleep(.fromMilliseconds(2), .awake);
    // One of them a turn, the socket that was kept first; and as if the last connection had left the socket before.
    const share = x.middle.shared.share_ns;
    x.middle.shared.share_ns = 0;
    connection(w, &x.out[1]).peer_no_migration = false;
    entryOf(w, &x.out[1]).home = w.socket.address();
    w.left_first = false;
    w.unsure = true;
    _ = try x.middle.turn(0);
    x.middle.shared.share_ns = share;
    try testing.expect(w.prior == null);
    try testing.expectEqual(@as(?u8, 0), w.got_left);
    try testing.expectEqual(@as(usize, 1), w.got.len);
    try x.quiet();
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
    try whole(&x);
}

test "kept sockets: a sleeper is woken by one of them, and not while the worker is deaf" {
    const IN = linux.EPOLL.IN;
    var x: World = .{};
    try keptOne(&x, .{});
    defer x.deinit();
    const w = x.worker();
    const k = &w.left[0].?.socket;
    while (try x.middle.turn(0) != .wait) {}
    try testing.expectEqual(@as(u32, IN), (try watched(w, k)).? & IN);
    w.deaf_until = std.math.maxInt(u64);
    _ = try x.middle.turn(0);
    try testing.expectEqual(@as(?u32, null), try watched(w, k));
    w.deaf_until = 0;
    _ = try x.middle.turn(0);
    try testing.expectEqual(@as(u32, IN), (try watched(w, k)).? & IN);
}

/// The address of a port where nobody is.
fn nobody() !Address {
    var closed = try bound(ip4(1), .{});
    defer closed.close(io);
    return closed.address();
}

test "kept sockets: what the network says about a datagram that left one is taken when the socket is read" {
    var x: World = .{};
    try keptOne(&x, .{ .icmp = true });
    defer x.deinit();
    const w = x.worker();
    const k = &w.left[0].?.socket;
    const to = try nobody();
    const before = w.counts.icmp_reports;
    try testing.expectEqual(@as(usize, 1), try k.trySend(.{ .to = &to, .data = "x" }));
    try told(k);
    // A look a moment ago is no reason to leave it there: the socket would wake the worker again and again.
    w.reported = w.shared.now();
    w.left_first = false;
    _ = try x.middle.turn(0);
    try testing.expectEqual(before + 1, w.counts.icmp_reports);
    try testing.expect(try x.carries(&x.middle, &x.out[0]));
}

test "kept sockets: one whose receive fails for want of memory is kept, what the network said is taken, and nothing is read for a while" {
    var x: World = .{};
    try keptOne(&x, .{ .icmp = true });
    defer x.deinit();
    const w = x.worker();
    const k = &w.left[0].?.socket;
    const to = try nobody();
    try testing.expectEqual(@as(usize, 1), try k.trySend(.{ .to = &to, .data = "x" }));
    try told(k);
    // `udpio`'s seam for a receive that fails; the type has no public name.
    var fault: @typeInfo(@typeInfo(@TypeOf(k.receive_fault)).optional.child).pointer.child = .{ .errno = .NOBUFS };
    k.receive_fault = &fault;
    const before = w.counts;
    w.left_first = false;
    _ = try x.middle.turn(0);
    k.receive_fault = null;
    try testing.expectEqual(@as(u16, 0), fault.count);
    try testing.expectEqual(before.receive_errors + 1, w.counts.receive_errors);
    try testing.expectEqual(before.icmp_reports + 1, w.counts.icmp_reports);
    try testing.expectEqual(@as(u8, 1), w.left_n);
    // What the socket has stays in it, and would wake the worker again at once.
    try testing.expectEqual(w.now + 10 * std.time.ns_per_ms, w.deaf_until);
    try io.sleep(.fromMilliseconds(12), .awake);
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
}

test "kept sockets: what a full one does not take is lost, and nothing waits for room there" {
    var x: World = .{};
    try keptOne(&x, .{});
    defer x.deinit();
    const w = x.worker();
    const k = &w.left[0].?.socket;
    const lost = w.counts.lost;
    try x.say(&x.middle, &x.out[0]);
    k.again_faults = 1;
    for (0..100) |_| {
        if (k.again_faults == 0) break;
        _ = try x.middle.turn(0);
    } else return error.Stuck;
    try testing.expect(w.kept == null);
    try testing.expect(!w.e.blocked);
    try testing.expectEqual(lost + 1, w.counts.lost);
    // Recovery finds out, and the other one never waited.
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
}

test "kept sockets: a socket of the caller's that is one of them is refused" {
    var x: World = .{};
    try keptOne(&x, .{});
    defer x.deinit();
    const w = x.worker();
    const copy: linux.fd_t = @intCast(linux.dup(w.left[0].?.socket.net.handle));
    defer _ = linux.close(copy);
    try testing.expectError(error.InvalidSocket, w.move(.{ .socket = copy }));
    try whole(&x);
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
}

test "kept sockets: one that breaks is given up at once, and who may move by then goes on from the current one" {
    var x: World = .{};
    try keptOne(&x, .{});
    defer x.deinit();
    const w = x.worker();
    const c = connection(w, &x.out[0]);
    c.peer_no_migration = false;
    try breakIt(&w.left[0].?.socket);
    const errors = w.counts.receive_errors;
    for (0..100) |_| {
        if (w.counts.receive_errors != errors) break;
        _ = try x.middle.turn(0);
    } else return error.Stuck;
    try testing.expectEqual(errors + 1, w.counts.receive_errors);
    try testing.expectEqual(@as(u8, 0), w.left_n);
    for (w.left) |slot| try testing.expect(slot == null);
    try testing.expect(!c.isOver());
    try testing.expect(c.path.local.eql(&w.socket.address()));
    try x.until(&x.out[0], proved);
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
    try whole(&x);
}

test "kept sockets: one whose connection moves on stays until that is proved elsewhere, and leaves no place taken" {
    var x: World = .{};
    try keptOne(&x, .{});
    defer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = false;
    try testing.expectEqual(root.Moved{ .moved = 2 }, try w.move(.{ .address = ip4(2) }));
    // Its path names another socket now, but this is where it was proved, and where it returns if the new way is dead.
    w.unsure = true;
    _ = try x.middle.turn(0);
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try x.until(&x.out[0], proved);
    try x.until(w, alone);
    try x.quiet();
    try testing.expectEqual(@as(u8, 0), w.left_n);
    for (w.left) |slot| try testing.expect(slot == null);
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
    // And the place is there for the next that cannot leave.
    connection(w, &x.out[1]).peer_no_migration = true;
    _ = try w.move(.{ .address = ip4(3) });
    try x.quiet();
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try w.move(.{ .address = ip4(1) }));
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try x.quiet();
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
    try whole(&x);
}

test "kept sockets: what came to one that goes, and was not looked at, is lost with it" {
    var x: World = .{};
    try keptOne(&x, .{});
    defer x.deinit();
    const w = x.worker();
    connection(w, &x.out[0]).peer_no_migration = false;
    _ = try w.move(.{ .address = ip4(2) });
    var data = "xy".*;
    for (w.slots[0..2], 0..) |*d, i| d.* = .{ .from = at(ip4(1), 9), .data = data[i..][0..1], .meta = .{}, .truncated = false, .control_truncated = false };
    w.got = w.slots[0..2];
    w.got_left = 0;
    // One of them a turn; and as if the connection had been proved at the new socket.
    const share = x.middle.shared.share_ns;
    x.middle.shared.share_ns = 0;
    entryOf(w, &x.out[0]).home = w.socket.address();
    w.unsure = true;
    _ = try x.middle.turn(0);
    x.middle.shared.share_ns = share;
    try testing.expectEqual(@as(u8, 0), w.left_n);
    try testing.expectEqual(@as(usize, 0), w.got.len);
    try testing.expect(w.got_left == null);
    try x.quiet();
    for (x.out[0..2]) |*j| try testing.expect(try x.carries(&x.middle, j));
    try whole(&x);
}

test "kept sockets, on a wildcard: who moves on from one answers what its server asks at the address it left from there" {
    var x: World = .{};
    try keptOne(&x, .{ .at = every4 });
    defer x.deinit();
    const w = x.worker();
    const a = w.left[0].?.socket.address().getPort();
    try testing.expect(w.left[0].?.wildcard);
    // The other one ends, so that the current socket goes with the move: the one that was kept is the only one
    // beside the new one.
    x.out[1].leave.store(true, .release);
    x.out[1].link.wake();
    try x.until(&x.out[1], over);
    try x.until(w, nobodyElse);
    try x.quiet();
    connection(w, &x.out[0]).peer_no_migration = false;
    try testing.expectEqual(root.Moved{ .moved = 1 }, try w.move(.{ .address = ip4(2) }));
    try testing.expect(w.prior == null);
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try x.say(&x.middle, &x.out[0]);
    // The server sees it come from elsewhere, and asks at both; what arrives there is looked at on the way.
    const f = &x.far.workers[0];
    x.middle.shared.share_ns = 0;
    const answered = for (0..500) |_| {
        // The question at the old one comes first, and alone: with the new one proved it is none any more.
        w.left_first = false;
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

test "kept sockets, at a worker that takes clients: what comes to the listener after one of them was read begins there" {
    var x: World = .{};
    try x.init(.{ .takes = true, .kept_sockets = 1 });
    defer x.deinit();
    const w = x.worker();
    const listener = w.socket.address();
    _ = try w.move(.{ .address = ip4(2) });
    try x.until(&x.out[0], proved);
    try x.quiet();
    connection(w, &x.out[0]).peer_no_migration = true;
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try w.move(.{ .address = ip4(3) }));
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try testing.expect(try x.carries(&x.middle, &x.out[0]));
    try x.begin(&x.near, &x.in, listener);
    try testing.expect(try x.carries(&x.near, &x.in));
    try testing.expect(try x.carries(&x.middle, &x.out[0]));
    try whole(&x);
}

test "kept sockets, at a worker that takes clients: a client that came to a wildcard one is answered from the address it asked" {
    var x: World = .{};
    try x.init(.{ .takes = true, .at = every4, .kept_sockets = 1 });
    defer x.deinit();
    const w = x.worker();
    _ = try w.move(.{ .address = every4 });
    try x.until(&x.out[0], proved);
    try x.quiet();
    // It comes to the socket of the move, at another address than the machine would answer from by itself.
    try x.begin(&x.near, &x.in, at(ip4(2), w.socket.address().getPort()));
    // It cannot be told to go elsewhere, and the socket is kept for it; the current one is on one address.
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try w.move(.{ .address = ip4(3) }));
    try x.quiet();
    try testing.expectEqual(@as(u8, 1), w.left_n);
    try testing.expect(w.left[0].?.wildcard);
    try testing.expect(try x.carries(&x.near, &x.in));
    try testing.expectEqual(@as(u64, 0), connection(&x.near.workers[0], &x.in).stats.dropped_address);
    try testing.expect(try x.carries(&x.middle, &x.out[0]));
    try whole(&x);
}
