// SPDX-License-Identifier: MIT

//! A worker that moves to another socket, over loopback, where 127.0.0.2 is another local address.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
const testkit = @import("testkit");
const root = @import("root.zig");
const app = @import("test_app.zig");
const Group = app.Group;
const Pair = app.Pair;
const Job = app.Job;
const io = app.io;

fn ip4(last: u8) quic.Address {
    return .{ .ip4 = .{ .bytes = .{ 127, 0, 0, last }, .port = 0 } };
}

/// A task that moves its worker, or only looks at it.
const Mover = struct {
    task: Group.Task = .{ .func = run },
    to: ?root.Move = null,
    /// Before the move: as if the server had said `disable_active_migration`, which ours never does.
    forbid: bool = false,
    moved: root.MoveError!root.Moved = .{},
    two: bool = false,
    bound: u32 = 0,
    done: std.atomic.Value(u32) = .init(0),

    fn run(t: *Group.Task, w: *Group.Worker) void {
        const m: *Mover = @fieldParentPtr("task", t);
        if (m.forbid) for (w.entries) |slot| if (slot) |entry| {
            w.e.get(entry.h).?.peer_no_migration = true;
        };
        if (m.to) |to| m.moved = w.move(to);
        m.two = w.prior != null;
        m.bound = w.bound;
        m.done.store(1, .release);
    }

    /// Runs on `g`'s worker `i`, and waits for it.
    fn post(m: *Mover, g: *Group, i: usize) !void {
        m.done.store(0, .release);
        try testing.expect(g.post(i, &m.task));
        try app.until(&.{g}, &m.done, isSet);
    }

    fn isSet(x: *std.atomic.Value(u32)) bool {
        return x.load(.acquire) != 0;
    }
};

const Flight = struct { p: *Pair, job: *Job };

fn underway(f: Flight) bool {
    return f.p.sum("octets_received") > 200_000;
}

fn proofSeen(j: *Job) bool {
    return j.proofs.load(.acquire) + j.failures.load(.acquire) != 0;
}

fn settled(j: *Job) bool {
    return j.state.load(.acquire) == .settled;
}

fn over(j: *Job) bool {
    return j.state.load(.acquire) == .over;
}

/// A pair with a client on 127.0.0.1 and one connection that has `octets` to carry, and waits for `leave` after.
fn begin(p: *Pair, job: *Job, octets: u64) !void {
    try p.init(.{ .client_address = ip4(1) });
    errdefer p.deinit();
    try p.start();
    job.* = .{ .remote = p.server.address(), .octets = octets, .stay = true };
    try testing.expect(p.client.post(0, &job.task));
    if (octets > 1_000_000) try p.wait(Flight{ .p = p, .job = job }, underway);
}

fn end(p: *Pair, job: *Job) !void {
    try p.wait(job, settled);
    job.leave.store(true, .release);
    job.link.wake();
    try p.wait(job, over);
    try testing.expectEqual(job.octets, job.back);
}

fn skipIfNoSecond() !void {
    var s = udpio.Socket.bind(io, ip4(2), .{}) catch return testkit.loopbackSkip("no 127.0.0.2 here", .{});
    s.close(io);
}

test "a transfer goes on across a move, and the socket before is closed" {
    try skipIfNoSecond();
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var job: Job = undefined;
    try begin(p, &job, 8_000_000);
    defer p.deinit();
    const open = app.descriptors();
    const before = p.client.address();

    var m: Mover = .{ .to = .{ .address = ip4(2) } };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .moved = 1 }, try m.moved);
    try testing.expect(m.two);
    try p.wait(&job, proofSeen);
    try testing.expectEqual(@as(u32, 1), job.proofs.load(.acquire));
    try testing.expect(job.migrated.?.eql(&p.client.address()));
    try testing.expect(!job.migrated.?.eql(&before));
    try end(p, &job);

    var look: Mover = .{};
    try look.post(&p.client, 0);
    try testing.expect(!look.two);
    // The old socket went, the epoll instance came.
    try testing.expectEqual(open + 1, app.descriptors());
}

test "a move to the kernel's choice, twice, with nothing to carry" {
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var job: Job = undefined;
    try begin(p, &job, 100);
    defer p.deinit();
    try p.wait(&job, settled);
    const open = app.descriptors();
    var last = p.client.address();
    for (1..3) |n| {
        var m: Mover = .{ .to = .{ .address = null } };
        try m.post(&p.client, 0);
        try testing.expectEqual(root.Moved{ .moved = 1 }, try m.moved);
        const Seen = struct { j: *Job, n: usize };
        try p.wait(Seen{ .j = &job, .n = n }, struct {
            fn done(s: Seen) bool {
                return s.j.proofs.load(.acquire) >= s.n;
            }
        }.done);
        try testing.expect(!job.migrated.?.eql(&last));
        last = job.migrated.?;
        // The server has to have given another connection ID by now for the next move.
        try app.quiet(&p.client);
    }
    try testing.expectEqual(open + 1, app.descriptors());
    try end(p, &job);
}

/// A socket on `address` that hears nothing: a filter drops every datagram.
fn deaf(address: quic.Address) !udpio.Socket {
    var s = udpio.Socket.bind(io, address, .{}) catch return testkit.loopbackSkip("no such loopback here", .{});
    const Instruction = extern struct { code: u16, jt: u8, jf: u8, k: u32 };
    const drop = [_]Instruction{.{ .code = 0x06, .jt = 0, .jf = 0, .k = 0 }};
    const Program = extern struct { len: u16, filter: [*]const Instruction };
    const program: Program = .{ .len = drop.len, .filter = &drop };
    const rc = linux.setsockopt(s.net.handle, linux.SOL.SOCKET, linux.SO.ATTACH_FILTER, @ptrCast(&program), @sizeOf(Program));
    if (linux.errno(rc) != .SUCCESS) {
        s.close(io);
        return testkit.skip("no socket filters here", .{});
    }
    return s;
}

test "the new path is dead: back to the one before, and what was sent there is sent again" {
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var dead = try deaf(ip4(1));
    defer dead.close(io);
    var job: Job = undefined;
    try begin(p, &job, 8_000_000);
    defer p.deinit();

    var m: Mover = .{ .to = .{ .socket = dead.net.handle } };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .moved = 1 }, try m.moved);
    try p.wait(&job, proofSeen);
    try testing.expectEqual(@as(u32, 1), job.failures.load(.acquire));
    try testing.expectEqual(@as(u32, 0), job.proofs.load(.acquire));
    try end(p, &job);

    // It went back, so the socket before is kept while the connection is there, and no longer.
    var look: Mover = .{};
    for (0..2000) |_| {
        try look.post(&p.client, 0);
        if (!look.two) break;
        try testing.expectEqual(@as(u32, 1), look.bound);
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expect(!look.two);
    // The caller's socket is still the caller's.
    try testing.expect(linux.errno(linux.fcntl(dead.net.handle, linux.F.GETFD, 0)) == .SUCCESS);
}

test "moved again before the proof: the path between is given up" {
    try skipIfNoSecond();
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var dead = try deaf(ip4(1));
    defer dead.close(io);
    var job: Job = undefined;
    try begin(p, &job, 8_000_000);
    defer p.deinit();

    var first: Mover = .{ .to = .{ .socket = dead.net.handle } };
    try first.post(&p.client, 0);
    _ = try first.moved;
    // The server needs a round trip to give a connection ID for the next.
    try io.sleep(.fromMilliseconds(100), .awake);
    var second: Mover = .{ .to = .{ .address = ip4(2) } };
    try second.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .moved = 1 }, try second.moved);
    try p.wait(&job, proofSeen);
    try testing.expectEqual(@as(u32, 1), job.proofs.load(.acquire));
    try testing.expectEqual(@as(u32, 0), job.failures.load(.acquire));
    try end(p, &job);
    var look: Mover = .{};
    try look.post(&p.client, 0);
    try testing.expect(!look.two);
}

test "a server that said disable_active_migration: the connection stays, and its socket with it" {
    try skipIfNoSecond();
    const p = try testing.allocator.create(Pair);
    defer testing.allocator.destroy(p);
    var job: Job = undefined;
    try begin(p, &job, 8_000_000);
    defer p.deinit();
    const open = app.descriptors();

    var m: Mover = .{ .to = .{ .address = ip4(2) }, .forbid = true };
    try m.post(&p.client, 0);
    try testing.expectEqual(root.Moved{ .stayed = 1 }, try m.moved);
    try testing.expectEqual(@as(?root.StayError, error.Disabled), job.stayed);
    try testing.expect(m.two);
    try testing.expectEqual(@as(u32, 1), m.bound);
    // The new socket and the epoll instance.
    try testing.expectEqual(open + 2, app.descriptors());
    try end(p, &job);
    try app.quiet(&p.client);
    // The connection is closing for a while yet, and the socket stays as long.
    var look: Mover = .{};
    for (0..2000) |_| {
        try look.post(&p.client, 0);
        if (!look.two) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expect(!look.two);
    try testing.expectEqual(open + 1, app.descriptors());
}

test "a worker that takes clients keeps the socket it listens on, and moves what it has begun" {
    try skipIfNoSecond();
    var apps: [3]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    var o: root.Options = .{ .address = ip4(1), .endpoint = app.endpoint(true), .close_ns = 0 };
    var middle: Group = undefined;
    try app.make(&middle, testing.allocator, apps[0..1], o);
    defer middle.deinit();
    var far: Group = undefined;
    try app.make(&far, testing.allocator, apps[1..2], o);
    defer far.deinit();
    o.endpoint = app.endpoint(false);
    var near: Group = undefined;
    try app.make(&near, testing.allocator, apps[2..3], o);
    defer near.deinit();
    for ([_]*Group{ &middle, &far, &near }) |g| try g.start();
    const listens = middle.address();

    var out: Job = .{ .remote = far.address(), .octets = 100, .stay = true };
    try testing.expect(middle.post(0, &out.task));
    var in: Job = .{ .remote = listens, .octets = 100, .stay = true };
    try testing.expect(near.post(0, &in.task));
    for ([_]*Job{ &out, &in }) |j| try app.until(&.{ &middle, &far, &near }, j, settled);

    var m: Mover = .{ .to = .{ .address = ip4(2) } };
    try m.post(&middle, 0);
    // The one it began moves; the one it took does not.
    try testing.expectEqual(root.Moved{ .moved = 1, .stayed = 1 }, try m.moved);
    try testing.expectEqual(@as(?root.StayError, error.NotClient), apps[0].stayed_here);
    try app.until(&.{ &middle, &far }, &out, proofSeen);
    try testing.expectEqual(@as(u32, 1), out.proofs.load(.acquire));
    try testing.expect(middle.address().eql(&listens));

    // Both connections still carry, and a new client is heard where it was.
    for ([_]*Job{ &out, &in }) |j| {
        j.want.store(1, .release);
        j.link.wake();
        try app.until(&.{ &middle, &far, &near }, j, struct {
            fn done(x: *Job) bool {
                return x.seen.load(.acquire) == 1;
            }
        }.done);
    }
    var late: Job = .{ .remote = listens, .octets = 100 };
    try testing.expect(near.post(0, &late.task));
    try app.until(&.{ &middle, &near }, &late, over);
    try testing.expectEqual(late.octets, late.back);
}

test "moves that are refused" {
    var apps: [3]app.Peer = undefined;
    for (&apps) |*a| try a.init();
    var shared: Group = undefined;
    try app.make(&shared, testing.allocator, apps[0..2], .{ .address = ip4(1), .endpoint = app.endpoint(true) });
    defer shared.deinit();
    try testing.expectError(error.SharedPort, shared.workers[0].move(.{ .address = null }));

    var own = udpio.Socket.bind(io, ip4(1), .{}) catch return testkit.loopbackSkip("no loopback here", .{});
    defer own.close(io);
    var one: Group = undefined;
    try app.make(&one, testing.allocator, apps[2..3], .{ .address = ip4(1), .endpoint = app.endpoint(false) });
    defer one.deinit();
    const w = &one.workers[0];
    try testing.expectError(error.NotUdpSocket, w.move(.{ .socket = -1 }));
    try testing.expectError(error.AddressUnavailable, w.move(.{ .address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 0 } } }));
    try testing.expectEqual(root.Moved{}, try w.move(.{ .socket = own.net.handle }));
    // The socket it is on already.
    try testing.expectError(error.InvalidSocket, w.move(.{ .socket = own.net.handle }));
    one.stop(.{});
    try testing.expectError(error.Closing, w.move(.{ .address = null }));
}
